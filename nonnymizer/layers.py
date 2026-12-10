"""Nested encodings: detect, decode and re-encode layers of a document.

Level 0 is the input text. Each detected region becomes a child Node one level deeper holding the decoded
text. Segment codecs keep a per-character map back to the parent (`enc`), so edits splice into the original
bytes and everything else stays identical. Block codecs (base64) are re-encoded whole with the captured style.
"""

import base64
import binascii
import bisect
import json
import re
from dataclasses import dataclass, field
from html.entities import html5
from importlib.resources import files

import yaml

DEFS = {c["id"]: c for c in json.loads(files(__package__).joinpath("codecs.json").read_text())["codecs"]}


class EncodeError(ValueError):
    """A replacement cannot be written in this layer's encoding."""


@dataclass(eq=False)
class Node:
    text: str
    codec: str  # format name at level 0
    level: int = 0
    parent: "Node | None" = None
    start: int = 0  # region in parent.text
    end: int = 0
    enc: list | None = None  # segment map: decoded index i starts at parent region offset enc[i]; len(text)+1 entries
    ends: list | None = None  # where decoded char i's encoding ends, when the decoding drops text between characters
    style: dict = field(default_factory=dict)
    at: str | None = None  # structural path (JSON pointer, YAML path)
    key: bool = False  # mapping key: findings here are reported, never replaced
    children: list = field(default_factory=list)
    _inv: dict | None = field(default=None, repr=False)

    def from_parent(self, s, e):
        """Map a parent span inside this region to decoded offsets, or None if it does not align."""
        if self.enc is None:
            return None
        if self._inv is None:
            ends = self.ends or self.enc[1:]
            self._inv = ({}, {})
            for i, off in enumerate(self.enc[:-1]):
                self._inv[0].setdefault(off, i)
            for i, off in enumerate(ends):
                self._inv[1][off] = i + 1
        i, j = self._inv[0].get(s - self.start), self._inv[1].get(e - self.start)
        return (i, j) if i is not None and j is not None and i < j else None

    def enc_span(self, s, e):
        """Encoded extent of decoded [s, e), relative to the region."""
        return self.enc[s], (self.ends[e - 1] if self.ends and e > s else self.enc[e])

    def to_parent(self, s, e):
        if self.enc is None:
            return self.start, self.end
        a, b = self.enc_span(s, e)
        return self.start + a, self.start + b

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()


def _child(parent, s, e, text, codec, enc=None, **kw):
    return Node(text, codec, parent.level + 1, parent, s, e, enc, **kw)


# --- json strings (container) ---

_JSON_ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_WS = " \t\r\n"


def _str_end(text, i):
    j = i + 1
    while text[j] != '"':
        j += 2 if text[j] == "\\" else 1
    return j + 1


def _ptr(key):
    return str(key).replace("~", "~0").replace("/", "~1")


def _scan_json(text, i, path, out):
    """Collect (start, end, pointer, is_key) for string contents of the valid JSON value at text[i:]."""
    while text[i] in _WS:
        i += 1
    c = text[i]
    if c == "{":
        i += 1
        while True:
            while text[i] in _WS or text[i] == ",":
                i += 1
            if text[i] == "}":
                return i + 1
            j = _str_end(text, i)
            key = json.loads(text[i:j])
            out.append((i + 1, j - 1, f"{path}/{_ptr(key)}", True))
            i = j
            while text[i] in _WS or text[i] == ":":
                i += 1
            i = _scan_json(text, i, f"{path}/{_ptr(key)}", out)
    if c == "[":
        i, k = i + 1, 0
        while True:
            while text[i] in _WS or text[i] == ",":
                i += 1
            if text[i] == "]":
                return i + 1
            i = _scan_json(text, i, f"{path}/{k}", out)
            k += 1
    if c == '"':
        j = _str_end(text, i)
        out.append((i + 1, j - 1, path, False))
        return j
    while i < len(text) and text[i] not in ",]} \t\r\n":
        i += 1
    return i


def _decode_json_string(raw):
    out, enc, i = [], [], 0
    while i < len(raw):
        enc.append(i)
        if raw[i] != "\\":
            out.append(raw[i])
            i += 1
        elif raw[i + 1] == "u":
            cp, n = int(raw[i + 2:i + 6], 16), 6
            if 0xD800 <= cp < 0xDC00 and raw[i + 6:i + 8] == "\\u":
                lo = int(raw[i + 8:i + 12], 16)
                if 0xDC00 <= lo < 0xE000:
                    cp, n = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00), 12
            out.append(chr(cp))
            i += n
        else:
            out.append(_JSON_ESC[raw[i + 1]])
            i += 2
    enc.append(len(raw))
    return "".join(out), enc


def _json_children(node, s, out):
    found = []
    _scan_json(node.text, s, "", found)
    for cs, ce, at, is_key in found:
        text, enc = _decode_json_string(node.text[cs:ce])
        out.append(_child(node, cs, ce, text, "json_string", enc, at=at, key=is_key))


def detect_json(node, whole=False):
    """String literals of JSON values. `whole`: the node text is one JSON document."""
    out = []
    if whole:
        json.loads(node.text)  # raises ValueError on invalid input
        _json_children(node, 0, out)
        return out
    t = node.text.strip(_WS)
    if len(t) > 1 and t[0] == t[-1] == '"' and "\\" in t:  # a whole JSON string literal: double json_encode
        try:
            json.loads(t)
            _json_children(node, 0, out)
            return out
        except ValueError:
            pass
    dec, text, i = json.JSONDecoder(), node.text, node.text.find("{")
    while i >= 0:
        try:
            _, end = dec.raw_decode(text, i)
        except (ValueError, RecursionError):
            i = text.find("{", i + 1)
            continue
        try:
            _json_children(node, i, out)
        except RecursionError:
            pass
        i = text.find("{", end)
    return out


def _encode_json_char(ch):
    return json.dumps(ch, ensure_ascii=False)[1:-1]


def detect_jsonl(node, notes):
    """One JSON document per line; blank lines are allowed. Invalid lines are reported and scanned as text."""
    out = []
    for m in re.finditer(r"[^\n]*\n?", node.text):
        line = m.group()
        if not line.strip():
            continue
        try:
            json.loads(line)
        except ValueError:
            notes.append((_child(node, m.start(), m.end(), line, "json_string"), "line is not valid JSON"))
            continue
        _json_children(node, m.start(), out)
    return out


# --- yaml scalars (top-level format only) ---

_YAML_STR = "tag:yaml.org,2002:str"
_YAML_DQ = {"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b",
            "e": "\x1b", "f": "\f", "v": "\v", " ": " "}


def _fold(lines, block):
    """YAML line folding. `lines`: (content, offset of content, offset of the following break or None).
    A break between two non-empty lines becomes a space; a break before empty lines is dropped and each empty
    line gives a newline. In block scalars, breaks around more-indented lines are kept.
    Returns (chars, starts, ends) with each char's encoded extent in the region."""
    out, starts, ends = [], [], []
    for k, (content, off, brk) in enumerate(lines):
        out += content
        starts += range(off, off + len(content))
        ends += range(off + 1, off + len(content) + 1)
        if brk is None:
            continue
        nxt = lines[k + 1][0]
        if content == "":
            out.append("\n")
        elif nxt == "":
            continue
        elif block and (content[:1] in " \t" or nxt[:1] in " \t"):
            out.append("\n")
        else:
            out.append(" ")
        starts.append(brk)
        ends.append(brk + 1)
    return out, starts, ends


def _raw_lines(raw, off=0):
    """(line, offset, offset of its break or None) for each line of raw."""
    out, pos = [], 0
    for line in raw.split("\n"):
        brk = pos + len(line)
        out.append((line, off + pos, off + brk if brk < len(raw) else None))
        pos = brk + 1
    return out


def _finish(out, starts, ends, value):
    """Match folded text to the parser's value, allowing for chomped or kept trailing newlines.
    Returns (enc, ends) for a Node, or None."""
    text = "".join(out)
    if text != value:
        core = text.rstrip("\n")
        if value.rstrip("\n") != core:
            return None
        k, extra = len(core), len(value) - len(core)
        base = ends[k - 1] if k else 0
        starts, ends = starts[:k] + [base] * extra, ends[:k] + [base] * extra
    return starts + [ends[-1] if ends else 0], ends


def _yaml_scalar(node, sn, flow, at, is_key):
    s, e = sn.start_mark.index, sn.end_mark.index
    raw, style, value = node.text[s:e], sn.style, sn.value
    st = {"style": style or "plain", "flow": flow}

    def mk(cs, ce, enc=None, ends=None, **extra):
        return _child(node, cs, ce, value, "yaml_scalar", enc, style=dict(st, **extra), at=at, key=is_key, ends=ends)

    def folded(cs, ce, got, **extra):
        return mk(cs, ce, got[0], got[1], **extra) if got else mk(s, e, scan_only=True)

    multi = "\n" in raw
    if style is None:
        if not multi:
            return mk(s, e, list(range(len(raw) + 1))) if raw == value else mk(s, e, scan_only=True)
        lines = [(l.strip(" \t") if k else l.rstrip(" \t"), o + (len(l) - len(l.lstrip(" \t")) if k else 0), b)
                 for k, (l, o, b) in enumerate(_raw_lines(raw))]
        return folded(s, e, _finish(*_fold(lines, block=False), value))
    if style == "'":
        body = raw[1:-1]
        lines = _raw_lines(body)
        if multi:
            last = len(lines) - 1
            lines = [((l.strip(" \t") if 0 < k < last else l.rstrip(" \t") if k == 0 else l.lstrip(" \t")),
                      o + (len(l) - len(l.lstrip(" \t")) if k else 0), b) for k, (l, o, b) in enumerate(lines)]
        out, starts, ends = _fold(lines, block=False)
        i = 0
        while i < len(out) - 1:  # '' is an escaped quote
            if out[i] == "'" and out[i + 1] == "'" and starts[i + 1] == starts[i] + 1:
                ends[i] = ends[i + 1]
                del out[i + 1], starts[i + 1], ends[i + 1]
            i += 1
        return folded(s + 1, e - 1, _finish(out, starts, ends, value))
    if style == '"' and not multi:
        out, enc, i, body = [], [], 0, raw[1:-1]
        try:
            while i < len(body):
                enc.append(i)
                if body[i] != "\\":
                    out.append(body[i])
                    i += 1
                elif body[i + 1] in "xuU":
                    n = {"x": 2, "u": 4, "U": 8}[body[i + 1]]
                    out.append(chr(int(body[i + 2:i + 2 + n], 16)))
                    i += 2 + n
                else:
                    out.append(_YAML_DQ[body[i + 1]])
                    i += 2
        except (KeyError, ValueError, IndexError):
            return mk(s, e, scan_only=True)
        enc.append(len(body))
        return mk(s + 1, e - 1, enc) if "".join(out) == value else mk(s, e, scan_only=True)
    if style in ("|", ">"):
        header_end = raw.find("\n")
        header = raw[1:header_end] if header_end > 0 else ""
        if header_end < 0 or any(c.isdigit() for c in header):
            return mk(s, e, scan_only=True)
        rest = _raw_lines(raw[header_end + 1:], header_end + 1)
        indent = next((len(l) - len(l.lstrip(" ")) for l, _, _ in rest if l.strip()), 0)
        lines = [(l[indent:] if len(l) >= indent else "", o + min(indent, len(l)), b) for l, o, b in rest]
        if style == "|":
            out, starts, ends = [], [], []
            for content, off, brk in lines:
                out += content
                starts += range(off, off + len(content))
                ends += range(off + 1, off + len(content) + 1)
                if brk is not None:
                    out.append("\n")
                    starts.append(brk)
                    ends.append(brk + 1)
        else:
            out, starts, ends = _fold(lines, block=True)
        return folded(s, e, _finish(out, starts, ends, value), indent=indent)
    # multi-line double-quoted scalars: scanned, never edited
    return mk(s, e, scan_only=True)


def yaml_problem(e):
    """Where and what of a YAMLError, without the input line PyYAML's message quotes: " at line 2, column 5: ..."."""
    mark = getattr(e, "problem_mark", None)
    where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
    return f"{where}: {getattr(e, 'problem', None) or type(e).__name__}"


def detect_yaml(node):
    out, seen = [], set()

    def walk(n, at, flow):
        if id(n) in seen:
            return
        seen.add(id(n))
        if isinstance(n, yaml.ScalarNode):
            if n.tag == _YAML_STR:
                out.append(_yaml_scalar(node, n, flow, at, False))
        elif isinstance(n, yaml.MappingNode):
            for k, v in n.value:
                kv = k.value if isinstance(k, yaml.ScalarNode) else "?"
                if isinstance(k, yaml.ScalarNode) and k.tag == _YAML_STR:
                    out.append(_yaml_scalar(node, k, n.flow_style, f"{at}/{_ptr(kv)}", True))
                walk(v, f"{at}/{_ptr(kv)}", n.flow_style)
        elif isinstance(n, yaml.SequenceNode):
            for i, v in enumerate(n.value):
                walk(v, f"{at}/{i}", n.flow_style)

    try:
        docs = list(yaml.compose_all(node.text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as e:
        raise ValueError(f"input is not valid YAML{yaml_problem(e)}") from None
    for d, doc in enumerate(docs):
        if doc is not None:
            walk(doc, f"/{d}" if d else "", False)
    return out


def _encode_yaml(node, text):
    st = node.style
    if st["style"] == "|":
        return text.replace("\n", "\n" + " " * st["indent"])
    if "\n" in text and st["style"] != '"':
        raise EncodeError("replacement contains a newline")
    if st["style"] in "'>":
        return text.replace("'", "''") if st["style"] == "'" else text
    if st["style"] == '"':
        return json.dumps(text, ensure_ascii=False)[1:-1]
    raise EncodeError(f"cannot write into a {st['style']} YAML scalar")


def _plain_ok(value, flow):
    if not value or value != value.strip() or "\n" in value or ": " in value or " #" in value or value[0] in "-?:,[]{}#&*!|>'\"%@`":
        return False
    if flow and any(c in value for c in ",[]{}"):
        return False
    try:
        return yaml.safe_load(value) == value
    except yaml.YAMLError:
        return False


def encode_yaml_plain(node, value):
    """Whole new value of a plain scalar; quoted only when plain style would change its meaning."""
    if _plain_ok(value, node.style["flow"]):
        return value
    if "\n" in value:
        return json.dumps(value, ensure_ascii=False)
    return "'" + value.replace("'", "''") + "'"


# --- SQL string literals (top-level format only) ---

SQL_DIALECTS = ("ansi", "postgres", "mysql", "sqlite")
_SQL_PLAIN = re.compile(r"[^'\"`\[\-#/$;]+")
_SQL_DOLLAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
_SQL_BS = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a", "f": "\f", "\\": "\\", "'": "'", '"': '"'}
_SQL_ENC = {v: "\\" + k for k, v in _SQL_BS.items() if k not in "f\\'\""}


def sql_tokens(text, dialect):
    """String literals and comments as (content start, end, style), and safe cut points (just after a top-level ';'
    and its newline).
    Stops at an unterminated literal, identifier or comment: the rest belongs to the next chunk."""
    lits, safe, i, n = [], [], 0, len(text)
    while i < n:
        m = _SQL_PLAIN.match(text, i)
        if m:
            i = m.end()
            continue
        c = text[i]
        if c == "'" or (c == '"' and dialect == "mysql"):
            word_before = i > 1 and (text[i - 2].isalnum() or text[i - 2] == "_")
            bs = dialect == "mysql" or (dialect == "postgres" and text[i - 1:i] in ("e", "E") and not word_before)
            j = i + 1
            while j < n:
                if bs and text[j] == "\\":
                    j += 2
                elif text[j] == c:
                    if text[j + 1:j + 2] != c:
                        break
                    j += 2
                else:
                    j += 1
            if j >= n:
                break
            lits.append((i + 1, j, {"quote": c, "backslash": bs, "dialect": dialect}))
            i = j + 1
        elif c in '"`' or (c == "[" and dialect == "sqlite"):
            close = "]" if c == "[" else c
            j = text.find(close, i + 1)
            while j >= 0 and close != "]" and text[j + 1:j + 2] == close:
                j = text.find(close, j + 2)
            if j < 0:
                break
            i = j + 1
        elif (text.startswith("--", i) and (dialect != "mysql" or text[i + 2:i + 3] in ("", " ", "\t", "\r", "\n"))) or (c == "#" and dialect == "mysql"):
            j = text.find("\n", i)
            if j < 0:
                break
            body = i + (1 if c == "#" else 2)
            lits.append((body, j, {"comment": "line"}))
            i = j + 1
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while depth and j < n:
                if text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                elif dialect == "postgres" and text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                else:
                    j += 1
            if depth:
                break
            lits.append((i + 2, j - 2, {"comment": "block"}))
            i = j
        elif c == "$" and dialect == "postgres" and (m := _SQL_DOLLAR.match(text, i)) and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
            tag = m.group()
            j = text.find(tag, m.end())
            if j < 0:
                break
            lits.append((m.end(), j, {"quote": tag, "dollar": True, "dialect": dialect}))
            i = j + len(tag)
        elif c == ";":
            j = i + 1
            j += 2 if text.startswith("\r\n", j) else 1 if text.startswith("\n", j) else 0
            safe.append(j)
            i = j
        else:
            i += 1
    return lits, safe


def _decode_sql(raw, style):
    if style.get("dollar"):
        return raw, list(range(len(raw) + 1))
    q, bs, pg = style["quote"], style["backslash"], style["dialect"] == "postgres"
    out, enc, i = [], [], 0
    while i < len(raw):
        enc.append(i)
        c = raw[i]
        if bs and c == "\\" and i + 1 < len(raw):
            d = raw[i + 1]
            if not pg and d in "%_":  # MySQL keeps the backslash in \% and \_
                out.append("\\")
                i += 1
                continue
            hexlen = {"x": 2, "u": 4, "U": 8}.get(d) if pg else None
            if hexlen and re.fullmatch(r"[0-9A-Fa-f]{1,%d}" % hexlen, raw[i + 2:i + 2 + hexlen] or "-"):
                digits = re.match(r"[0-9A-Fa-f]{1,%d}" % hexlen, raw[i + 2:]).group()
                out.append(chr(int(digits, 16)))
                i += 2 + len(digits)
            elif pg and d in "01234567":
                digits = re.match(r"[0-7]{1,3}", raw[i + 1:]).group()
                out.append(chr(int(digits, 8)))
                i += 1 + len(digits)
            else:
                out.append(_SQL_BS.get(d, d))
                i += 2
        elif c == q and raw[i + 1:i + 2] == q:
            out.append(q)
            i += 2
        else:
            out.append(c)
            i += 1
    enc.append(len(raw))
    return "".join(out), enc


def detect_sql(node, dialect):
    lits, safe = sql_tokens(node.text, dialect)
    node.style["safe"] = safe
    out = []
    for s, e, style in lits:
        if "comment" in style:
            out.append(_child(node, s, e, node.text[s:e], "sql_comment", list(range(e - s + 1)), style=style))
            continue
        text, enc = _decode_sql(node.text[s:e], style)
        out.append(_child(node, s, e, text, "sql_string", enc, style=style))
    return out


def sql_skeleton(text, dialect):
    """The text with every string literal and comment emptied: equal before and after masking when only those changed."""
    lits, _ = sql_tokens(text, dialect)
    return _apply_cut(text, lits)


def _apply_cut(text, lits):
    parts, pos = [], 0
    for s, e, _ in lits:
        parts.append(text[pos:s])
        pos = e
    return "".join(parts) + text[pos:]


def _encode_sql_char(ch, style):
    if style.get("dollar"):
        return ch
    if style["backslash"]:
        if ch in ("\\", style["quote"]):
            return "\\" + ch
        return _SQL_ENC.get(ch, ch)
    return ch + ch if ch == style["quote"] else ch


# --- url encoding ---

_URL_ANCHOR = re.compile(r"%[0-9A-Fa-f]{2}")
_URL_STOP = set(" \t\r\n\f\v\"'<>\\`{}|^")
_HEX = set("0123456789abcdefABCDEF")
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _hexbyte(raw, i):
    if raw[i:i + 1] == "%" and len(raw) >= i + 3 and raw[i + 1] in _HEX and raw[i + 2] in _HEX:
        return int(raw[i + 1:i + 3], 16)
    return None


def _url_char(raw, i):
    """The character the valid UTF-8 escape at raw[i:] encodes and the escape's length, or None."""
    b0 = _hexbyte(raw, i)
    need = 0 if b0 is None else 1 if b0 < 0x80 else 2 if 0xC0 <= b0 < 0xE0 else 3 if 0xE0 <= b0 < 0xF0 else 4 if 0xF0 <= b0 < 0xF8 else 0
    bs = [_hexbyte(raw, i + 3 * k) for k in range(need)]
    if not need or None in bs:
        return None
    try:
        return bytes(bs).decode("utf-8"), 3 * need
    except UnicodeDecodeError:
        return None


def _decode_url(raw, plus):
    """A '%' that starts no valid escape stays a literal character, as WHATWG percent-decoding leaves it."""
    out, enc, i = [], [], 0
    while i < len(raw):
        enc.append(i)
        got = _url_char(raw, i) if raw[i] == "%" else None
        if got:
            out.append(got[0])
            i += got[1]
        else:
            out.append(" " if plus and raw[i] == "+" else raw[i])
            i += 1
    enc.append(len(raw))
    return "".join(out), enc


def _runs(text, anchor, stop, spaces=True):
    """Maximal runs of characters not in `stop` (nor whitespace, with `spaces`) that contain a match of `anchor`."""
    def ok(c):
        return c not in stop and not (spaces and c.isspace())

    end = 0
    for m in anchor.finditer(text):
        if m.start() < end:
            continue
        s, end = m.start(), m.end()
        while s > 0 and ok(text[s - 1]):
            s -= 1
        while end < len(text) and ok(text[end]):
            end += 1
        yield s, end


def detect_url(node):
    out = []
    for s, e in _runs(node.text, _URL_ANCHOR, _URL_STOP):
        raw = node.text[s:e]
        plus = "+" in raw and "%20" not in raw
        dec = _decode_url(raw, plus)
        if dec[0] != raw:
            hexes = re.findall(r"%[0-9A-Fa-f]{2}", raw)
            lower = any(h != h.upper() for h in hexes) and not any(h != h.lower() for h in hexes)
            out.append(_child(node, s, e, dec[0], "url", dec[1], style={"plus": plus, "lower": lower}))
    return out


def _encode_url_char(ch, style):
    if ch in _UNRESERVED:
        return ch
    if ch == " " and style["plus"]:
        return "+"
    f = "%{:02x}" if style["lower"] else "%{:02X}"
    return "".join(f.format(b) for b in ch.encode("utf-8"))


# --- html entities ---

_ENTITY = re.compile(r"&(?:#([0-9]{1,7})|#[xX]([0-9A-Fa-f]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));")
_HTML_STOP = set("<>\"'\r\n")  # a run spans spaces, so a decoded phrase ("José García") is one node
_HTML_DEFAULT = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}


def _decode_html(raw):
    out, enc, i = [], [], 0
    while i < len(raw):
        m = _ENTITY.match(raw, i) if raw[i] == "&" else None
        val = None
        if m:
            dec, hx, name = m.groups()
            try:
                val = chr(int(dec)) if dec else chr(int(hx, 16)) if hx else html5.get(name + ";")
            except (ValueError, OverflowError):
                val = None
        if val:
            for ch in val:
                enc.append(i)
                out.append(ch)
            i = m.end()
        else:
            enc.append(i)
            out.append(raw[i])
            i += 1
    enc.append(len(raw))
    return "".join(out), enc


def detect_html(node):
    out = []
    for s, e in _runs(node.text, _ENTITY, _HTML_STOP, spaces=False):
        text, enc = _decode_html(node.text[s:e])
        if text != node.text[s:e]:
            out.append(_child(node, s, e, text, "html_entities", enc))
    return out


# --- base64 (block) ---

_B64_FULL_LINE = re.compile(r"(?m)^([ \t]*)([A-Za-z0-9+/_-]{4,}={0,2})[ \t]*(\r?\n|\Z)")
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")


def b64_encode(text, style):
    s = base64.b64encode(text.encode("utf-8")).decode("ascii")
    if style["urlsafe"]:
        s = s.translate(str.maketrans("+/", "-_"))
    if not style["padded"]:
        s = s.rstrip("=")
    w = style["width"]
    if w:
        s = (style["eol"] + style["indent"]).join(s[i:i + w] for i in range(0, len(s), w))
    return s


def _b64_try(raw, flat, width=0, eol="\n", indent=""):
    cfg = DEFS["base64"]["detect"]
    has_std, has_url = any(c in flat for c in "+/"), any(c in flat for c in "-_")
    body = flat.rstrip("=")
    if (has_std and has_url) or len(body) % 4 == 1 or (flat != body and len(flat) % 4):
        return None
    if len(flat) < cfg["min_length"] or (flat == body and len(body) % 4 and len(body) < cfg["min_length_unpadded"]):
        return None
    style = {"urlsafe": has_url, "padded": flat != body or (not has_url and len(body) % 4 == 0),
             "width": width, "eol": eol, "indent": indent}
    try:
        data = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_" if has_url else None, validate=True)
        text = data.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    printable = sum(c.isprintable() or c in "\t\r\n" for c in text)
    if not text or printable < cfg["min_printable_ratio"] * len(text):
        return None
    if b64_encode(text, style) != raw:  # must round-trip byte for byte
        return None
    return text, style


def detect_base64(node):
    text, out, taken = node.text, [], []
    lines = list(_B64_FULL_LINE.finditer(text))
    k = 0
    while k < len(lines):  # multi-line blocks: same indent, same width, last line may be shorter
        first, j = lines[k], k + 1
        width = len(first.group(2))
        while (j < len(lines) and lines[j].start() == lines[j - 1].end() and lines[j].group(1) == first.group(1)
               and len(lines[j - 1].group(2)) == width and "=" not in lines[j - 1].group(2) and len(lines[j].group(2)) <= width):
            j += 1
        if j - k >= 2:
            s, e = first.start(2), lines[j - 1].end(2)
            flat = "".join(l.group(2) for l in lines[k:j])
            got = _b64_try(text[s:e], flat, width, first.group(3), first.group(1))
            if got:
                out.append(_child(node, s, e, got[0], "base64", None, style=got[1]))
                taken.append((s, e))
                k = j
                continue
        k += 1
    for m in _B64_RUN.finditer(text):
        if any(s <= m.start() < e for s, e in taken):
            continue
        got = _b64_try(m.group(), m.group())
        if got:
            out.append(_child(node, m.start(), m.end(), got[0], "base64", None, style=dict(got[1], width=0)))
    return out


# --- tree ---

DETECTORS = [detect_json, detect_base64, detect_url, detect_html]


def build(text, fmt, max_depth, max_decoded, dialect=None):
    """Parse `text` as `fmt` and expand nested encodings. Returns (root, notes)."""
    root = Node(text, fmt)
    notes = []
    budget = [max_decoded]
    first = []
    if fmt == "json":
        first = detect_json(root, whole=True)
    elif fmt == "jsonl":
        first = detect_jsonl(root, notes)
    elif fmt == "yaml":
        first = detect_yaml(root)
    elif fmt == "sql":
        first = detect_sql(root, dialect)
    _expand(root, first, max_depth, budget, notes)
    return root, notes


def _encloses(node, c, inner):
    """Whether transform region c replaces the transform regions `inner`, which it strictly contains: they are
    detected again in c's decoded text, one level deeper (base64 in a URL: url, then base64). Format containers
    (JSON, YAML, SQL strings) are never replaced. A base64 block must decode unchanged in c, where a URL's '+' would
    become a space."""
    if DEFS[c.codec]["kind"] != "transform" or c.enc is None:
        return False
    for h in inner:
        if DEFS[h.codec]["kind"] != "transform" or not (c.start <= h.start and h.end <= c.end) or (h.start, h.end) == (c.start, c.end):
            return False
        if h.enc is None:
            m = c.from_parent(h.start, h.end)
            if m is None or c.text[m[0]:m[1]] != node.text[h.start:h.end]:
                return False
    return True


def _expand(node, extra, max_depth, budget, notes):
    if node.level >= max_depth:
        if any(d(node) for d in DETECTORS):
            notes.append((node, "maximum nesting depth reached; deeper encodings not decoded"))
        return
    cands = list(extra)
    if not node.style.get("scan_only"):
        for d in DETECTORS:
            cands += d(node)
    starts, ends, accepted = [], [], []  # disjoint, sorted
    for c in sorted(cands, key=lambda c: (DEFS[c.codec]["priority"], c.start)):
        lo, hi = bisect.bisect_right(ends, c.start), bisect.bisect_left(starts, c.end)  # accepted[lo:hi] overlap c
        if lo < hi and not _encloses(node, c, accepted[lo:hi]):
            continue
        starts[lo:hi], ends[lo:hi], accepted[lo:hi] = [c.start], [c.end], [c]
    for c in accepted:
        budget[0] -= len(c.text)
        if budget[0] < 0:
            notes.append((c, "decoded size limit reached; region scanned as plain text only"))
            continue
        node.children.append(c)
        _expand(c, [], max_depth, budget, notes)


# --- re-encoding ---

def _seen(node):
    """First encoded form of each decoded character in the original region."""
    if "seen" not in node.style:
        raw = node.parent.text[node.start:node.end]
        seen = {}
        for i, ch in enumerate(node.text):
            seen.setdefault(ch, raw[node.enc[i]:node.enc[i + 1]])
        node.style["seen"] = seen
    return node.style["seen"]


def encode_piece(node, text, span=None):
    """Encode `text` for insertion into a segment-mapped region, imitating the original encoding. With `span`, the
    decoded range that `text` re-encodes (a Base64 block), a character is first encoded as it was inside that range:
    Base64 padding in a URL stays %3D even where the region also has a literal '=' separator."""
    if node.codec == "yaml_scalar":
        return _encode_yaml(node, text)
    if node.codec == "sql_comment":
        if "\n" in text or "*/" in text or "/*" in text:
            raise EncodeError("replacement cannot be written inside a SQL comment")
        return text
    seen, default = _seen(node), {
        "sql_string": lambda ch: _encode_sql_char(ch, node.style),
        "json_string": _encode_json_char,
        "url": lambda ch: _encode_url_char(ch, node.style),
        "html_entities": lambda ch: _HTML_DEFAULT.get(ch, ch),
    }[node.codec]
    local = {}
    if span:
        raw = node.parent.text[node.start:node.end]
        for i in range(*span):
            local.setdefault(node.text[i], raw[node.enc[i]:node.enc[i + 1]])
    out = "".join(local.get(ch) or seen.get(ch) or default(ch) for ch in text)
    if node.style.get("dollar") and node.style["quote"] in out:
        raise EncodeError("replacement contains the dollar-quote tag")
    return out


def encode_block(node, text):
    return b64_encode(text, node.style)
