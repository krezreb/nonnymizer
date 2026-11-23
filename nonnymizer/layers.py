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
            self._inv = {}
            for i, off in enumerate(self.enc):
                self._inv.setdefault(off, i)
        i, j = self._inv.get(s - self.start), self._inv.get(e - self.start)
        return (i, j) if i is not None and j is not None and i < j else None

    def to_parent(self, s, e):
        if self.enc is None:
            return self.start, self.end
        return self.start + self.enc[s], self.start + self.enc[e]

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


# --- yaml scalars (top-level format only) ---

_YAML_STR = "tag:yaml.org,2002:str"
_YAML_DQ = {"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b",
            "e": "\x1b", "f": "\f", "v": "\v", " ": " "}


def _yaml_scalar(node, sn, flow, at, is_key):
    s, e = sn.start_mark.index, sn.end_mark.index
    raw, style = node.text[s:e], sn.style
    st = {"style": style or "plain", "flow": flow}
    if style is None and "\n" not in raw and raw == sn.value:
        return _child(node, s, e, sn.value, "yaml_scalar", list(range(len(raw) + 1)), style=st, at=at, key=is_key)
    if style == "'" and "\n" not in raw:
        out, enc, i, body = [], [], 0, raw[1:-1]
        while i < len(body):
            enc.append(i)
            out.append(body[i])
            i += 2 if body[i:i + 2] == "''" else 1
        enc.append(len(body))
        if "".join(out) == sn.value:
            return _child(node, s + 1, e - 1, sn.value, "yaml_scalar", enc, style=st, at=at, key=is_key)
    if style == '"' and "\n" not in raw:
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
            out = None
        enc.append(len(body))
        if out is not None and "".join(out) == sn.value:
            return _child(node, s + 1, e - 1, sn.value, "yaml_scalar", enc, style=st, at=at, key=is_key)
    if style == "|":
        header_end = raw.find("\n")
        header = raw[1:header_end] if header_end > 0 else ""
        if header_end > 0 and not any(c.isdigit() for c in header):
            lines = raw[header_end + 1:].split("\n")
            indent = next((len(l) - len(l.lstrip(" ")) for l in lines if l.strip()), 0)
            out, enc, off = [], [], header_end + 1
            for line in lines:
                content = line[indent:] if len(line) >= indent else ""
                base = off + (len(line) - len(content))
                for k, ch in enumerate(content):
                    out.append(ch)
                    enc.append(base + k)
                out.append("\n")
                enc.append(off + len(line))
                off += len(line) + 1
            text = "".join(out)
            if text.startswith(sn.value):
                n = len(sn.value)
                enc = enc[:n] + [enc[n] if n < len(enc) else len(raw)]
                return _child(node, s, e, sn.value, "yaml_scalar", enc, style=dict(st, indent=indent), at=at, key=is_key)
    # folded scalars and multi-line flow scalars: scanned, never edited
    return _child(node, s, e, sn.value, "yaml_scalar", None, style=dict(st, scan_only=True), at=at, key=is_key)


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

    for d, doc in enumerate(yaml.compose_all(node.text, Loader=yaml.SafeLoader)):
        if doc is not None:
            walk(doc, f"/{d}" if d else "", False)
    return out


def _encode_yaml(node, text):
    st = node.style
    if st["style"] == "|":
        return text.replace("\n", "\n" + " " * st["indent"])
    if "\n" in text and st["style"] != '"':
        raise EncodeError("replacement contains a newline")
    if st["style"] == "'":
        return text.replace("'", "''")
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


# --- url encoding ---

_URL_ANCHOR = re.compile(r"%[0-9A-Fa-f]{2}")
_URL_STOP = set(" \t\r\n\f\v\"'<>\\`{}|^")
_HEX = set("0123456789abcdefABCDEF")
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _hexbyte(raw, i):
    if raw[i:i + 1] == "%" and len(raw) >= i + 3 and raw[i + 1] in _HEX and raw[i + 2] in _HEX:
        return int(raw[i + 1:i + 3], 16)
    return None


def _decode_url(raw, plus):
    out, enc, i = [], [], 0
    while i < len(raw):
        enc.append(i)
        if raw[i] == "%":
            b0 = _hexbyte(raw, i)
            need = 0 if b0 is None else 1 if b0 < 0x80 else 2 if 0xC0 <= b0 < 0xE0 else 3 if 0xE0 <= b0 < 0xF0 else 4 if 0xF0 <= b0 < 0xF8 else 0
            bs = [_hexbyte(raw, i + 3 * k) for k in range(need)]
            if not need or None in bs:
                return None
            try:
                out.append(bytes(bs).decode("utf-8"))
            except UnicodeDecodeError:
                return None
            i += 3 * need
        else:
            out.append(" " if plus and raw[i] == "+" else raw[i])
            i += 1
    enc.append(len(raw))
    return "".join(out), enc


def _runs(text, anchor, stop):
    """Maximal runs of non-`stop` characters that contain a match of `anchor`."""
    end = 0
    for m in anchor.finditer(text):
        if m.start() < end:
            continue
        s, end = m.start(), m.end()
        while s > 0 and text[s - 1] not in stop and not text[s - 1].isspace():
            s -= 1
        while end < len(text) and text[end] not in stop and not text[end].isspace():
            end += 1
        yield s, end


def detect_url(node):
    out = []
    for s, e in _runs(node.text, _URL_ANCHOR, _URL_STOP):
        raw = node.text[s:e]
        plus = "+" in raw and "%20" not in raw
        dec = _decode_url(raw, plus)
        if dec:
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
_HTML_STOP = set("<>\"'")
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
    for s, e in _runs(node.text, _ENTITY, _HTML_STOP):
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


def build(text, fmt, max_depth, max_decoded):
    """Parse `text` as `fmt` and expand nested encodings. Returns (root, notes)."""
    root = Node(text, fmt)
    notes = []
    budget = [max_decoded]
    first = []
    if fmt == "json":
        first = detect_json(root, whole=True)
    elif fmt == "yaml":
        first = detect_yaml(root)
    _expand(root, first, max_depth, budget, notes)
    return root, notes


def _expand(node, extra, max_depth, budget, notes):
    if node.level >= max_depth:
        if any(d(node) for d in DETECTORS):
            notes.append((node, "maximum nesting depth reached; deeper encodings not decoded"))
        return
    cands = list(extra)
    if not node.style.get("scan_only"):
        for d in DETECTORS:
            cands += d(node)
    starts, ends, accepted = [], [], []
    for c in sorted(cands, key=lambda c: (DEFS[c.codec]["priority"], c.start)):
        i = bisect.bisect_right(starts, c.start)
        if (i and ends[i - 1] > c.start) or (i < len(starts) and starts[i] < c.end):
            continue
        starts.insert(i, c.start)
        ends.insert(i, c.end)
        accepted.insert(i, c)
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


def encode_piece(node, text):
    """Encode `text` for insertion into a segment-mapped region, imitating the original encoding."""
    if node.codec == "yaml_scalar":
        return _encode_yaml(node, text)
    seen, default = _seen(node), {
        "json_string": _encode_json_char,
        "url": lambda ch: _encode_url_char(ch, node.style),
        "html_entities": lambda ch: _HTML_DEFAULT.get(ch, ch),
    }[node.codec]
    return "".join(seen.get(ch) or default(ch) for ch in text)


def encode_block(node, text):
    return b64_encode(text, node.style)
