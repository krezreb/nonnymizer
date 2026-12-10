"""Engine: chunked reading with read-ahead, scanning every encoding layer, resolving findings, detect and mask."""

import bisect
import codecs
import hmac
import io
import ipaddress
import json
import re
import secrets
from collections import Counter
from dataclasses import dataclass, field, replace as _with

import re2
import yaml

from . import s1 as s1mod
from .catalog import TEMPLATE_VAR, Catalog, Pattern, _luhn_ok
from .kev import KevError
from .layers import DEFS, SQL_DIALECTS, EncodeError, build, encode_block, encode_piece, encode_yaml_plain, sql_skeleton

EMAIL, IPV4, IPV6, NAME, ADDRESS = "email", "ipv4", "ipv6", "person_name", "postal_address"
FORMATS = ("text", "jsonl", "sql", "json", "yaml")
STREAMING = ("text", "jsonl", "sql")  # json and yaml are read whole


@dataclass
class Config:
    chunk_size: int = 12288  # bytes read per chunk
    back_context: int = 1024  # characters kept before the cursor for anchors and context
    max_region: int = 1 << 20  # how far a chunk may be extended to finish an encoded region or a match
    max_depth: int = 4
    max_decoded_factor: int = 8  # decoded bytes per scan, as a multiple of the scanned text
    max_document: int = 256 << 20  # json and yaml are read whole
    replace: str = "synthetic"  # or "placeholder", "indexed", "hash"; "unmask" puts keymap tokens back (see unmasker)
    hash_key: str | None = None  # HMAC key for hash tokens; None: a random key for this run
    locale: str = "en"
    partial: bool = False
    s1_window: int = 1500  # characters; ~384 tokens for Latin scripts
    s1_overlap: int = 200
    s1_threshold: float = 0.5
    s1_thresholds: dict = field(default_factory=dict)  # per-category overrides
    localize: bool = False  # experimental S1 span localization in detect mode
    span_threshold: float = 0.5
    max_span_tokens: int = 8
    max_questions: int = 2000
    sql_dialect: str | None = None  # required for --format sql
    mask_keys: bool = False  # replace PII in JSON and YAML mapping keys too

    def threshold(self, category):
        return self.s1_thresholds.get(category, self.s1_threshold)


@dataclass(eq=False)
class Finding:
    category: str
    pattern: str
    node: object
    start: int  # in node.text
    end: int
    score: float | None = None
    src: tuple = (0, 0)  # range in the level-0 text
    straddle: bool = False
    covers: bool = False  # contains whole encoded regions and replaces them in one piece
    listed: str | None = None  # for a listed value (--values), the value as listed: every form found is replaced alike

    @property
    def text(self):
        return self.node.text[self.start:self.end]

    @property
    def value(self):
        """What the replacement is keyed on."""
        return self.listed or self.text


@dataclass
class Unresolved:
    reason: str
    src: tuple
    category: str | None = None
    node: object = None
    score: float | None = None


def placeholder(category):
    return f"[PII_{category.upper()}]"


# --- synthetic replacement ---

LOCALES = {
    "en": (["James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda"],
           ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis"],
           "{n} {street}, {city}",
           ["Maple Street", "Oak Avenue", "Pine Road", "Cedar Lane"],
           ["Springfield", "Riverton", "Fairview", "Lakeside"]),
    "fr": (["Camille", "Louis", "Chloé", "Hugo", "Léa", "Jules", "Manon", "Arthur"],
           ["Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit", "Durand"],
           "{n} {street}, {city}",
           ["rue des Lilas", "avenue Victor Hugo", "boulevard Voltaire", "rue de la Gare"],
           ["75011 Paris", "69003 Lyon", "13001 Marseille", "31000 Toulouse"]),
    "de": (["Lukas", "Anna", "Leon", "Mia", "Felix", "Emma", "Paul", "Lena"],
           ["Müller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker"],
           "{street} {n}, {city}",
           ["Hauptstraße", "Bahnhofstraße", "Gartenweg", "Lindenallee"],
           ["10115 Berlin", "80331 München", "20095 Hamburg", "50667 Köln"]),
}
_TEST_NETS = ("192.0.2", "198.51.100", "203.0.113")  # RFC 5737 documentation ranges
# after those: 198.18.0.0/15 (RFC 2544 benchmarking), then 240.0.0.0/4 (reserved); none are routable on the internet
_IPV4_POOLS = ((int(ipaddress.IPv4Address("198.18.0.1")), (1 << 17) - 2), (int(ipaddress.IPv4Address("240.0.0.1")), (1 << 28) - 2))


def _base36(x, size):
    """The last `size` base-36 digits of x."""
    out = ""
    for _ in range(size):
        x, r = divmod(x, 36)
        out = "0123456789abcdefghijklmnopqrstuvwxyz"[r] + out
    return out


class Replacer:
    """Consistent replacements per (mode, category, exact value) within one run, rendered from the catalog's templates.
    The mapping stays in memory. Synthetic values never repeat for different originals and avoid values seen in
    the input; placeholders repeat unless their template numbers them with {n}, which indexed mode adds to every
    placeholder (__EMAIL_ADDRESS__ becomes __EMAIL_ADDRESS_1__, __EMAIL_ADDRESS_2__, ...). Hash tokens are keyed with
    hash_key, so they are stable across runs only with the same key; `owner` maps each token to its original
    (the keymap that unmask reads)."""

    def __init__(self, locale, templates=None, hash_key=None):
        self.warnings = []
        if locale not in LOCALES:
            self.warnings.append(f"locale {locale!r} not supported; names and addresses use 'en' (supported: {', '.join(LOCALES)})")
            locale = "en"
        self.firsts, self.lasts, self.addr_fmt, self.streets, self.cities = LOCALES[locale]
        self.templates = templates or {"synthetic": {}, "placeholder": {}, "hash": {}}
        self.mapping, self.used, self.avoid, self.counts = {}, set(), set(), Counter()
        self.hash_key, self.owner = hash_key or secrets.token_hex(16), {}

    def __call__(self, category, value, mode="synthetic"):
        if mode == "unmask":
            return self.owner[value]
        key = (mode, category, value)
        if key in self.mapping:
            return self.mapping[key]
        if mode == "hash":
            # HMAC-SHA256 of "category\0value", first 8 bytes as a big-endian integer, its last 6 base-36 digits;
            # a token another value already owns gets one more digit, up to 12. Same in rust/src/engine.rs.
            tpl = self.templates.get("hash", {}).get(category) or f"__{category.upper()}_{{hash}}__"
            msg = f"{category}\0{value}".encode("utf-8", "surrogatepass")
            x = int.from_bytes(hmac.digest(self.hash_key.encode(), msg, "sha256")[:8], "big")
            new = next((t for t in (tpl.replace("{hash}", _base36(x, k)) for k in range(6, 13))
                        if self.owner.get(t, value) == value), None)
            if new is None:
                raise RuntimeError(f"hash {category} tokens collide")
            self.owner[new] = value
        elif mode in ("placeholder", "indexed"):
            tpl = self.templates["placeholder"].get(category) or f"__{category.upper()}__"
            if mode == "indexed" and "{n}" not in tpl:  # same in rust/src/engine.rs
                tpl = f"{tpl[:-2]}_{{n}}__" if tpl.endswith("__") else f"{tpl}_{{n}}"
            if "{n}" not in tpl:
                return tpl
            pool = ("placeholder", category, tpl)
            self.counts[pool] += 1
            new = tpl.replace("{n}", str(self.counts[pool]))
        else:
            tpl = self.templates["synthetic"].get(category)
            if tpl is None:
                return self.templates["placeholder"].get(category) or f"__{category.upper()}__"
            orig = self._original(category, value)
            tpl = TEMPLATE_VAR.sub(lambda m: orig.get(m.group(1), m.group(0)), tpl)
            # single-token names count separately (the {full} generator shortens them)
            pool = ("synthetic", category, tpl, category == NAME and len(value.split()) == 1)
            for _ in range(10_000):
                i = self.counts[pool]
                self.counts[pool] += 1
                new = TEMPLATE_VAR.sub(lambda m: self._var(m.group(1), i, value, category), tpl)
                if new not in self.used and new not in self.avoid:
                    break
            else:
                raise RuntimeError(f"synthetic {category} pool exhausted")
            self.used.add(new)
        self.mapping[key] = new
        return new

    @staticmethod
    def _original(category, value):
        if category == EMAIL:
            local, _, domain = value.rpartition("@")
            return {"local": local, "domain": domain}
        if category == IPV4:
            parts = value.split(".")
            return {f"o{k + 1}": p for k, p in enumerate(parts[:4])}
        return {}

    def _var(self, name, i, value, category):
        v = i + 1
        if name == "n":
            return str(v)
        if name in ("host8", "host16", "host24"):
            bits = int(name[4:])
            if v >= (1 << bits) - 1:
                raise RuntimeError(f"synthetic {category} pool exhausted")
            return ".".join(str((v >> sh) & 255) for sh in range(bits - 8, -1, -8))
        if name == "doc":
            if i < 254 * len(_TEST_NETS):
                return f"{_TEST_NETS[i // 254]}.{i % 254 + 1}"
            i -= 254 * len(_TEST_NETS)
            for base, size in _IPV4_POOLS:
                if i < size:
                    return str(ipaddress.IPv4Address(base + i))
                i -= size
            raise RuntimeError("synthetic ipv4 pool exhausted")
        if name == "nhex":
            return f"{v:x}"
        if name == "digits":
            return _digits(category, value, v, category)
        if name == "date":
            return _synthetic_date(value, i, category)
        nf, nl = len(self.firsts), len(self.lasts)
        if name == "first":
            return self._single(self.firsts, i)
        if name == "last":
            return self._single(self.lasts, i)
        if name == "full":
            first, last = self.firsts[i % nf], self.lasts[(i // nf) % nl]
            # ponytail: after the plain and middle-initial combinations, names get a number; grow the lists for realism
            if len(value.split()) == 1:
                return self._single(self.firsts, i)
            if i < nf * nl:
                return f"{first} {last}"
            if i < nf * nl * 26:
                return f"{first} {chr(65 + (i // (nf * nl)) % 26)}. {last}"
            return f"{first} {last} {i}"
        ns, nc = len(self.streets), len(self.cities)
        number, street, city = i // (ns * nc) + 1, self.streets[i % ns], self.cities[(i // ns) % nc]
        if name == "address":
            return self.addr_fmt.format(n=number, street=street, city=city)
        return {"number": str(number), "street": street, "city": city}[name]

    @staticmethod
    def _single(names, i):
        n = len(names)
        return names[i % n] if i < n else f"{names[i % n]}-{names[(i // n) % n]}" if i < n * n else f"{names[i % n]}{i}"


def _fill(slots, v, category):
    if v >= 10 ** slots:
        raise RuntimeError(f"synthetic {category} pool exhausted")
    return str(v).zfill(slots)


def _digits(category, value, v, _cat):
    """The original's shape with its digits replaced by a counter: separators, letters and lengths stay."""
    chars = list(value)
    pos = [k for k, c in enumerate(chars) if c.isdigit()]
    keep = 0
    if category == "phone_number":
        if value.startswith("+"):
            run = len(value[1:]) - len(value[1:].lstrip("0123456789"))
            keep = run if run <= 3 else 2  # country calling code
        elif value.lstrip("(").startswith("0"):
            keep = 1  # national trunk prefix
    if category == "iban":
        keep = 2  # check digits, recomputed below
    slots = pos[keep:-1] if category == "payment_card" else pos[keep:]
    for k, d in zip(slots, _fill(len(slots), v, category)):
        chars[k] = d
    if category == "payment_card":
        body = [chars[k] for k in pos[:-1]]
        chars[pos[-1]] = next(str(c) for c in range(10) if _luhn_ok(body + [str(c)]))
    if category == "iban":
        raw = "".join(c for c in chars if c != " ")
        check = 98 - int("".join(str(int(c, 36)) for c in raw[4:] + raw[:2] + "00")) % 97
        chars[pos[0]], chars[pos[1]] = f"{check:02d}"
    return "".join(chars)


def _synthetic_date(value, i, category):
    """Same layout as the original; day and month are equal so either D/M or M/D reading is a valid date."""
    k, year = i % 12 + 1, 1970 + i // 12
    if year > 2069:
        raise RuntimeError(f"synthetic {category} pool exhausted")
    return re.sub(r"[0-9]+", lambda m: str(year) if len(m.group()) == 4 else str(k).zfill(len(m.group())), value)


# --- helpers ---

def _src(node, s, e):
    while node.parent is not None:
        s, e = node.to_parent(s, e)
        node = node.parent
    return s, e


def _top(node):
    while node.parent is not None and node.parent.parent is not None:
        node = node.parent
    return node


def _overlapping_children(node, s, e):
    """Child regions overlapping [s, e); children are sorted and disjoint."""
    kids = node.children
    if not kids:
        return []
    starts = node.style.get("_starts")
    if starts is None or len(starts) != len(kids):
        starts = node.style["_starts"] = [c.start for c in kids]
    out = []
    for c in kids[max(bisect.bisect_right(starts, s) - 1, 0):]:
        if c.start >= e:
            break
        if s < c.end:
            out.append(c)
    return out


def _not_keys(node):
    """The node and its descendants, without mapping keys and what they contain."""
    if not node.key:
        yield node
        for c in node.children:
            yield from _not_keys(c)


def _decoded_name(f):
    """Whether an NER finding (after push-down) lands on decoded text. A span that cuts through or swallows an
    encoded region is the model reading escapes or encoded bytes, and one in a mapping key is a field name: both
    are dropped, never reported as unresolved."""
    if f.straddle or f.covers:
        return False
    n = f.node
    while n is not None:
        if n.key:
            return False
        n = n.parent
    return True


_NAME_PIECE = re.compile(r"[^\W_](?:[^\0]*[^\W_])?")


def _yield_to_patterns(cands):
    """Catalog matches own their text: an NER span that overlaps one in the same node keeps only its parts outside
    them, trimmed to begin and end with a letter or digit ("Alice alice@example.com" keeps "Alice")."""
    taken = {}
    for f in cands:
        if f.pattern != "ner":
            taken.setdefault(f.node, []).append((f.start, f.end))
    out = []
    for f in cands:
        hits = [(a, b) for a, b in taken.get(f.node, ()) if a < f.end and f.start < b] if f.pattern == "ner" else None
        if not hits:
            out.append(f)
            continue
        chars = list(f.text)
        for a, b in hits:
            for i in range(max(a, f.start), min(b, f.end)):
                chars[i - f.start] = "\0"
        out += [_with(f, start=f.start + m.start(), end=f.start + m.end()) for m in _NAME_PIECE.finditer("".join(chars))
                if any(c.isalpha() for c in m.group())]
    return out


def _apply(text, pieces):
    out, pos = [], 0
    for s, e, t, *_ in sorted(pieces, key=lambda p: p[0]):
        out += (text[pos:s], t)
        pos = e
    out.append(text[pos:])
    return "".join(out)


def _b(text, i):
    return len(text[:i].encode("utf-8", "surrogatepass"))


_B64_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/_-]{4,}={0,2}[ \t]*\r?")


def _safe_cut(text, i):
    """Move a cut point forward so it never splits a token or a multi-line base64 block."""
    n = len(text)
    while i < n and not text[i].isspace():
        i += 1
    while i < n and text[i] in "\r\n":
        ls = text.rfind("\n", 0, i) + 1
        ns = text.find("\n", i) + 1
        if ns == 0:
            break
        ne = text.find("\n", ns)
        ne = n if ne < 0 else ne
        if _B64_LINE.fullmatch(text[ls:i]) and _B64_LINE.fullmatch(text[ns:ne]):
            i = ne
        else:
            break
    return i


def _shape(v, keys=True):
    if isinstance(v, dict):
        return {k: _shape(x, keys) for k, x in v.items()} if keys else [_shape(x, keys) for x in v.values()]
    if isinstance(v, list):
        return [_shape(x, keys) for x in v]
    return "" if isinstance(v, str) else type(v).__name__


def _jsonl_line(line, keys):
    try:
        return _shape(json.loads(line), keys)
    except ValueError:
        return ("invalid", line)


def _structure(text, fmt, cfg):
    """What masking must not change: parsed shape (string values blanked) or the SQL text outside literals."""
    keys = not cfg.mask_keys
    if fmt == "json":
        return _shape(json.loads(text), keys)
    if fmt == "yaml":
        return _shape(list(yaml.safe_load_all(text)), keys)
    if fmt == "jsonl":
        return [_jsonl_line(l, keys) for l in text.splitlines() if l.strip()]
    return sql_skeleton(text, cfg.sql_dialect)


@dataclass
class _Iter:
    root: object
    lb: int  # start of new text in root.text (after back context)
    end: int  # end of the part emitted this iteration, in root.text
    base_bytes: int  # input byte offset of root.text[lb]
    encoding: str
    findings: list
    unresolved: list

    def bytes_at(self, i):
        return self.base_bytes + len(self.root.text[self.lb:i].encode(self.encoding, "surrogatepass"))


class _Reader:
    def __init__(self, stream, encoding):
        self.stream, self.eof = stream, False
        self.dec = codecs.getincrementaldecoder(encoding)("strict")

    def read(self, n):
        while True:
            data = self.stream.read(n)
            text = self.dec.decode(data, final=not data)
            if not data:
                self.eof = True
                return text
            if text:
                return text


class Engine:
    def __init__(self, catalog=None, s1=None, config=None, ner=None, values=None):
        self.catalog = catalog or Catalog.load()
        self.s1 = s1  # anything with ask(state, questions): KevClient, BedrockS1; None = patterns only
        self.ner = ner  # anything with find(texts) -> name spans per text: ner.SpacyNER; None = no NER
        self.values = values  # values.Values: listed values to mask, as well as (atop) or instead of (only) the rest
        self.config = config or Config()
        self.replacer = Replacer(self.config.locale, self.catalog.templates, self.config.hash_key)

    # --- scanning ---

    def scan(self, text, fmt="text"):
        """Build the encoding tree and resolve catalog findings. Returns (root, findings, unresolved)."""
        cfg = self.config
        root, notes = build(text, fmt, cfg.max_depth, cfg.max_decoded_factor * max(len(text), cfg.chunk_size), cfg.sql_dialect)
        only = self.values is not None and self.values.only
        patterns = [] if only else self.catalog.patterns
        rank = {"values": -1, **{p.id: i for i, p in enumerate(patterns)}}  # listed values win ties
        cands = []
        for node in root.walk():
            found = [Finding(p.category, p.id, node, s, e) for p in patterns for s, e in p.finditer(node.text)]
            if found:
                allowed = self.catalog.allowed(node.text)
                cands += [f for f in found if not allowed(f.start, f.end)]
            if self.values:  # listed on purpose: the allowlist does not apply
                cands += [Finding(c, "values", node, s, e, listed=v) for s, e, c, v in self.values.finditer(node.text)]
        if self.ner and not only and NAME in self.catalog.categories:
            cands += self._ner(root)
        for f in cands:
            self._push_down(f)
        cands = _yield_to_patterns([f for f in cands if f.pattern != "ner" or _decoded_name(f)])
        by_node = {}
        for f in sorted(cands, key=lambda f: (f.start - f.end, rank.get(f.pattern, len(rank)), f.start)):
            kept = by_node.setdefault(f.node, [])
            if not any(k.start < f.end and f.start < k.end for k in kept):
                kept.append(f)
        findings = [f for fs in by_node.values() for f in fs]
        for f in findings:
            f.src = _src(f.node, f.start, f.end)
        # an outer match that straddles an escape (e.g. "nbob@x" across "\nbob@x") yields to the decoded match
        inner = [f.src for f in findings if not f.straddle]
        findings = [f for f in findings if not (f.straddle and any(a < f.src[1] and f.src[0] < b for a, b in inner))]
        covering = [f for f in findings if f.covers]
        if covering:  # findings inside regions a covering finding replaces are replaced with it
            findings = [f for f in findings if f.covers or not any(c.node is not f.node and c.src[0] <= f.src[0] and f.src[1] <= c.src[1] for c in covering)]
        findings.sort(key=lambda f: f.src)
        unresolved = [Unresolved(reason, _src(n, 0, len(n.text)), node=n) for n, reason in notes]
        return root, findings, unresolved

    def _ner(self, root):
        """Person names from the NER model, run on the text of every layer outside mapping keys, so a value is read
        with its context (a JSON string with its field name). Only spans that map onto decoded text are kept
        (_decoded_name): on bench/names this scored higher than blanking each layer's decoded regions."""
        nodes = [n for n in _not_keys(root) if any(c.isalpha() for c in n.text)]
        out = []
        for n, spans in zip(nodes, self.ner.find([n.text for n in nodes])):
            allowed = self.catalog.allowed(n.text)
            out += [Finding(NAME, "ner", n, s, e) for s, e in spans if not allowed(s, e)]
        return out

    @staticmethod
    def _push_down(f):
        node, s, e = f.node, f.start, f.end
        while True:
            hits = _overlapping_children(node, s, e)
            if not hits:
                break
            if len(hits) == 1 and hits[0].start <= s and e <= hits[0].end:
                m = hits[0].from_parent(s, e)
                if m is None:
                    f.straddle = True
                    break
                node, (s, e) = hits[0], m
                continue
            if all(s <= c.start and c.end <= e for c in hits):
                f.covers = True  # e.g. a whole JWT: replaced at this level, its decoded segments with it
            else:
                f.straddle = True
            break
        f.node, f.start, f.end = node, s, e

    def blocked(self, f):
        """Why a finding cannot be replaced, or None."""
        if f.straddle:
            return "overlaps the boundary of an encoded region"
        n = f.node
        while n is not None:
            if n.key and not self.config.mask_keys:
                return "inside a mapping key; keys are not replaced"
            if n.style.get("scan_only"):
                return "inside a region that cannot be re-encoded (for example a folded YAML scalar)"
            n = n.parent
        if f.node.parent is None and f.node.codec != "text":
            return "outside a string value (for example in a comment)"
        return None

    # --- iteration with read-ahead ---

    def iterate(self, stream, fmt="text", encoding="utf-8"):
        """Yield one _Iter per emitted slice of the input. `stream` is a binary file object."""
        if fmt not in FORMATS:
            raise ValueError(f"format {fmt!r} not supported (supported: {', '.join(FORMATS)})")
        if fmt == "sql" and self.config.sql_dialect not in SQL_DIALECTS:
            raise ValueError(f"--format sql needs --sql-dialect ({', '.join(SQL_DIALECTS)})")
        cfg = self.config
        reader = _Reader(stream, encoding)
        buf, ends = "", []

        def pull(size=cfg.chunk_size):
            nonlocal buf
            piece = reader.read(size)
            if piece:
                buf += piece
                ends.append(len(buf))

        if fmt in STREAMING:
            pull()
            pull()
        else:
            data = stream.read(cfg.max_document + 1)
            if len(data) > cfg.max_document:
                raise ValueError(f"{fmt} input exceeds --max-document ({cfg.max_document} bytes)")
            buf, reader.eof = data.decode(encoding), True
            ends = [len(buf)]
        back, base_bytes = "", 0
        while buf:
            limit = ends[0]
            while not reader.eof and ends[-1] <= limit:
                pull()
            extra = 0
            while True:
                lb = len(back)
                root, findings, unresolved = self.scan(back + buf, fmt)
                end, touches = self._emit_end(root, fmt, findings, lb, lb + limit, reader.eof)
                if touches and extra < cfg.max_region:
                    step = max(cfg.chunk_size, extra)  # double the buffer each time, so long statements rescan O(log n) times
                    pull(step)
                    extra += step
                    continue
                break
            keep = lambda src, node: lb <= src[0] < end and (node is None or _top(node).start >= lb or _top(node) is root)
            findings = [f for f in findings if keep(f.src, f.node)]
            unresolved = [u for u in unresolved if keep(u.src, u.node)]
            if touches:
                unresolved.append(Unresolved("possible_truncation: a match or encoded region reaches the read limit", (end, end)))
            yield _Iter(root, lb, end, base_bytes, encoding, findings, unresolved)
            n = end - lb
            base_bytes += len(buf[:n].encode(encoding, "surrogatepass"))
            back = (back + buf[:n])[-cfg.back_context:] if fmt == "text" else ""
            buf = buf[n:]
            ends = [e - n for e in ends if e > n]

    @staticmethod
    def _cut(root, fmt, i):
        """First position >= i where this format may be split: never inside a token, JSONL line or SQL statement."""
        text = root.text
        if fmt == "text":
            return _safe_cut(text, i)
        if fmt == "jsonl":
            return i if i == 0 or text[i - 1:i] == "\n" else (text.find("\n", i) + 1 or len(text))
        if fmt == "sql":
            return next((p for p in root.style.get("safe", []) if p >= i), len(text))
        return len(text)

    def _emit_end(self, root, fmt, findings, lb, limit, eof):
        text, end = root.text, limit
        while True:
            new = self._cut(root, fmt, end)
            for c in root.children:
                if lb <= c.start < new < c.end:
                    new = c.end
            for f in findings:
                if lb <= f.src[0] < new < f.src[1]:
                    new = f.src[1]
            if new == end:
                break
            end = new
        end = min(end, len(text))
        return end, end >= len(text) and not eof

    # --- rendering ---

    def _repl(self, mode):
        """synthetic, placeholder, indexed and hash render the catalog's templates; unmask looks tokens up in the keymap;
        internal is the fixed [PII_X] marker S1 checks use."""
        if mode == "internal":
            return lambda f: placeholder(f.category)
        return lambda f: self.replacer(f.category, f.value, mode)

    @staticmethod
    def _check_encodable(f, repl):
        """Raise EncodeError if the replacement cannot be written through every segment layer above it."""
        t, n = repl(f), f.node
        while n.parent is not None and n.enc is not None:
            if n.codec == "yaml_scalar" and n.style["style"] == "plain":
                break  # plain scalars are requoted when needed; block layers (base64) always encode
            t = encode_piece(n, t)
            n = n.parent

    @classmethod
    def render(cls, node, lo, hi, findings, repl):
        """node.text[lo:hi] with `findings` (at or below `node`) replaced and every edited layer re-encoded."""
        return _apply(node.text[lo:hi], cls.edits(node, lo, hi, findings, repl))

    @staticmethod
    def edits(node, lo, hi, findings, repl):
        """The edits render makes to node.text[lo:hi]: (start, end, replacement) relative to lo, at node's level."""
        by_node, dirty, kids = {}, set(), {}
        for f in findings:
            by_node.setdefault(f.node, []).append(f)
            n = f.node
            while n is not None and n not in dirty:
                dirty.add(n)
                if n.parent is not None:
                    kids.setdefault(n.parent, []).append(n)
                n = n.parent

        def pieces(n, lo, hi):
            """Edits (start, end, text, whole) in n.text coordinates. Segment layers pass their edits up piece by
            piece, so every unchanged character keeps its original encoding at every level. A replacement value
            is encoded as the region encodes each character; a `whole` piece, a re-encoded Base64 block or plain
            scalar, as the span it replaces did (Base64 padding in a URL stays %3D next to a literal '=')."""
            ps = [(f.start, f.end, repl(f), False) for f in by_node.get(n, ()) if lo <= f.start and f.end <= hi]
            for c in kids.get(n, ()):
                if c.start < lo or c.end > hi:
                    continue
                inner = pieces(c, 0, len(c.text))
                if c.enc is None:
                    ps.append((c.start, c.end, encode_block(c, _apply(c.text, inner)), True))
                elif c.codec == "yaml_scalar" and c.style["style"] == "plain":
                    ps.append((c.start, c.end, encode_yaml_plain(c, _apply(c.text, inner)), True))
                else:
                    ps += [(c.start + a, c.start + b, encode_piece(c, t, (s, e) if whole else None), whole)
                           for (s, e, t, whole) in inner for a, b in [c.enc_span(s, e)]]
            return ps

        return [(s - lo, e - lo, t) for s, e, t, _ in pieces(node, lo, hi)]

    # --- S1 residual check and optional localization ---

    def _s1_targets(self, it):
        yield it.root, it.lb, it.end
        for n in it.root.walk():
            if n.parent is not None and DEFS[n.codec]["opaque"] and it.lb <= _top(n).start < it.end:
                yield n, 0, len(n.text)

    def s1_check(self, it, findings):
        """Ask the S1 model about each window after placeholder masking. Returns (extra findings, unresolved)."""
        cfg, cats = self.config, self.catalog.categories
        extra, unresolved = [], []
        for node, lo, hi in self._s1_targets(it):
            for ws, we in s1mod.windows(node.text[lo:hi], cfg.s1_window, cfg.s1_overlap):
                ws, we = lo + ws, lo + we
                try:
                    masked = self.render(node, ws, we, findings, lambda f: placeholder(f.category))
                except EncodeError:
                    masked = node.text[ws:we]
                try:
                    probs = s1mod.presence(self.s1, [masked], cats)[0]
                except KevError as e:
                    unresolved.append(Unresolved(f"S1 call failed: {e}", _src(node, ws, we), node=node))
                    continue
                positive = [c for c in cats if probs[c] >= cfg.threshold(c)]
                if positive and cfg.localize:
                    try:
                        spans, unres = s1mod.locate(self.s1, node.text[ws:we], positive, cfg)
                    except KevError as e:
                        spans, unres = [], [(c, f"S1 call failed: {e}") for c in positive]
                    taken = [f for f in findings + extra if f.node is node]
                    for c, s, e, score in spans:
                        s, e = ws + s, ws + e
                        if not any(k.start < e and s < k.end for k in taken):
                            f = Finding(c, "s1", node, s, e, score, _src(node, s, e))
                            extra.append(f)
                            taken.append(f)
                    for c, reason in unres:
                        unresolved.append(Unresolved(reason, _src(node, ws, we), c, node))
                elif positive:
                    for c in positive:
                        unresolved.append(Unresolved("S1 model reports remaining PII", _src(node, ws, we), c, node, probs[c]))
        return extra, unresolved

    # --- reports ---

    @staticmethod
    def finding_dict(f, it):
        chain, n = [], f.node
        while n.parent is not None:
            chain.append(n)
            n = n.parent
        path = []
        for n in reversed(chain):
            p = n.parent
            rng = [it.bytes_at(n.start), it.bytes_at(n.end)] if p.parent is None else [_b(p.text, n.start), _b(p.text, n.end)]
            path.append({"codec": n.codec, "range": rng, **({"at": n.at} if n.at is not None else {})})
        d = {"category": f.category, "pattern": f.pattern, "level": f.node.level,
             "source": [it.bytes_at(f.src[0]), it.bytes_at(f.src[1])], "path": path,
             "span": [_b(f.node.text, f.start), _b(f.node.text, f.end)] if f.node.parent else [it.bytes_at(f.start), it.bytes_at(f.end)]}
        if f.score is not None:
            d["score"] = round(f.score, 4)
        return d

    @staticmethod
    def unresolved_dict(u, it):
        d = {"reason": u.reason, "source": [it.bytes_at(u.src[0]), it.bytes_at(u.src[1])]}
        if u.category:
            d["category"] = u.category
        if u.score is not None:
            d["score"] = round(u.score, 4)
        return d

    # --- modes ---

    def detect(self, stream, fmt="text", encoding="utf-8"):
        """Yield report records: {"type": "finding"|"unresolved"|"summary", ...}."""
        nf = nu = 0
        warnings = [] if self.s1 else ["no S1 model configured: only catalog patterns were applied"]
        for it in self.iterate(stream, fmt, encoding):
            extra, unres = self.s1_check(it, it.findings) if self.s1 else ([], [])
            for f in sorted(it.findings + extra, key=lambda f: f.src):
                nf += 1
                yield {"type": "finding", **self.finding_dict(f, it)}
            for u in it.unresolved + unres:
                nu += 1
                yield {"type": "unresolved", **self.unresolved_dict(u, it)}
        yield {"type": "summary", "status": "incomplete" if nu else "complete", "findings": nf, "unresolved": nu,
               "warnings": warnings}

    def mask(self, stream, out, fmt="text", encoding="utf-8", replace=None, on_chunk=None):
        """Write masked text to the binary stream `out`. Returns the summary record; report records in .records.
        on_chunk(it, replaced, unresolved, edits), if given, sees each chunk's findings and edits (see edits)."""
        cfg = self.config
        repl = self._repl(replace or cfg.replace)
        records, nf, nu, stopped = [], 0, 0, False
        for it in self.iterate(stream, fmt, encoding):
            ok, unres = [], list(it.unresolved)
            for f in it.findings:
                self.replacer.avoid.add(f.text)
                why = self.blocked(f)
                if why is None:
                    try:
                        self._check_encodable(f, repl)
                    except EncodeError as e:
                        why = str(e)
                if why:
                    unres.append(Unresolved(why, f.src, f.category, f.node))
                else:
                    ok.append(f)
            edits = self.edits(it.root, it.lb, it.end, ok, repl)
            text = _apply(it.root.text[it.lb:it.end], edits)
            if fmt != "text" and ok:
                try:
                    if _structure(text, fmt, cfg) != _structure(it.root.text[it.lb:it.end], fmt, cfg):
                        raise ValueError
                except (ValueError, yaml.YAMLError):
                    unres.append(Unresolved("output failed structural validation", (it.lb, it.end)))
            if on_chunk:
                on_chunk(it, ok, unres, edits)
            for f in ok:
                nf += 1
                records.append({"type": "finding", **self.finding_dict(f, it)})
            for u in unres:
                nu += 1
                records.append({"type": "unresolved", **self.unresolved_dict(u, it)})
            if unres and not cfg.partial:
                stopped = True
                break
            out.write(text.encode(encoding))
        summary = {"type": "summary", "status": "incomplete" if nu else "complete", "findings": nf, "unresolved": nu,
                   "output": "stopped" if stopped else "written", "warnings": self.replacer.warnings}
        self.records = records + [summary]
        return summary

    def mask_text(self, text, fmt="text", replace=None):
        """Convenience for strings: returns (masked text or None if stopped, summary)."""
        out = io.BytesIO()
        summary = self.mask(io.BytesIO(text.encode("utf-8")), out, fmt, "utf-8", replace)
        return (None if summary["output"] == "stopped" else out.getvalue().decode("utf-8")), summary


_TOKENS_MEM = 1 << 28  # RE2's default 8 MiB fits about 20k tokens; this fits well over 100k


def unmasker(tokens, config=None):
    """An engine whose mask() puts back the originals of a keymap's tokens ({token: original}), re-encoding every
    layer like mask does. Tokens in keys are restored too; a token that cannot be is left in place and reported."""
    catalog = Catalog({"schema": 1, "categories": ["token"], "patterns": []})
    if tokens:
        o = re2.Options()
        o.max_mem = _TOKENS_MEM
        rx = re2.compile("|".join(re2.escape(t) for t in sorted(tokens, key=len, reverse=True)), o)
        catalog.patterns.append(Pattern({"id": "keymap", "category": "token"}, rx, 0))
    engine = Engine(catalog, config=_with(config or Config(), replace="unmask", mask_keys=True, partial=True))
    engine.replacer.owner = dict(tokens)
    return engine
