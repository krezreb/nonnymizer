"""Engine: chunked reading with read-ahead, scanning every encoding layer, resolving findings, detect and mask."""

import codecs
import io
import json
import re
from collections import Counter
from dataclasses import dataclass, field

import yaml

from . import s1 as s1mod
from .catalog import Catalog
from .kev import KevError
from .layers import DEFS, EncodeError, build, encode_block, encode_piece, encode_yaml_plain

EMAIL, IPV4, IPV6, NAME, ADDRESS = "email", "ipv4", "ipv6", "person_name", "postal_address"
FORMATS = ("text", "json", "yaml")


@dataclass
class Config:
    chunk_size: int = 12288  # bytes read per chunk
    back_context: int = 1024  # characters kept before the cursor for anchors and context
    max_region: int = 1 << 20  # how far a chunk may be extended to finish an encoded region or a match
    max_depth: int = 4
    max_decoded_factor: int = 8  # decoded bytes per scan, as a multiple of the scanned text
    max_document: int = 256 << 20  # json and yaml are read whole
    replace: str = "synthetic"  # or "placeholder"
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

    @property
    def text(self):
        return self.node.text[self.start:self.end]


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


class Replacer:
    """Consistent synthetic values per (category, exact value) within one run. Mapping stays in memory."""

    def __init__(self, locale):
        self.warnings = []
        if locale not in LOCALES:
            self.warnings.append(f"locale {locale!r} not supported; names and addresses use 'en' (supported: {', '.join(LOCALES)})")
            locale = "en"
        self.firsts, self.lasts, self.addr_fmt, self.streets, self.cities = LOCALES[locale]
        self.mapping, self.used, self.avoid, self.counts = {}, set(), set(), Counter()

    def __call__(self, category, value):
        key = (category, value)
        if key not in self.mapping:
            for _ in range(10_000):
                i = self.counts[category]
                self.counts[category] += 1
                new = self._make(category, i, value)
                if new not in self.used and new not in self.avoid:
                    break
            else:
                raise RuntimeError(f"synthetic {category} pool exhausted")
            self.used.add(new)
            self.mapping[key] = new
        return self.mapping[key]

    def _make(self, category, i, value):
        if category == EMAIL:
            return f"user{i + 1}@example.com"
        if category == IPV4:
            if i >= 254 * len(_TEST_NETS):
                raise RuntimeError("synthetic ipv4 pool exhausted")
            return f"{_TEST_NETS[i // 254]}.{i % 254 + 1}"
        if category == IPV6:
            return f"2001:db8::{i + 1:x}"
        if category == NAME:
            # ponytail: 64 first+last combinations before repeats are skipped; grow the lists if runs need more
            first, last = self.firsts[i % len(self.firsts)], self.lasts[(i // len(self.firsts)) % len(self.lasts)]
            return first if len(value.split()) == 1 else f"{first} {last}"
        if category == ADDRESS:
            n = len(self.streets) * len(self.cities)
            return self.addr_fmt.format(n=i // n + 1, street=self.streets[i % len(self.streets)],
                                        city=self.cities[(i // len(self.streets)) % len(self.cities)])
        return placeholder(category)  # categories without a generator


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


def _apply(text, pieces):
    for s, e, t in sorted(pieces, key=lambda p: p[0], reverse=True):
        text = text[:s] + t + text[e:]
    return text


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


def _shape(v):
    if isinstance(v, dict):
        return {k: _shape(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_shape(x) for x in v]
    return "" if isinstance(v, str) else type(v).__name__


def _parse(text, fmt):
    return json.loads(text) if fmt == "json" else list(yaml.safe_load_all(text))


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
    def __init__(self, catalog=None, s1=None, config=None):
        self.catalog = catalog or Catalog.load()
        self.s1 = s1  # anything with ask(state, questions): KevClient, BedrockS1; None = patterns only
        self.config = config or Config()
        self.replacer = Replacer(self.config.locale)

    # --- scanning ---

    def scan(self, text, fmt="text"):
        """Build the encoding tree and resolve catalog findings. Returns (root, findings, unresolved)."""
        cfg = self.config
        root, notes = build(text, fmt, cfg.max_depth, cfg.max_decoded_factor * max(len(text), cfg.chunk_size))
        rank = {p.id: i for i, p in enumerate(self.catalog.patterns)}
        cands = []
        for node in root.walk():
            found = [Finding(p.category, p.id, node, s, e) for p in self.catalog.patterns for s, e in p.finditer(node.text)]
            if found:
                allowed = self.catalog.allowed(node.text)
                cands += [f for f in found if not allowed(f.start, f.end)]
        for f in cands:
            self._push_down(f)
        by_node = {}
        for f in sorted(cands, key=lambda f: (f.start - f.end, rank[f.pattern], f.start)):
            kept = by_node.setdefault(f.node, [])
            if not any(k.start < f.end and f.start < k.end for k in kept):
                kept.append(f)
        findings = [f for fs in by_node.values() for f in fs]
        for f in findings:
            f.src = _src(f.node, f.start, f.end)
        findings.sort(key=lambda f: f.src)
        unresolved = [Unresolved(reason, _src(n, 0, len(n.text)), node=n) for n, reason in notes]
        return root, findings, unresolved

    @staticmethod
    def _push_down(f):
        node, s, e = f.node, f.start, f.end
        while True:
            hit = next((c for c in node.children if c.start < e and s < c.end), None)
            if hit is None:
                break
            m = hit.from_parent(s, e) if hit.start <= s and e <= hit.end else None
            if m is None:
                f.straddle = True
                break
            node, (s, e) = hit, m
        f.node, f.start, f.end = node, s, e

    @staticmethod
    def blocked(f):
        """Why a finding cannot be replaced, or None."""
        if f.straddle:
            return "overlaps the boundary of an encoded region"
        n = f.node
        while n is not None:
            if n.key:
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
        cfg = self.config
        reader = _Reader(stream, encoding)
        buf, ends = "", []

        def pull():
            nonlocal buf
            piece = reader.read(cfg.chunk_size)
            if piece:
                buf += piece
                ends.append(len(buf))

        if fmt == "text":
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
                end, touches = self._emit_end(root, findings, lb, lb + limit, reader.eof)
                if touches and extra < cfg.max_region:
                    pull()
                    extra += cfg.chunk_size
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
    def _emit_end(root, findings, lb, limit, eof):
        text, end = root.text, limit
        while True:
            new = _safe_cut(text, end)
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
        if mode == "placeholder":
            return lambda f: placeholder(f.category)
        return lambda f: self.replacer(f.category, f.text)

    @staticmethod
    def render(node, lo, hi, findings, repl):
        """node.text[lo:hi] with `findings` (at or below `node`) replaced and every edited layer re-encoded."""
        by_node, dirty = {}, set()
        for f in findings:
            by_node.setdefault(f.node, []).append(f)
            n = f.node
            while n is not None and n not in dirty:
                dirty.add(n)
                n = n.parent

        def pieces(n, lo, hi):
            """Edits in n.text coordinates. Segment layers pass their edits up piece by piece, so every
            unchanged character keeps its original encoding at every level."""
            ps = [(f.start, f.end, repl(f)) for f in by_node.get(n, ()) if lo <= f.start and f.end <= hi]
            for c in n.children:
                if c not in dirty or c.start < lo or c.end > hi:
                    continue
                inner = pieces(c, 0, len(c.text))
                if c.enc is None:
                    ps.append((c.start, c.end, encode_block(c, _apply(c.text, inner))))
                elif c.codec == "yaml_scalar" and c.style["style"] == "plain":
                    ps.append((c.start, c.end, encode_yaml_plain(c, _apply(c.text, inner))))
                else:
                    ps += [(c.start + c.enc[s], c.start + c.enc[e], encode_piece(c, t)) for s, e, t in inner]
            return ps

        return _apply(node.text[lo:hi], [(s - lo, e - lo, t) for s, e, t in pieces(node, lo, hi)])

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
             "span": [_b(f.node.text, f.start), _b(f.node.text, f.end)]}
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

    def mask(self, stream, out, fmt="text", encoding="utf-8", replace=None):
        """Write masked text to the binary stream `out`. Returns the summary record; report records in .records."""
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
                        self.render(it.root, it.lb, it.end, [f], repl)
                    except EncodeError as e:
                        why = str(e)
                if why:
                    unres.append(Unresolved(why, f.src, f.category, f.node))
                else:
                    ok.append(f)
            text = self.render(it.root, it.lb, it.end, ok, repl)
            if fmt != "text":
                try:
                    if _shape(_parse(text, fmt)) != _shape(_parse(it.root.text, fmt)):
                        raise ValueError
                except (ValueError, yaml.YAMLError):
                    unres.append(Unresolved("output failed structural validation", (0, len(it.root.text))))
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
