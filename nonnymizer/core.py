"""Detection, span resolution and synthetic replacement. Plain text only for now.

Spans are zero-based, half-open Python string offsets into the decoded input.
"""

import ipaddress
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field

from .kev import KevError

EMAIL, IPV4, IPV6, NAME, ADDRESS = "email", "ipv4", "ipv6", "person_name", "postal_address"
FORMATS = ("text",)


@dataclass
class Finding:
    category: str
    start: int
    end: int
    detector: str
    score: float | None = None
    text: str = field(default="", repr=False)  # raw PII: kept in memory, never serialized

    def to_dict(self):
        d = asdict(self)
        del d["text"]
        return d


@dataclass
class Unresolved:
    category: str
    start: int
    end: int
    reason: str

    def to_dict(self):
        return asdict(self)


@dataclass
class Result:
    status: str  # "complete" or "incomplete"
    findings: list
    unresolved: list
    warnings: list
    text: str | None = None  # anonymized output; None unless complete or partial output was requested

    def to_dict(self):
        return {
            "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "unresolved": [u.to_dict() for u in self.unresolved],
            "warnings": self.warnings,
        }


@dataclass
class Config:
    # ponytail: characters approximate the S1 model's ~384-token training length (Kev) for Latin scripts; switch to the S1 tokenizer if CJK chunks run long
    chunk_chars: int = 1500
    overlap_chars: int = 200
    presence: bool = True  # False = score candidate spans directly, without the presence question
    presence_threshold: float = 0.5
    span_threshold: float = 0.5
    max_window: int = 6  # longest candidate span, in words
    max_questions: int = 2000  # candidate questions per chunk and category
    locale: str = "en"
    partial: bool = False


# --- pattern detectors ---

_EMAIL = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\w)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?![\w:])")


def find_patterns(text):
    out = []
    for m in _EMAIL.finditer(text):
        local, domain = m.group().split("@")
        labels = domain.split(".")
        if local[0] == "." or local[-1] == "." or ".." in local:
            continue
        if any(not l or l[0] == "-" or l[-1] == "-" for l in labels) or not (labels[-1].isalpha() and len(labels[-1]) > 1):
            continue
        out.append(Finding(EMAIL, m.start(), m.end(), "pattern", text=m.group()))
    for m in _IPV4.finditer(text):
        try:
            ipaddress.IPv4Address(m.group())
        except ValueError:
            continue
        out.append(Finding(IPV4, m.start(), m.end(), "pattern", text=m.group()))
    for m in _IPV6.finditer(text):
        cand = m.group().rstrip(".")
        if cand.count(":") < 2 or not re.search(r"[0-9A-Fa-f]", cand):
            continue
        try:
            ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        out.append(Finding(IPV6, m.start(), m.start() + len(cand), "pattern", text=cand))
    return out


# --- chunking and S1 localization ---

def chunks(text, size, overlap):
    """Yield (start, end) windows of at most `size` chars, cut at whitespace where possible."""
    start, n = 0, len(text)
    while start < n:
        end = min(n, start + size)
        if end < n:
            cut = max(text.rfind(" ", start + size // 2, end), text.rfind("\n", start + size // 2, end))
            if cut > start:
                end = cut
        yield start, end
        if end >= n:
            return
        nxt = max(end - overlap, start + 1)
        while nxt < end and not text[nxt - 1].isspace():  # don't start mid-word
            nxt += 1
        start = nxt


_WORD = re.compile(r"\w+(?:['’.-]\w+)*")
_PRESENCE = {
    NAME: "Does this text contain a person's name?",
    ADDRESS: "Does this text contain a postal address?",
}
_TARGET = {NAME: "a person's full name", ADDRESS: "a complete postal address"}


def locate(client, text, start, end, cfg):
    """Find names and addresses in text[start:end] with the S1 model. Returns (findings, unresolved)."""
    chunk = text[start:end]
    cats = [NAME, ADDRESS]
    if cfg.presence:
        ans = client.ask(chunk, {c: {"type": "noul", "instructions": _PRESENCE[c]} for c in cats})
        cats = [c for c in cats if ans[c]["noul"] >= cfg.presence_threshold]
    words = [m.span() for m in _WORD.finditer(chunk)]
    windows = [(words[i][0], words[j][1]) for i in range(len(words)) for j in range(i, min(i + cfg.max_window, len(words)))]
    findings, unresolved = [], []
    for c in cats:
        if len(windows) > cfg.max_questions:
            unresolved.append(Unresolved(c, start, end, f"{len(windows)} candidates exceed question budget {cfg.max_questions}"))
            continue
        qs, spans = {}, {}
        for k, (s, e) in enumerate(windows):
            span = chunk[s:e]
            occurrence = chunk.count(span, 0, s) + 1
            qs[f"q{k}"] = {
                "type": "noul",
                "instructions": f"Is the text {json.dumps(span, ensure_ascii=False)} (occurrence {occurrence} of that exact string)"
                f" exactly {_TARGET[c]}, with no missing or extra words?",
            }
            spans[f"q{k}"] = (start + s, start + e)
        ans = client.ask(chunk, qs) if qs else {}
        hits = [Finding(c, s, e, "kev", ans[q]["noul"], text[s:e]) for q, (s, e) in spans.items() if ans[q]["noul"] >= cfg.span_threshold]
        if cfg.presence and not hits:
            unresolved.append(Unresolved(c, start, end, "S1 model reports this category present but accepted no span"))
        findings += hits
    return findings, unresolved


def resolve(findings):
    """Keep non-overlapping findings. Pattern detectors beat the S1 model; then higher score, then longer span.
    Overlapping S1 findings of different categories are reported as conflicts."""
    order = sorted(findings, key=lambda f: (f.detector == "kev", -(f.score or 1.0), f.start - f.end, f.start))
    kept, conflicts = [], []
    for f in order:
        clash = [k for k in kept if k.start < f.end and f.start < k.end]
        if not clash:
            kept.append(f)
        elif f.detector == "kev" and any(k.detector == "kev" and k.category != f.category for k in clash):
            conflicts.append(Unresolved(f.category, f.start, f.end, "overlaps a different-category S1 finding"))
    return sorted(kept, key=lambda f: f.start), conflicts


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

    def __init__(self, locale, avoid=()):
        self.warnings = []
        if locale not in LOCALES:
            self.warnings.append(f"locale {locale!r} not supported; names and addresses use 'en' (supported: {', '.join(LOCALES)})")
            locale = "en"
        self.firsts, self.lasts, self.addr_fmt, self.streets, self.cities = LOCALES[locale]
        self.mapping, self.used, self.avoid, self.counts = {}, set(), set(avoid), Counter()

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
        raise ValueError(category)


# --- engine ---

class Anonymizer:
    def __init__(self, classifier=None, config=None):
        self.classifier = classifier  # anything with ask(state, questions), normally an S1 client (KevClient); None = patterns only
        self.config = config or Config()

    def detect(self, text, format="text"):
        if format not in FORMATS:
            raise ValueError(f"format {format!r} not supported yet (supported: {', '.join(FORMATS)})")
        cfg = self.config
        found, unresolved, warnings = find_patterns(text), [], []
        if self.classifier is None:
            warnings.append("contextual detection disabled: person names and postal addresses were not checked")
        else:
            for s, e in chunks(text, cfg.chunk_chars, cfg.overlap_chars):
                try:
                    f, u = locate(self.classifier, text, s, e, cfg)
                except KevError as err:
                    f, u = [], [Unresolved(c, s, e, str(err)) for c in (NAME, ADDRESS)]
                found += f
                unresolved += u
        kept, conflicts = resolve(found)
        unresolved += conflicts
        status = "complete" if self.classifier is not None and not unresolved else "incomplete"
        return Result(status, kept, unresolved, warnings)

    def anonymize(self, text, format="text"):
        result = self.detect(text, format)
        if result.status != "complete" and not self.config.partial:
            return result
        rep = Replacer(self.config.locale, avoid={f.text for f in result.findings})
        out = text
        for f in reversed(result.findings):  # right to left keeps earlier offsets valid
            out = out[:f.start] + rep(f.category, f.text) + out[f.end:]
        result.warnings += rep.warnings
        result.text = out
        return result
