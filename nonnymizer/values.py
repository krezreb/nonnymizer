"""Values to mask, listed by category in a YAML or JSON file (--values): names, addresses or any other text known to
be PII. They are searched in every decoded layer, like catalog patterns, exactly or fuzzily (ignoring case, accents,
whitespace, line breaks and commas), and never inside a longer word. rust/src/values.rs implements the same rules."""

import unicodedata

import re2
import yaml

from .layers import yaml_problem

MODES = ("atop", "only")  # atop: as well as the catalog and NER; only: instead of them
MATCHES = ("exact", "fuzzy")
_CATEGORY = re2.compile(r"[a-z][a-z0-9_]*")


def _word(c):
    """Letters, digits and marks, as [\\p{L}\\p{N}\\p{M}] in values.rs."""
    return unicodedata.category(c)[0] in "LNM"


def _space(c):
    """Unicode White_Space, as Rust's char::is_whitespace (str.isspace also takes U+001C to U+001F)."""
    return c.isspace() and not "\x1c" <= c <= "\x1f"


def fold(text):
    """The fuzzy form of text, and for each of its characters the index in text of the character it comes from:
    canonical decomposition, without marks (accents), in lower case, without whitespace and commas."""
    out, idx = [], []
    for i, c in enumerate(text):
        if c < "\x80":
            if c != "," and not _space(c):
                out.append(c.lower())
                idx.append(i)
            continue
        for d in unicodedata.normalize("NFD", c):
            for low in d.lower():
                if low != "," and not _space(low) and unicodedata.category(low)[0] != "M":
                    out.append(low)
                    idx.append(i)
    return "".join(out), idx


class Values:
    def __init__(self, listed, match="exact", mode="atop"):
        """listed: {category: [value, ...]}. match: exact or fuzzy. mode: atop or only."""
        if match not in MATCHES:
            raise ValueError(f"values match must be one of {', '.join(MATCHES)}")
        if mode not in MODES:
            raise ValueError(f"values mode must be one of {', '.join(MODES)}")
        self.fuzzy, self.only = match == "fuzzy", mode == "only"
        self.listed = {}  # the searched form of each value -> (category, the value as listed)
        for cat, vals in listed.items():
            for v in vals:
                k = fold(v)[0] if self.fuzzy else v
                if not k:
                    raise ValueError(f"values: {cat}: {v!r} is empty{' once folded' if self.fuzzy else ''}")
                if self.listed.setdefault(k, (cat, v))[0] != cat:
                    raise ValueError(f"values: {v!r} is listed under both {self.listed[k][0]} and {cat}")
        self.keys = sorted(self.listed, key=lambda k: (-len(k), k))  # longest first
        self.rx = re2.compile("|".join(re2.escape(k) for k in self.keys)) if self.keys else None

    @classmethod
    def parse(cls, text, match="exact", mode="atop"):
        """From YAML or JSON (JSON is YAML): a mapping of category to a list of values. Every value is read as
        written, so 75000 or 2026-01-01 stay text."""
        try:
            data = yaml.load(text, Loader=yaml.BaseLoader)
        except yaml.YAMLError as e:
            raise ValueError(f"values: not valid YAML or JSON{yaml_problem(e)}") from None
        data = {} if data is None else data
        if not isinstance(data, dict) or not all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in data.values()):
            raise ValueError("values: expected a mapping of category to a list of values, such as person_name: [Jane Doe]")
        bad = [c for c in data if not _CATEGORY.fullmatch(c)]
        if bad:
            raise ValueError(f"values: invalid category {bad[0]!r} (use lower case letters, digits and _)")
        return cls(data, match, mode)

    @classmethod
    def load(cls, path, match="exact", mode="atop"):
        with open(path, encoding="utf-8") as f:
            return cls.parse(f.read(), match, mode)

    def finditer(self, text):
        """(start, end, category, value as listed) of listed values in text, left to right: at each position the
        longest value that is not glued to a letter, digit or mark on either side."""
        if self.rx is None:
            return
        hay, idx = fold(text) if self.fuzzy else (text, None)
        pos = 0
        while pos <= len(hay):
            # each search(hay, pos) would encode hay again: walk one finditer while its next match is the next search's
            for m in self.rx.finditer(hay, pos):
                s, pos = m.start(), m.start() + 1
                for k in (m.group(), *self.keys):  # the regex's pick is the longest value here; the rest if it is glued
                    span = hay.startswith(k, s) and self._span(text, idx, len(hay), s, s + len(k))
                    if span:
                        yield (*span, *self.listed[k])
                        pos = s + len(k)
                        break
                if pos != m.end():
                    break
            else:
                return

    @staticmethod
    def _span(text, idx, n, s, e):
        """The range in text of hay[s:e], or None if it is glued to a word or cuts a character's folded form."""
        if idx is not None:
            if (s and idx[s - 1] == idx[s]) or (e < n and idx[e] == idx[e - 1]):
                return None
            s, e = idx[s], idx[e - 1] + 1
        if (s and _word(text[s - 1])) or (e < len(text) and _word(text[e])):
            return None
        return s, e
