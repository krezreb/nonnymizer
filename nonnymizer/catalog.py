"""Pattern catalog: load, validate, match, amend, save.

Patterns use the syntax shared by RE2 and the Rust `regex` crate and run on the `google-re2` binding, so
LLM-written patterns cannot backtrack catastrophically. Perl classes (`\\w`, `\\d`, `\\s`, `\\b`) are ASCII.
"""

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import date
from importlib.resources import files

import re2

_PKG = files(__package__)
SCHEMA = json.loads(_PKG.joinpath("catalog.schema.json").read_text())
DEFAULT_PATH = _PKG.joinpath("patterns.json")
CREDENTIALS_PATH = _PKG.joinpath("credentials.json")


class CatalogError(ValueError):
    pass


# --- validators: (text, start, end) -> end of the accepted value (<= end), or None.
# They check the value and its boundaries; only ipv6 ever shortens a match (a trailing ":port"). ---

def _email(text, s, e):
    local, _, domain = text[s:e].rpartition("@")
    labels = domain.split(".")
    if not local or local[0] == "." or local[-1] == "." or ".." in local:
        return None
    if any(not l or l[0] == "-" or l[-1] == "-" for l in labels):
        return None
    return e if labels[-1].isalpha() and len(labels[-1]) > 1 else None


def _ipv4(text, s, e):
    before, after = text[s - 1:s], text[e:e + 2]
    if before and (before.isalnum() or before == "." or (before == "/" and text[s - 2:s - 1].isalnum())):
        return None  # word/1.2.3.4 is a version string (Chrome/129.0.0.0)
    if after[:1].isalnum() or (after[:1] == "." and after[1:2].isdigit()):
        return None
    try:
        ipaddress.IPv4Address(text[s:e])
    except ValueError:
        return None
    return e


def _ipv6(text, s, e):
    before, after = text[s - 1:s], text[e:e + 1]
    if (before and (before.isalnum() or before in ":.")) or (after and (after.isalnum() or after == ":")):
        return None
    for end in (e, text.rfind(":", s, e)):  # second try: drop a trailing ":port" (ALB logs write ipv6:port)
        value = text[s:end]
        if end <= s or value.count(":") < 2 or (end < e and not text[end + 1:e].isdigit()):
            continue
        try:
            ipaddress.IPv6Address(value)
            return end
        except ValueError:
            pass
    return None


def _boundary(text, s, e, extra=""):
    before, after = text[s - 1:s], text[e:e + 1]
    return not ((before and (before.isalnum() or before in extra)) or (after and (after.isalnum() or after in extra)))


def _shorter(text, s, e, ok, seps=" .-"):
    """Try the full span, then drop trailing groups (at separators) up to three times."""
    for _ in range(4):
        if e <= s:
            return None
        if ok(text[s:e], e):
            return e
        cut = max(text.rfind(c, s, e) for c in seps)
        if cut <= s:
            return None
        e = cut
        while e > s and text[e - 1] in seps:
            e -= 1
    return None


def _phone(text, s, e):
    if not _boundary(text, s, e, "+"):
        return None
    return _shorter(text, s, e, lambda v, end: 8 <= sum(c.isdigit() for c in v) <= 15 and _boundary(text, s, end, "+"))


def _luhn_ok(digits):
    total = 0
    for k, d in enumerate(reversed(digits)):
        d = int(d)
        if k % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _luhn(text, s, e):
    if not _boundary(text, s, e, "-."):
        return None
    digits = [c for c in text[s:e] if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or not _luhn_ok(digits):
        return None
    return e


def iban_ok(value):
    v = value.replace(" ", "")
    if not (15 <= len(v) <= 34 and v[:2].isalpha() and v[2:4].isdigit() and v.isalnum() and v.isascii()):
        return False
    return int("".join(str(int(c, 36)) for c in v[4:] + v[:4])) % 97 == 1


def _iban(text, s, e):
    if not _boundary(text, s, e):
        return None
    return _shorter(text, s, e, lambda v, end: iban_ok(v) and _boundary(text, s, end), " ")


def _date(text, s, e):
    import datetime
    parts = re.split(r"[./-]", text[s:e])
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    if len(parts[0]) == 4:
        cands = [(parts[0], parts[1], parts[2])]
    else:
        cands = [(parts[2], parts[1], parts[0]), (parts[2], parts[0], parts[1])]  # D/M/Y or M/D/Y
    for y, m, d in cands:
        try:
            if 1900 <= int(y) <= 2100:
                datetime.date(int(y), int(m), int(d))
                return e
        except ValueError:
            pass
    return None


def _ssn(text, s, e):
    """US Social Security number: area 001-899 except 666, group 01-99, serial 0001-9999; not part of a longer
    number (1-800-55-1234)."""
    d = "".join(c for c in text[s:e] if c.isdigit())
    if len(d) != 9 or not _boundary(text, s, e, "-"):
        return None
    if d[:3] in ("000", "666") or d[0] == "9" or d[3:5] == "00" or d[5:] == "0000":
        return None
    return e


VALIDATORS = {"email": _email, "ipv4": _ipv4, "ipv6": _ipv6, "phone": _phone, "luhn": _luhn, "iban": _iban, "date": _date,
              "ssn": _ssn}


# --- minimal JSON Schema interpreter for the keywords catalog.schema.json uses ---

def check_schema(value, schema, root=SCHEMA, path="$"):
    """Return a list of error strings; empty when `value` conforms."""
    if "$ref" in schema:
        schema = root["$defs"][schema["$ref"].rsplit("/", 1)[1]]
    types = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
    t = schema.get("type")
    if t and (not isinstance(value, types[t]) or (t == "integer" and isinstance(value, bool))):
        return [f"{path}: expected {t}"]
    errs = []
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: must be one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errs.append(f"{path}: too short")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{path}: does not match {schema['pattern']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errs.append(f"{path}: needs at least {schema['minItems']} items")
        for i, v in enumerate(value):
            errs += check_schema(v, schema.get("items", {}), root, f"{path}[{i}]")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        errs += [f"{path}: missing {k}" for k in schema.get("required", []) if k not in value]
        extra = schema.get("additionalProperties")
        if extra is False:
            errs += [f"{path}: unknown key {k}" for k in value if k not in props]
        elif isinstance(extra, dict):
            for k, v in value.items():
                if k not in props:
                    errs += check_schema(v, extra, root, f"{path}.{k}")
        for k, v in value.items():
            if k in props:
                errs += check_schema(v, props[k], root, f"{path}.{k}")
    return errs


# --- replacement templates ---

TEMPLATE_VAR = re.compile(r"\{([a-z0-9_]+)\}")
# variables a synthetic template may use, per category; every category also has {n} (1, 2, 3, ...)
SYNTHETIC_VARS = {
    "email": {"local", "domain"},
    "ipv4": {"o1", "o2", "o3", "o4", "host8", "host16", "host24", "doc"},
    "ipv6": {"nhex"},
    "person_name": {"full", "first", "last"},
    "first_name": {"first"},
    "last_name": {"last"},
    "postal_address": {"address", "number", "street", "city"},
    "phone_number": {"digits"},
    "date_of_birth": {"date"},
    "payment_card": {"digits"},
    "iban": {"digits"},
    "ssn": {"digits"},
}
# variables taken from the original value; a template's counter runs separately for each combination of them
ORIGINAL_VARS = {"local", "domain", "o1", "o2", "o3", "o4"}


def template_errors(kind, category, template):
    """Hash templates take only {hash}, and need it: a token without it could not be told apart from another value's."""
    allowed = {"hash"} if kind == "hash" else {"n"} | (SYNTHETIC_VARS.get(category, set()) if kind == "synthetic" else set())
    errs = [f"replace.{kind}.{category}: unknown variable {{{v}}} (allowed: {', '.join(sorted(allowed))})"
            for v in TEMPLATE_VAR.findall(template) if v not in allowed]
    if kind == "hash" and "{hash}" not in template:
        errs.append(f"replace.hash.{category}: the template needs {{hash}}")
    return errs


# --- catalog ---

@dataclass
class Pattern:
    data: dict
    regex: object
    group: int  # 0, or the index of the `pii` group

    @property
    def id(self):
        return self.data["id"]

    @property
    def category(self):
        return self.data["category"]

    def finditer(self, text):
        """Yield validated (start, end) PII spans. Zero-length matches are skipped."""
        validator = VALIDATORS.get(self.data.get("validator"))
        for m in self.regex.finditer(text):
            s, e = m.start(self.group), m.end(self.group)
            if s < 0 or s == e:
                continue
            if validator is not None:
                e = validator(text, s, e)
            if e is not None:
                yield s, e


def compile_pattern(data):
    try:
        rx = re2.compile(data["regex"])
    except Exception as e:  # re2.error has no stable public name across versions
        raise CatalogError(f"pattern {data.get('id')!r}: regex does not compile in the portable dialect: {e}") from None
    if rx.search("") is not None:
        raise CatalogError(f"pattern {data['id']!r}: regex matches the empty string")
    return Pattern(data, rx, rx.groupindex.get("pii", 0))


def example_errors(p, negative_corpus=()):
    errs = []
    for ex in p.data["examples"]["match"]:
        if next(p.finditer(ex), None) is None:
            errs.append(f"pattern {p.id!r}: example {ex!r} should match but does not")
    for ex in p.data["examples"]["no_match"]:
        if next(p.finditer(ex), None) is not None:
            errs.append(f"pattern {p.id!r}: example {ex!r} should not match but does")
    for ex in negative_corpus:
        if next(p.finditer(ex), None) is not None:
            errs.append(f"pattern {p.id!r}: matches negative corpus entry {ex!r}")
    return errs


class Catalog:
    def __init__(self, data):
        errs = check_schema(data, SCHEMA)
        if errs:
            raise CatalogError("invalid catalog: " + "; ".join(errs[:5]))
        self.data = data
        self.patterns = []
        ids = set()
        self.templates = {kind: dict(data.get("replace", {}).get(kind, {})) for kind in ("synthetic", "placeholder", "hash")}
        for kind, tmap in self.templates.items():
            for cat, tpl in tmap.items():
                if cat not in data["categories"]:
                    raise CatalogError(f"replace.{kind}: unknown category {cat!r}")
                errs = template_errors(kind, cat, tpl)
                if errs:
                    raise CatalogError(errs[0])
        allow = data.get("allow", {})
        self.allow_values = allow.get("values", [])
        self.allow_patterns = []
        for rx in allow.get("patterns", []):
            try:
                self.allow_patterns.append(re2.compile(rx))
            except Exception as e:
                raise CatalogError(f"allow pattern {rx!r} does not compile in the portable dialect: {e}") from None
        try:
            self.allow_networks = [ipaddress.ip_network(n, strict=False) for n in allow.get("networks", [])]
        except ValueError as e:
            raise CatalogError(f"allow network: {e}") from None
        for pd in data["patterns"]:
            if pd["id"] in ids:
                raise CatalogError(f"duplicate pattern id {pd['id']!r}")
            if pd["category"] not in data["categories"]:
                raise CatalogError(f"pattern {pd['id']!r}: unknown category {pd['category']!r}")
            ids.add(pd["id"])
            self.patterns.append(compile_pattern(pd))

    def allowed(self, text):
        """Return a predicate (start, end) -> bool: is text[start:end] covered by the allowlist?"""
        spans = []
        for v in self.allow_values:
            i = text.find(v)
            while i >= 0:
                spans.append((i, i + len(v)))
                i = text.find(v, i + 1)
        for rx in self.allow_patterns:
            spans += [m.span() for m in rx.finditer(text) if m.end() > m.start()]

        def check(s, e):
            if any(a <= s and e <= b for a, b in spans):
                return True
            if self.allow_networks:
                try:
                    ip = ipaddress.ip_address(text[s:e])
                except ValueError:
                    return False
                return any(ip in n for n in self.allow_networks if n.version == ip.version)
            return False

        return check

    @classmethod
    def load(cls, path=None, credentials=False):
        """Load one catalog or merge several. No path: the built-in catalog. credentials: add the opt-in credential catalog."""
        paths = [path] if isinstance(path, (str, type(DEFAULT_PATH))) else list(path or [])
        paths = (paths or [DEFAULT_PATH]) + ([CREDENTIALS_PATH] if credentials else [])
        datas = []
        for p in paths:
            with open(p, encoding="utf-8") as f:
                datas.append(json.load(f))
        return cls(merge(datas))

    @property
    def categories(self):
        return self.data["categories"]

    def check_examples(self):
        neg = self.data.get("negative_corpus", [])
        return [e for p in self.patterns for e in example_errors(p, neg)]

    def get(self, pid):
        return next((p for p in self.patterns if p.id == pid), None)

    def with_pattern(self, pdata):
        """Return a new catalog with `pdata` added, or replacing the pattern with the same id."""
        data = dict(self.data)
        data["patterns"] = [p for p in self.data["patterns"] if p["id"] != pdata["id"]] + [pdata]
        return Catalog(data)

    def dumps(self):
        data = dict(self.data)
        data["patterns"] = sorted(self.data["patterns"], key=lambda p: p["id"])
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def merge(datas):
    """Merge catalogs: categories and patterns are combined in order, allowlists and negative corpora are joined, and
    later replacement templates win. A repeated pattern id is allowed only when its definition is identical."""
    out = json.loads(json.dumps(datas[0]))
    for d in datas[1:]:
        out["categories"] += [c for c in d.get("categories", []) if c not in out["categories"]]
        have = {p["id"]: p for p in out["patterns"]}
        for p in d.get("patterns", []):
            if p["id"] not in have:
                out["patterns"].append(p)
            elif have[p["id"]] != p:
                raise CatalogError(f"pattern {p['id']!r} is defined differently in two catalogs")
        if d.get("negative_corpus"):
            out["negative_corpus"] = out.get("negative_corpus", []) + d["negative_corpus"]
        for k, v in d.get("allow", {}).items():
            out.setdefault("allow", {})[k] = out.get("allow", {}).get(k, []) + [x for x in v if x not in out.get("allow", {}).get(k, [])]
        for kind, tmap in d.get("replace", {}).items():
            out.setdefault("replace", {}).setdefault(kind, {}).update(tmap)
    return out


def today():
    return date.today().isoformat()
