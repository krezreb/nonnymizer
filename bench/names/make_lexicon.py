"""Build names.json: a pattern catalog that finds "first-name surname" pairs from US Census name lists.

    python bench/names/make_lexicon.py --out names.json [--surnames 50000] [--words /usr/share/dict/words]

Sources (US government works, public domain):
  first names: Census 1990 dist.male.first and dist.female.first (about 5,500 names)
  surnames:    Census 2000 surnames (151,000 names, ranked by count; the top --surnames are used), from the copy in
               fivethirtyeight/data on GitHub because census.gov rejects scripted downloads of the zip

A pair matches unless both words are common dictionary words ("grant access", "mark brown"), so the catalog has
two patterns: an uncommon first name with any surname, and any first name with an uncommon surname. With
--candidates a third pattern matches pairs of common words too (the hybrid bench arm lets the S1 model judge them).
"""

import argparse
import csv
import io
import json
import os
import sys
import urllib.request
from pathlib import Path

CENSUS = "https://www2.census.gov/topics/genealogy"
FIRST_URLS = [f"{CENSUS}/1990surnames/dist.male.first", f"{CENSUS}/1990surnames/dist.female.first"]
SURNAME_URL = "https://raw.githubusercontent.com/fivethirtyeight/data/master/most-common-name/surnames.csv"


def fetch(url, cache):
    path = Path(cache) / url.rsplit("/", 1)[1]
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"user-agent": "nonnymizer-bench"})
        with urllib.request.urlopen(req, timeout=120) as r:
            body = r.read()
        if body.lstrip()[:1] == b"<":
            sys.exit(f"{url} returned an HTML page, not the name list")
        path.write_bytes(body)
    return path.read_bytes()


def first_names(cache):
    names = []
    for url in FIRST_URLS:
        names += [line.split()[0].lower() for line in fetch(url, cache).decode().splitlines() if line.strip()]
    return sorted(set(n for n in names if n.isalpha() and len(n) > 1))


def surnames(cache, limit):
    rows = csv.DictReader(io.StringIO(fetch(SURNAME_URL, cache).decode()))
    ranked = sorted((int(r["rank"]), r["name"].lower()) for r in rows if r["name"].isalpha() and r["rank"].isdigit())
    return sorted(set(n for _, n in ranked[:limit] if len(n) > 1))


def common_words(path):
    """Lowercase dictionary entries only: capitalized entries in the word list are proper nouns, names among them."""
    words = Path(path).read_text(encoding="utf-8", errors="replace").split()
    return {w for w in words if w.isalpha() and w.islower()}


def alt(words):
    return "(?:" + "|".join(sorted(words)) + ")"


def pattern(pid, first, last, match, no_match):
    rx = rf"(?i)\b(?P<pii>{alt(first)}[ \t]+(?:[a-z]\.?[ \t]+)?{alt(last)})\b"
    return {"id": pid, "category": "person_name", "regex": rx, "examples": {"match": match, "no_match": no_match},
            "provenance": {"source": "human", "created": "2026-11-24", "rationale": "US Census 1990 first names, 2000 surnames"}}


def build(cache, n_surnames, words_path, candidates=False):
    first, last, common = first_names(cache), surnames(cache, n_surnames), common_words(words_path)
    first_u, last_u = [n for n in first if n not in common], [n for n in last if n not in common]
    pats = [pattern("name.lexicon.first_uncommon", first_u, last, ["qsdf brent lovelace sdlk", "Brent J. Lovelace"],
                    ["grant access", "brentlovelace", "brent"]),
            pattern("name.lexicon.last_uncommon", first, last_u, ["mark lovelace", "MARK LOVELACE"], ["grant access", "mark down"])]
    if candidates:
        pats.append(pattern("name.lexicon.both_common", [n for n in first if n in common], [n for n in last if n in common],
                            ["mark brown"], ["brent lovelace"]))
    stats = {"first_names": len(first), "first_uncommon": len(first_u), "surnames": len(last), "surnames_uncommon": len(last_u),
             "regex_bytes": sum(len(p["regex"]) for p in pats)}
    return {"schema": 1, "categories": ["person_name"], "patterns": pats,
            "replace": {"synthetic": {"person_name": "{full}"}, "placeholder": {"person_name": "__FULL_NAME__"}}}, stats


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--surnames", type=int, default=50000, help="most common surnames to include (default 50000)")
    ap.add_argument("--words", default="/usr/share/dict/words", help="dictionary word list for the common-word filter")
    ap.add_argument("--cache", default=os.environ.get("NAMES_CACHE", str(Path(__file__).parent / ".cache")), help="download cache directory")
    ap.add_argument("--candidates", action="store_true", help="also match pairs of common words (hybrid arm)")
    a = ap.parse_args()
    data, stats = build(a.cache, a.surnames, a.words, a.candidates)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(data, ensure_ascii=False) + "\n", encoding="utf-8")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from nonnymizer import Catalog

    cat = Catalog.load([str(Path(__file__).resolve().parents[2] / "nonnymizer" / "patterns.json"), a.out])
    errs = [e for e in cat.check_examples() if "lexicon" in e]
    print(json.dumps(stats), file=sys.stderr)
    for e in errs:
        print(e, file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
