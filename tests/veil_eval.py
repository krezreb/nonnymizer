"""Measure catalog coverage on the Veil synthetic corpus (tests/data/veil).

    python tests/veil_eval.py [--catalog patterns.json] [--verbose]
    python tests/veil_eval.py --dump-inputs DIR    # one file per case, for `nonnymizer train DIR`

Protection recall: share of expected values whose every occurrence is covered by findings. Out-of-scope Veil
categories (credentials, customer identifiers, ...) are counted separately. Preserve violations: findings that
overlap a value the case says must survive.
"""

import argparse
import io
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from nonnymizer import Catalog, Engine  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "veil"
CATEGORY = {"email_address": "email", "ip_address": "ip", "person_name": "person_name", "postal_address": "postal_address",
            "phone_number": "phone_number"}
CREDENTIALS = {"credential": "credential", "secret": "credential"}


def cases():
    for f in sorted(DATA.glob("*.json")):
        for c in json.loads(f.read_text())["cases"]:
            yield f.stem, c


def occurrences(text, value):
    i = text.find(value)
    while i >= 0:
        yield i, i + len(value)
        i = text.find(value, i + 1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--catalog", action="append")
    p.add_argument("--credentials", action="store_true", help="add the credential catalog and score Veil's credential and secret labels")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--dump-inputs")
    a = p.parse_args()
    if a.dump_inputs:
        out = Path(a.dump_inputs)
        out.mkdir(parents=True, exist_ok=True)
        for src, c in cases():
            (out / f"{src}--{c['id']}.txt").write_text(c["input"])
        return 0
    base = Catalog.load(a.catalog, credentials=a.credentials)
    category = {**CATEGORY, **(CREDENTIALS if a.credentials else {})}
    total, hit, out_of_scope, preserve_bad, errors = Counter(), Counter(), Counter(), 0, 0
    for src, c in cases():
        text = c["input"]
        fmt = c.get("validate_format") if c.get("validate_format") in ("json", "yaml") else "text"
        data = json.loads(base.dumps())  # the case's own allowlist on top of the catalog's
        allow = data.setdefault("allow", {})
        allow["values"] = allow.get("values", []) + c.get("allow_values", [])
        allow["patterns"] = allow.get("patterns", []) + c.get("allow_patterns", [])
        engine = Engine(Catalog(data))
        try:
            recs = list(engine.detect(io.BytesIO(text.encode()), fmt))
        except ValueError as e:
            errors += 1
            print(f"{src}/{c['id']}: {fmt} input rejected: {e}")
            continue
        # sources are byte offsets; map back to characters for comparison with the case text
        b2c = {len(text[:i].encode()): i for i in range(len(text) + 1)}
        spans = [(b2c[r["source"][0]], b2c[r["source"][1]]) for r in recs if r["type"] == "finding"]
        covered = lambda s, e: any(fs <= s and e <= fe for fs, fe in spans)
        for r in c["redact"]:
            cat = category.get(r["category"])
            if cat is None:
                out_of_scope[r["category"]] += 1
                continue
            total[cat] += 1
            occ = list(occurrences(text, r["value"]))
            if occ and all(covered(s, e) for s, e in occ):
                hit[cat] += 1
            elif a.verbose:
                print(f"miss {cat}: {src}/{c['id']}")
        for v in c.get("preserve", []):
            for s, e in occurrences(text, v):
                if any(fs < e and s < fe for fs, fe in spans):
                    preserve_bad += 1
                    if a.verbose:
                        print(f"preserve violated: {src}/{c['id']}")
    print(f"{'category':16} {'protected':>9} {'total':>6} {'recall':>7}")
    for cat in sorted(total):
        print(f"{cat:16} {hit[cat]:9} {total[cat]:6} {hit[cat] / total[cat]:7.1%}")
    print(f"preserve violations: {preserve_bad}; rejected inputs: {errors}")
    print("out of scope:", ", ".join(f"{k} {v}" for k, v in sorted(out_of_scope.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
