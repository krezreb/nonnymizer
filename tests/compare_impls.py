"""Run the Python and Rust implementations on the same inputs: outputs must be identical; report timings.

    cargo build --release --manifest-path rust/Cargo.toml
    python tests/compare_impls.py [--work DIR] [--scale 1.0] [--chunk-size 12k] [--replace synthetic]
        [--values FILE [--values-match exact|fuzzy] [--values-mode atop|only]]

Inputs are generated deterministically (plus the Veil corpus inputs). For each input both CLIs run `mask`
(synthetic replacement, or --replace) and `detect`; masked bytes must match exactly and detect findings must match
as JSON.
"""

import argparse
import base64
import json
import random
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = [sys.executable, "-m", "nonnymizer.cli"]
RS = [str(ROOT / "rust" / "target" / "release" / "nonnyr")]

FIRST = ["ann", "bob", "carla", "dmitri", "eve", "fatou", "günter", "hana", "ivan", "jürgen", "kofi", "léa"]
DOMAINS = ["example.org", "corp.example", "mail.example.net", "saltmarsh.example"]


def email(r):
    return f"{r.choice(FIRST)}.{r.randrange(10000)}@{r.choice(DOMAINS)}"


def ip(r):
    return f"10.{r.randrange(256)}.{r.randrange(256)}.{r.randrange(1, 255)}" if r.random() < 0.5 else f"203.0.113.{r.randrange(1, 255)}"


def ip6(r):
    return f"2001:db8:{r.randrange(65536):x}::{r.randrange(65536):x}"


def b64(obj):
    return base64.b64encode(json.dumps(obj).encode()).decode()


def gen_log(r, n):
    lines = []
    while sum(map(len, lines)) < n:
        k = r.randrange(6)
        if k == 0:
            lines.append(f"2026-11-23 10:{r.randrange(60):02d}:00 INFO login user={email(r)} from {ip(r)} ua=Chrome/129.0.0.0\n")
        elif k == 1:
            q = urllib.parse.quote(f"https://app.example/cb?u={email(r)}&ip={ip(r)}", safe="")
            lines.append(f"GET /login?next={q}&x=1 HTTP/1.1 200 client {ip6(r)}:443\n")
        elif k == 2:
            lines.append('Error: {"message":"denied for ' + email(r) + '","file":"\\/var\\/www\\/a.php","ip":"' + ip(r) + '"}\n')
        elif k == 3:
            tok = base64.urlsafe_b64encode(json.dumps({"sub": email(r)}).encode()).decode().rstrip("=")
            lines.append(f"auth bearer eyJhbGciOiJIUzI1NiJ9.{tok}.c2ln\n")
        elif k == 4:
            lines.append(f"<td>{email(r).replace('@', '&#64;')}</td> metadata 169.254.169.254 loopback 127.0.0.1\n")
        else:
            lines.append("  at Handler.run(Handler.java:%d) unrelated text, version 1.2.3.4.5, time 16:22:41\n" % r.randrange(900))
    return "".join(lines)


def luhn_card(r):
    body = [4] + [r.randrange(10) for _ in range(14)]
    for c in range(10):
        digits = body + [c]
        total = sum((d * 2 - 9 if d * 2 > 9 else d * 2) if k % 2 else d for k, d in enumerate(reversed(digits)))
        if total % 10 == 0:
            s = "".join(map(str, digits))
            return " ".join(s[i:i + 4] for i in range(0, 16, 4))


def iban(r):
    bban = "WEST" + "".join(str(r.randrange(10)) for _ in range(14))
    check = 98 - int("".join(str(int(c, 36)) for c in bban + "GB00")) % 97
    s = f"GB{check:02d}{bban}"
    return " ".join(s[i:i + 4] for i in range(0, len(s), 4))


def gen_mixed(r, n):
    out = []
    while sum(map(len, out)) < n:
        k = r.randrange(5)
        if k == 0:
            out.append(f"customer phone: 020 7946 {r.randrange(10000):04d} mobile +44 7700 900{r.randrange(1000):03d} dob: 19{r.randrange(50, 99)}-0{r.randrange(1, 9)}-1{r.randrange(9)}\n")
        elif k == 1:
            out.append(f"payment card {luhn_card(r)} iban {iban(r)} for {email(r)}\n")
        elif k == 2:
            out.append(f"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.{b64({'sub': email(r)}).rstrip('=')}.c2ln from {ip(r)}\n")
        elif k == 3:
            out.append(f"{{\"db_password\": \"pw-{r.randrange(10**8)}-x\", \"api_key\": \"k{r.randrange(10**12)}\", \"token\": \"[REDACTED]\"}}\n")
        else:
            out.append(f"mysql -h db -u ops -pS3cret{r.randrange(10**6)} app; key AKIA{''.join(r.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for _ in range(16))}\n")
    return "".join(out)


def gen_jsonl(r, n):
    out = []
    while sum(map(len, out)) < n:
        rec = {"event": r.choice(["login", "logout", "error"]), "user": email(r), "ip": ip(r),
               "meta": {"payload": b64({"contact": email(r), "n": r.randrange(9)}), "ref": urllib.parse.quote(email(r))}}
        out.append(json.dumps(rec) + "\n")
    return "".join(out)


def gen_json(r, n):
    items, size = [], 0
    while size < n:
        it = {"id": len(items), "email": email(r), "ips": [ip(r), ip6(r)], "note": f"contact {email(r)} via portal",
              "blob": b64({"owner": email(r)}), "html": email(r).replace("@", "&#64;")}
        items.append(it)
        size += 260
    return json.dumps({"items": items}, indent=2) + "\n"


def gen_yaml(r, n):
    out = []
    while sum(map(len, out)) < n:
        payload = b64({"contact": email(r), "ip": ip(r)})
        block = "".join(f"      {payload[i:i + 40]}\n" for i in range(0, len(payload), 40))
        out.append(f"- name: svc{len(out)}\n  owner: {email(r)}\n  quoted: 'it''s {email(r)}'\n  config: |\n{block}"
                   f"  description: >\n    Contact\n    {email(r)} or {ip(r)}\n  hosts: [{ip(r)}, '{ip(r)}']\n")
    return "".join(out)


def esc_mysql(s):
    return s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def gen_mysql(r, n):
    out = ["-- MySQL dump by ops@corp.example\n"]
    while sum(map(len, out)) < n:
        rows = ",".join(f"({i},'{email(r)}','O\\'Brien','{ip(r)}','{esc_mysql(json.dumps({'mail': email(r)}))}')" for i in range(200))
        out.append(f"/* batch from {ip(r)} */ INSERT INTO `users` VALUES {rows};\n")
    return "".join(out)


def gen_postgres(r, n):
    out = []
    while sum(map(len, out)) < n:
        out.append(f"INSERT INTO t VALUES (E'line\\n{email(r)}', $q$ raw {email(r)} $q$, 'it''s {ip(r)}', $1);\n")
    return "".join(out)


def run(cmd, inp, out):
    t = time.perf_counter()
    p = subprocess.run(cmd + [str(inp)], capture_output=True)
    dt = time.perf_counter() - t
    return p, dt


def compare(name, path, fmt, extra, chunk, replace="synthetic"):
    args = ["--format", fmt, "--chunk-size", chunk] + extra
    res = {}
    for impl, cmd in (("py", PY), ("rs", RS)):
        p, dt = run(cmd + ["mask"] + args + ["--partial", "--replace", replace], path, None)
        d, _ = run(cmd + ["detect"] + args, path, None)
        findings = [json.loads(l) for l in d.stdout.decode().splitlines()]
        findings = [f for f in findings if f["type"] != "summary"]
        res[impl] = (p.stdout, dt, findings, p.returncode, p.stderr.decode()[-300:])
    same_out = res["py"][0] == res["rs"][0]
    same_findings = res["py"][2] == res["rs"][2]
    size = path.stat().st_size
    return {"name": name, "bytes": size, "py_s": res["py"][1], "rs_s": res["rs"][1], "findings": len(res["py"][2]),
            "same_output": same_out, "same_findings": same_findings, "codes": (res["py"][3], res["rs"][3]),
            "detail": None if same_out and same_findings else (res["py"][4], res["rs"][4], _first_diff(res))}


def _first_diff(res):
    a, b = res["py"][0], res["rs"][0]
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return f"output differs at byte {i}: py={a[max(0, i - 60):i + 60]!r} rs={b[max(0, i - 60):i + 60]!r}"
    if len(a) != len(b):
        return f"output lengths differ: py={len(a)} rs={len(b)}"
    fa, fb = res["py"][2], res["rs"][2]
    for x, y in zip(fa, fb):
        if x != y:
            return f"first differing finding: py={x} rs={y}"
    return f"finding counts differ: py={len(fa)} rs={len(fb)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=str(ROOT / ".venv" / "compare"))
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--chunk-size", default="12k")
    ap.add_argument("--replace", default="synthetic", help="mask --replace mode to compare (hash needs NONNY_HASH_KEY)")
    ap.add_argument("--values", metavar="FILE", help="also pass --values FILE (with --values-match and --values-mode)")
    ap.add_argument("--values-match", default="exact")
    ap.add_argument("--values-mode", default="atop")
    a = ap.parse_args()
    if not Path(RS[0]).exists():
        sys.exit("build the Rust binary first: cargo build --release --manifest-path rust/Cargo.toml")
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    r = random.Random(42)
    mb = int(a.scale * 1_000_000)
    inputs = [
        ("log", "app.log", "text", [], gen_log(r, 5 * mb)),
        ("jsonl", "events.jsonl", "jsonl", [], gen_jsonl(r, 3 * mb)),
        ("json", "items.json", "json", [], gen_json(r, 3 * mb)),
        ("yaml", "services.yaml", "yaml", [], gen_yaml(r, 1 * mb)),
        ("sql-mysql", "dump.sql", "sql", ["--sql-dialect", "mysql"], gen_mysql(r, 3 * mb)),
        ("sql-postgres", "pg.sql", "sql", ["--sql-dialect", "postgres"], gen_postgres(r, 2 * mb)),
        ("mixed+creds", "mixed.log", "text", ["--credentials"], gen_mixed(r, 2 * mb)),
    ]
    veil = []
    for f in sorted((ROOT / "tests" / "data" / "veil").glob("*.json")):
        for c in json.loads(f.read_text())["cases"]:
            fmt = c.get("validate_format") if c.get("validate_format") in ("json", "yaml") else "text"
            veil.append((f"veil/{c['id']}", f"veil-{c['id']}.txt", fmt, [], c["input"]))
    listed = ["--values", a.values, "--values-match", a.values_match, "--values-mode", a.values_mode] if a.values else []
    rows = []
    for name, fname, fmt, extra, text in inputs + veil:
        p = work / fname
        p.write_text(text, encoding="utf-8")
        rows.append(compare(name, p, fmt, extra + listed, a.chunk_size, a.replace))
    big = [x for x in rows if not x["name"].startswith("veil/")]
    small = [x for x in rows if x["name"].startswith("veil/")]
    print(f"{'input':14} {'MiB':>6} {'findings':>9} {'python s':>9} {'rust s':>8} {'speedup':>8} {'py MiB/s':>9} {'rs MiB/s':>9}  identical")
    for x in big:
        mib = x["bytes"] / 2**20
        print(f"{x['name']:14} {mib:6.2f} {x['findings']:9} {x['py_s']:9.2f} {x['rs_s']:8.3f} {x['py_s'] / x['rs_s']:7.0f}x "
              f"{mib / x['py_s']:9.2f} {mib / x['rs_s']:9.1f}  {'yes' if x['same_output'] and x['same_findings'] else 'NO'}")
    ok_small = sum(1 for x in small if x["same_output"] and x["same_findings"])
    print(f"veil corpus: {ok_small}/{len(small)} inputs identical, {sum(x['findings'] for x in small)} findings")
    bad = [x for x in rows if x["detail"]]
    for x in bad:
        print(f"\nDIFF {x['name']} (exit codes {x['codes']}):\n  {x['detail'][2]}\n  py stderr: {x['detail'][0]}\n  rs stderr: {x['detail'][1]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
