"""Backend for the exploratory web UI: serves web/dist and POST /api/mask, which masks pasted text with the Python
engine and returns it as segments that line up in cleartext and masked form. It answers only requests addressed to
localhost, because its responses hold the input's PII in the clear.

    python web/server.py [--port 8765]      # then open http://127.0.0.1:8765 (after npm run build in web/)

Person names (NER) use the spaCy models installed for the Python that runs this server; GET /api/ner lists them.
"""
import argparse
import io
import json
import os
import secrets
import sys
import threading
import traceback
from contextlib import nullcontext
from functools import cache
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # run from a checkout without installing

from nonnymizer import Catalog, Config, Engine  # noqa: E402
from nonnymizer.engine import _apply  # noqa: E402
from nonnymizer.ner import CASES  # noqa: E402

DIST = Path(__file__).resolve().parent / "dist"
LOCAL = {"localhost", "127.0.0.1", "[::1]", "0.0.0.0"}  # DNS rebinding needs a domain name of the attacker's
REPLACE = ("synthetic", "placeholder", "indexed", "hash")  # indexed: placeholders numbered per value
HASH_KEY = os.environ.get("NONNY_HASH_KEY") or secrets.token_hex(16)  # one key per server: tokens stay put while typing
NER_LOCK = threading.Lock()  # ponytail: one lock for every NER request (spaCy is not thread safe); fine for one user


@cache
def catalog(credentials, indexed=False):
    """The built-in catalog. indexed: every placeholder template gets {n}, so __EMAIL_ADDRESS__ becomes
    __EMAIL_ADDRESS_1__, __EMAIL_ADDRESS_2__, ... with the same number for the same value."""
    cat = Catalog.load(credentials=credentials)
    if indexed:
        ph = cat.templates["placeholder"]
        for c in cat.categories:
            t = ph.get(c) or f"__{c.upper()}__"  # the engine's default for a category without a template
            ph[c] = t if "{n}" in t else f"{t[:-2]}_{{n}}__" if t.endswith("__") else f"{t}_{{n}}"
    return cat


@cache
def ner_models():
    """Names of the spaCy models installed for this Python; none without spaCy."""
    try:
        import spacy
    except ImportError:
        return []
    return sorted(spacy.util.get_installed_models())


@cache
def ner_model(model, case):
    from nonnymizer.ner import SpacyNER
    return SpacyNER(model, case)


def codecs(node):
    out = []
    while node.parent is not None:
        out.append(node.codec)
        node = node.parent
    return out[::-1]


def explore(req):
    """Mask req["text"] like `nonny mask --partial`. Returns segments: plain strings, and {clear, masked, ids} for each
    edited or unresolved region, where ids index into findings."""
    if not isinstance(req, dict) or not isinstance(req.get("text"), str):
        raise ValueError("expected a JSON object with a text string")
    mode = req.get("replace", "synthetic")
    if mode not in REPLACE:
        raise ValueError(f"replace must be one of {', '.join(REPLACE)}")
    model, case = req.get("ner") or None, req.get("ner_case", "none")
    if model and model not in ner_models():  # spacy.load also takes paths: only installed models
        raise ValueError(f"spaCy model {model!r} is not installed for this server's Python")
    if case not in CASES:
        raise ValueError(f"ner_case must be one of {', '.join(CASES)}")
    cat = catalog(bool(req.get("credentials")), mode == "indexed")
    mode = "placeholder" if mode == "indexed" else mode
    cfg = Config(replace=mode, hash_key=HASH_KEY, partial=True, locale=str(req.get("locale", "en")),
                 sql_dialect=req.get("sql_dialect") or None, mask_keys=bool(req.get("mask_keys")))
    segments, findings, notes = [], [], []

    def plain(t):
        if t and segments and isinstance(segments[-1], str):
            segments[-1] += t
        elif t:
            segments.append(t)

    def on_chunk(it, ok, unres, edits):
        text, lb, done = it.root.text[it.lb:it.end], it.lb, set(ok)
        marks = [(s, e, [(s, e, t)], []) for s, e, t in edits]
        for f in it.findings:
            why = None if f in done else next((u.reason for u in unres if u.node is f.node and u.src == f.src), "not replaced")
            p = cat.get(f.pattern)
            marks.append((f.src[0] - lb, f.src[1] - lb, [], [len(findings)]))
            findings.append({"category": f.category, "pattern": f.pattern, "level": f.node.level, "path": codecs(f.node),
                             "value": f.text, "replacement": None if why else engine.replacer(f.category, f.text, mode),
                             "unresolved": why, "regex": p and p.data.get("regex"), "validator": p and p.data.get("validator")})
        notes.extend(u.reason for u in unres if u.category is None)
        merged = []  # overlapping marks become one segment: a Base64 block re-encoded whole holds all its findings
        for s, e, ed, ids in sorted(marks, key=lambda m: (m[0], -m[1])):
            if merged and s < merged[-1][1]:
                m = merged[-1]
                m[1], m[2], m[3] = max(m[1], e), m[2] + ed, m[3] + ids
            else:
                merged.append([s, e, ed, ids])
        pos = 0
        for s, e, ed, ids in merged:
            plain(text[pos:s])
            clear = text[s:e]
            segments.append({"clear": clear, "masked": _apply(clear, [(a - s, b - s, t) for a, b, t in ed]), "ids": ids})
            pos = e
        plain(text[pos:])

    with NER_LOCK if model else nullcontext():
        engine = Engine(cat, config=cfg, ner=model and ner_model(model, case))
        summary = engine.mask(io.BytesIO(req["text"].encode()), io.BytesIO(), req.get("format", "text"), "utf-8",
                              on_chunk=on_chunk)
    return {"segments": segments, "findings": findings, "notes": notes, "warnings": summary["warnings"]}


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(DIST), **kw)

    def do_GET(self):
        if self.path != "/api/ner":
            return super().do_GET()
        self.reply(200, {"models": ner_models()})

    def do_POST(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        if host not in LOCAL:  # Host check: no DNS rebinding from another site
            return self.reply(403, {"error": f"The engine answers only on localhost, not {host}. "
                                             f"Open http://127.0.0.1:{self.server.server_port}/ instead."})
        if self.path != "/api/mask":
            return self.send_error(404)
        try:
            self.reply(200, explore(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))))
        except (ValueError, RuntimeError) as e:
            self.reply(400, {"error": str(e)})
        except Exception as e:  # an engine bug: show it in the UI rather than a dropped connection
            traceback.print_exc()
            self.reply(500, {"error": f"The engine failed ({type(e).__name__}: {e}). The server log has the traceback."})

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    if not DIST.is_dir():
        print(f"{DIST} not found: run `npm install && npm run build` in web/, or `npm run dev` there for the dev server",
              file=sys.stderr)
    print(f"nonny explorer on http://{'127.0.0.1' if a.host in ('0.0.0.0', '::') else a.host}:{a.port}", file=sys.stderr)
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
