"""Run with `python -m pytest tests` or `python tests/test_nonnymizer.py`. No S1 server or LLM needed."""

import base64
import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from nonnymizer import Catalog, CatalogError, Config, Engine, KevClient, KevError  # noqa: E402
from nonnymizer.cli import main  # noqa: E402
from nonnymizer.train import Trainer, validate_amendment  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class FakeS1:
    """Answers like an S1 model that knows exactly which strings are PII."""

    def __init__(self, pii=(), names=()):
        self.pii, self.names, self.calls = set(pii), set(names), 0

    def ask(self, state, questions):
        self.calls += 1
        out = {}
        for qid, q in questions.items():
            if qid.startswith("q"):  # localization: the candidate is the first quoted string
                cand = json.loads(q["instructions"].split(" (occurrence")[0][len("Is the text "):])
                out[qid] = {"type": "noul", "noul": 1.0 if cand in self.names else 0.0}
            else:
                hit = any(v in state for v in self.pii | self.names)
                out[qid] = {"type": "noul", "noul": 1.0 if hit and qid == "person_name" else 0.0}
        return out


def mask(text, fmt="text", **cfg):
    e = Engine(config=Config(**cfg))
    out, summary = e.mask_text(text, fmt, replace=cfg.get("replace"))
    return out, summary, e.records


def detect(text, fmt="text", s1=None, **cfg):
    return list(Engine(s1=s1, config=Config(**cfg)).detect(io.BytesIO(text.encode()), fmt))


def test_catalog_examples_and_rules():
    cat = Catalog.load()
    assert cat.check_examples() == []
    data = json.loads(cat.dumps())
    for bad in ["(?<=x)a", "(a)\\1", "a*"]:
        data["patterns"][0]["regex"] = bad
        try:
            Catalog(data)
            raise AssertionError(f"accepted {bad!r}")
        except CatalogError:
            pass
    data["patterns"][0]["extra"] = 1
    try:
        Catalog(data)
        raise AssertionError("schema not enforced")
    except CatalogError as e:
        assert "unknown key extra" in str(e)


def test_allowlist():
    data = json.loads(Catalog.load().dumps())
    data["allow"].update(values=["ops@corp.example"], patterns=["203\\.0\\.113\\.\\d+"])
    e = Engine(Catalog(data))
    out, summary = e.mask_text("ops@corp.example bob@corp.example 203.0.113.9 198.51.100.9 127.0.0.1 ::1 169.254.169.254 10.0.0.1:80")
    assert out == "ops@corp.example user1@example.com 203.0.113.9 192.0.2.1 127.0.0.1 ::1 169.254.169.254 192.0.2.2:80", out
    data["allow"]["networks"] = ["not-a-net"]
    try:
        Catalog(data)
        raise AssertionError("bad network accepted")
    except CatalogError:
        pass


def test_patterns():
    recs = detect("mail jo.doe@example.co.uk from 10.0.0.1, v1.2.3.4.5, x ::ffff:10.0.0.1 y, 16:22:41, 999.1.1.1")
    found = [(r["category"], r["source"]) for r in recs if r["type"] == "finding"]
    assert found == [("email", [5, 25]), ("ipv4", [31, 39]), ("ipv6", [55, 70])], found


def test_yaml_base64_json_round_trip():
    inner = json.dumps({"contact": "bob@example.org", "n": 1})
    b = base64.b64encode(inner.encode()).decode()
    src = "data:\n  config: |\n" + "".join(f"    {b[i:i + 20]}\n" for i in range(0, len(b), 20)) + "  other: 'it''s a&#64;b.com'\n"
    out, summary, recs = mask(src, "yaml")
    assert summary["status"] == "complete", recs
    import yaml
    doc = yaml.safe_load(out)
    assert json.loads(base64.b64decode(doc["data"]["config"])) == {"contact": "user1@example.com", "n": 1}
    assert doc["data"]["other"] == "it's user2&#64;example.com"  # entity style kept
    assert all(len(l) <= 24 for l in out.splitlines()[2:5])  # base64 re-wrapped at the original width
    levels = sorted(r["level"] for r in recs if r["type"] == "finding")
    assert levels == [2, 3], levels


def test_log_with_url_json_and_jwt():
    src = ('GET /api?user=alice%40example.com&x=1 Error: {"message":"bad \\u0040 carol@example.net","file":"\\/var"} '
           'tok=eyJhbGciOiJIUzI1NiJ9.eyJlbWFpbCI6ImNhcm9sQGV4YW1wbGUubmV0In0.sig')
    out, summary, _ = mask(src)
    assert "user1%40example.com" in out and "user2\\u0040example.com" in out and '"file":"\\/var"' in out
    payload = out.split("tok=")[1].split(".")[1]
    assert json.loads(base64.urlsafe_b64decode(payload + "==")) == {"email": "user2@example.com"}  # same value, same replacement


def test_chunk_boundaries():
    filler = "word " * 7
    text = filler + "contact jo.doe@example.com now é " * 40 + "end"
    for size in (16, 37, 64):
        out, summary, recs = mask(text, chunk_size=size, back_context=32)
        assert summary["status"] == "complete", (size, recs)
        assert out == (filler + "contact user1@example.com now é " * 40 + "end"), size
    b64 = base64.b64encode(b"id=" + b"x" * 60 + b" owner=ann@example.org").decode()
    out, summary, _ = mask("a " * 20 + b64 + " tail", chunk_size=32)
    assert summary["status"] == "complete" and b"user1@example.com" in base64.b64decode(out.split()[20])


def test_byte_offsets_with_multibyte_input():
    recs = detect("ünï bob@example.org")
    assert recs[0]["source"] == [6, 21] and recs[0]["span"] == [6, 21]  # bytes, not characters


def test_json_keys_and_structure():
    src = '{"bob@example.org": {"ip": "10.0.0.1", "n": 3}, "list": ["x a@b.co"]}'
    out, summary, recs = mask(src, "json")
    assert out is None and summary["output"] == "stopped"
    assert any("mapping key" in r.get("reason", "") for r in recs)
    out, summary, _ = mask(src, "json", partial=True)
    assert json.loads(out) == {"bob@example.org": {"ip": "192.0.2.1", "n": 3}, "list": ["x user1@example.com"]}


def test_placeholder_and_locale():
    out, _, _ = mask("ip 10.1.1.1", replace="placeholder")
    assert out == "ip [PII_IPV4]"
    e = Engine(config=Config(locale="xx"))
    assert e.replacer.warnings


def test_s1_residual_and_localization():
    s1 = FakeS1(names={"Grace Hopper"})
    recs = detect("ask Grace Hopper about mail a@b.co", s1=s1)
    assert [r["reason"] for r in recs if r["type"] == "unresolved"] == ["S1 model reports remaining PII"]
    recs = detect("ask Grace Hopper about mail a@b.co", s1=s1, localize=True)
    assert [(r["category"], r["pattern"]) for r in recs if r["type"] == "finding"] == [("person_name", "s1"), ("email", "email.basic")]
    assert recs[-1]["status"] == "complete"


def test_s1_down_is_unresolved():
    recs = detect("Hi Ann", s1=KevClient("http://127.0.0.1:9", retries=0, timeout=2))
    assert recs[-1]["status"] == "incomplete" and "S1 call failed" in recs[0]["reason"]


def test_kev_client_http():
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["path"], seen["auth"] = self.path, self.headers.get("authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["content-length"])))
            status = 422 if seen["body"]["state"] == "too long" else 200
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps({"answers": {"q": {"type": "noul", "noul": 0.8}}}).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = KevClient(f"http://127.0.0.1:{srv.server_port}", api_key="k")
        assert c.ask("s", {"q": {"type": "noul", "instructions": "?"}}) == {"q": {"type": "noul", "noul": 0.8}}
        assert seen == {"path": "/v1/systemone", "auth": "Bearer k",
                        "body": {"state": "s", "model": "kev-latest", "questions": {"q": {"type": "noul", "instructions": "?"}}}}
        try:
            c.ask("too long", {"q": {"type": "noul"}})
            raise AssertionError("expected KevError")
        except KevError as e:
            assert "422" in str(e) and "too long" not in str(e)
    finally:
        srv.shutdown()


class FakeLLM:
    model = "fake"

    def __init__(self, replies):
        self.replies, self.seen = list(replies), []

    def propose(self, system, messages, schema):
        self.seen.append(messages[-1]["content"])
        r = self.replies.pop(0)
        return r, json.dumps(r)


def _amend(**kw):
    a = {"op": "add", "id": "person_name.login", "category": "person_name", "regex": "login: (?P<pii>\\p{Lu}\\p{Ll}+ \\p{Lu}\\p{Ll}+)",
         "validator": None, "match": ["login: Wanda Example"], "no_match": ["login: x"], "rationale": "login lines name a person"}
    a.update(kw)
    return {"verdict": "amend", "amendments": [a]}


def test_validate_amendment():
    cat = Catalog.load()
    orig, masked = "login: Ada Lovelace from [PII_IPV4]", "login: Ada Lovelace from [PII_IPV4]"
    prov = {"source": "llm", "created": "2026-11-23"}
    a = _amend()["amendments"][0]
    errs, new = validate_amendment(cat, a, orig, masked, 1000, prov)
    assert errs == [] and new.get("person_name.login")
    for bad, why in [({"match": ["login: Ada Lovelace"]}, "copied"), ({"regex": "login: (?=x)"}, "portable"),
                     ({"regex": "PII_IPV4"}, "outside the placeholders"), ({"id": "email.basic"}, "already exists"),
                     ({"no_match": ["login: Ann Bee"]}, "should not match")]:
        errs, new = validate_amendment(cat, dict(a, **bad), orig, masked, 1000, prov)
        assert new is None and any(why in e for e in errs), (bad, errs)


def test_train_loop():
    s1 = FakeS1(names={"Ada Lovelace", "Alan Turing"})
    bad = _amend(regex="(?=x)")
    llm = FakeLLM([bad, _amend()])  # first reply rejected, corrected on the retry
    t = Trainer(Catalog.load(), s1, llm, Config(), max_rounds=2)
    t.run("mem", io.BytesIO(b"login: Ada Lovelace from 10.0.0.1\n\n" + b"x " * 900 + b"\nlogin: Alan Turing ok\n"))
    r = t.report
    assert r["s1_positive_raw"] == 2 and r["resolved_by_amendment"] == 1 and r["covered_by_catalog"] == 1, r
    assert r["llm_calls"] == 2 and "rejected" in llm.seen[1] and "Ada Lovelace" in llm.seen[0] and "10.0.0.1" not in llm.seen[0]
    assert t.catalog.get("person_name.login").data["provenance"]["source"] == "llm"
    assert json.loads(t.catalog.dumps())["patterns"][-1]["id"] == "person_name.login"  # sorted by id


def test_cli_mask_and_detect(tmp=None):
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        src = Path(d, "in.log")
        src.write_text("user=a%40b.co ip 10.0.0.9\n")
        assert main(["mask", str(src), "--output", str(Path(d, "out.log")), "--report", str(Path(d, "r.jsonl"))]) == 0
        assert Path(d, "out.log").read_text() == "user=user1%40example.com ip 192.0.2.1\n"
        assert main(["detect", str(src), "--report", str(Path(d, "f.jsonl"))]) == 0
        lines = [json.loads(l) for l in Path(d, "f.jsonl").read_text().splitlines()]
        assert [l["type"] for l in lines] == ["finding", "finding", "summary"]
        assert main(["check"]) == 0


def test_conformance_fixtures():
    files = sorted((ROOT / "conformance").rglob("*.json"))
    assert files
    for f in files:
        fx = json.loads(f.read_text())
        recs = detect(fx["input"], fx["format"])
        got = [{k: r[k] for k in ("category", "level", "source", "path", "span")} for r in recs if r["type"] == "finding"]
        assert got == fx["findings"], (f.name, got)
        out, _, _ = mask(fx["input"], fx["format"], replace="placeholder")
        assert out == fx["masked"], (f.name, out)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
