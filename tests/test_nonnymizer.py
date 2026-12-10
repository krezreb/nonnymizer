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
from nonnymizer.values import Values  # noqa: E402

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


class FakeNER:
    """Finds the given names wherever they occur, like a NER model that knows them."""

    def __init__(self, *names):
        self.names, self.texts = names, []

    def find(self, texts):
        self.texts += texts
        return [[(i, i + len(n)) for n in self.names for i in range(len(t)) if t.startswith(n, i)] for t in texts]


def test_ner_findings_in_layers():
    from nonnymizer.ner import normalize

    inner = base64.b64encode(json.dumps({"name": "Martha Manley"}).encode()).decode()
    src = f'Hello Mr Bradley; payload={inner}; {{"Martha Manley": "key", "note": "dogs"}}'
    ner = FakeNER("Bradley", "Martha Manley")
    recs = list(Engine(ner=ner).detect(io.BytesIO(src.encode()), "text"))
    found = [(r["pattern"], r["source"], r["level"]) for r in recs if r["type"] == "finding"]
    assert ("ner", [9, 16], 0) in found and any(f[0] == "ner" and f[2] == 2 for f in found), found  # inside base64 JSON
    assert "name" not in ner.texts and "note" not in ner.texts and ner.texts.count("Martha Manley") == 1  # keys skipped
    e = Engine(ner=FakeNER("Bradley"), config=Config())
    out, summary = e.mask_text("Hello Mr Bradley, how was your day", "text")
    assert summary["status"] == "complete" and "Bradley" not in out and out.startswith("Hello Mr ")
    assert normalize("ÉLAN o'brien", "title") == "Élan O'brien" and normalize("İx", "lower") == "İx"  # offsets kept


def test_ner_routing():
    # a name the model finds in a mapping key, through the document text, is dropped, not unresolved
    out, s = Engine(ner=FakeNER("Alice Smith")).mask_text('{"Alice Smith": {"email": "x"}}', "json")
    assert s["status"] == "complete" and out == '{"Alice Smith": {"email": "x"}}', s
    # a span over an encoded block (the model reading base64) is dropped; the decoded text is what counts
    b64 = base64.b64encode(b"build 4711 finished ok").decode()
    out, s = Engine(ner=FakeNER(b64)).mask_text(f"token {b64} done")
    assert s["status"] == "complete" and out == f"token {b64} done", s
    # catalog matches own their text: an NER span over an email keeps only the name part
    recs = list(Engine(ner=FakeNER("Alice alice@example.com")).detect(io.BytesIO(b"from Alice alice@example.com today")))
    assert [(r["category"], r["source"]) for r in recs if r["type"] == "finding"] == [("person_name", [5, 10]), ("email", [11, 28])]


def test_env_options(tmp_path):
    import os

    from nonnymizer.cli import _parse

    env = {"NONNY_REPLACE": "placeholder", "NONNY_PARTIAL": "yes", "NONNY_CHUNK_SIZE": "4k",
           "NONNY_CATALOG": os.pathsep.join(["a.json", "b.json"]), "NONNY_NER_CASE": "title"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        a = _parse(["mask"])[1]
        assert (a.replace, a.partial, a.chunk_size, a.catalog, a.ner_case) == ("placeholder", True, 4096, ["a.json", "b.json"], "title")
        a = _parse(["mask", "--replace", "synthetic", "--catalog", "c.json"])[1]
        assert (a.replace, a.catalog) == ("synthetic", ["c.json"])  # the command line wins
        assert _parse(["check"])[1].catalog == ["a.json", "b.json"]
        os.environ["NONNY_REPLACE"] = "bogus"
        assert _parse(["check"])[1].command == "check"  # another command's variables are not read
        try:
            _parse(["mask"])
            raise AssertionError("invalid choice accepted")
        except SystemExit as e:
            assert e.code == 2
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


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
    assert out == "ops@corp.example user1@example.com 203.0.113.9 198.0.0.1 127.0.0.1 ::1 169.254.169.254 10.0.0.2:80", out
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


def test_double_json_encode():
    inner = json.dumps(json.dumps({"email": "bob@example.org", "n": 1}))  # json_encode(json_encode($x))
    src = json.dumps({"payload": inner, "site": 12})
    from nonnymizer.layers import build

    texts = [n.text for n in build(src, "text", 4, 1 << 20)[0].walk()]
    assert '{"email": "bob@example.org", "n": 1}' in texts and "bob@example.org" in texts
    out, summary, recs = mask(src)
    assert summary["status"] == "complete" and json.loads(json.loads(json.loads(out)["payload"])) == {"email": "user1@example.com", "n": 1}
    assert mask('say "hi \\"you\\"" now')[0] == 'say "hi \\"you\\"" now'  # quoted prose: unchanged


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
    assert json.loads(out) == {"bob@example.org": {"ip": "10.0.0.2", "n": 3}, "list": ["x user1@example.com"]}


def test_yaml_folded_and_multiline():
    src = ("a: >-\n  Contact Ada at\n  ada@example.org or\n  10.0.0.1\n\n  next bob@example.org\n"
           "b: plain multi\n  line carol@example.net\nc: 'quoted it''s\n  dee@example.com'\nd: [x, 10.0.0.9]\n")
    out, summary, _ = mask(src, "yaml")
    import yaml
    assert summary["status"] == "complete"
    assert yaml.safe_load(out) == {"a": "Contact Ada at user1@example.com or 10.0.0.2\nnext user2@example.com",
                                   "b": "plain multi line user3@example.com", "c": "quoted it's user4@example.com",
                                   "d": ["x", "10.0.0.3"]}
    assert out.startswith("a: >-\n  Contact Ada at\n  user1@example.com or\n  10.0.0.2\n\n  next user2@example.com\n")


def test_sql_dialects():
    mysql = ("-- dump by bob@example.org\n/* host 10.1.2.3 */ INSERT INTO `u` VALUES (1,'ann@example.com','O\\'Brien'),"
             "(2,'x@y.io;','{\\\"m\\\":\\\"z@q.co\\\"}');\nINSERT INTO `u` VALUES (3,'cara@example.net');\n")
    want = ("-- dump by user1@example.com\n/* host 10.0.0.1 */ INSERT INTO `u` VALUES (1,'user2@example.com','O\\'Brien'),"
            "(2,'user3@example.com;','{\\\"m\\\":\\\"user4@example.com\\\"}');\nINSERT INTO `u` VALUES (3,'user5@example.com');\n")
    for size in (16, 12288):
        out, summary, _ = mask(mysql, "sql", sql_dialect="mysql", chunk_size=size)
        assert out == want, (size, out)
    pg = "INSERT INTO t VALUES (E'a\\\\nb@x.com', $b$ hi dee@example.com $b$, 'it''s eve@example.com', $1);\n"
    out, _, _ = mask(pg, "sql", sql_dialect="postgres")
    assert out == "INSERT INTO t VALUES (E'a\\\\user1@example.com', $b$ hi user2@example.com $b$, 'it''s user3@example.com', $1);\n", out
    out, _, recs = mask("SELECT [ann@example.com] FROM t WHERE c = 'a\\b@x.co';\n", "sql", sql_dialect="sqlite", partial=True)
    assert out == "SELECT [ann@example.com] FROM t WHERE c = 'a\\user1@example.com';\n", out  # identifiers are not literals
    assert any("outside a string value" in r.get("reason", "") for r in recs)
    try:
        mask("SELECT 1;", "sql")
        raise AssertionError("sql without dialect accepted")
    except ValueError as e:
        assert "--sql-dialect" in str(e)


def test_jsonl():
    src = '{"email": "a@b.co", "n": 1}\nnot json c@d.co\n{"k": "10.0.0.1"}\n'
    out, summary, recs = mask(src, "jsonl", chunk_size=8)
    assert out is None and [r["reason"] for r in recs if r["type"] == "unresolved"][0] == "line is not valid JSON"
    out, summary, _ = mask(src, "jsonl", chunk_size=8, partial=True)
    assert out == '{"email": "user1@example.com", "n": 1}\nnot json c@d.co\n{"k": "10.0.0.2"}\n', out


def test_mask_keys():
    out, summary, _ = mask('{"bob@example.org": {"ip": "10.0.0.1"}}', "json", mask_keys=True)
    assert out == '{"user1@example.com": {"ip": "10.0.0.2"}}' and summary["status"] == "complete"
    out, _, _ = mask("bob@example.org: x\n", "yaml", mask_keys=True)
    assert out == "user1@example.com: x\n"


def test_listed_values():
    """Same cases as listed_values in rust/tests/conformance.rs: every form of a listed value found fuzzily gets the
    replacement of the value as listed; only skips the catalog (and NER); invalid lists are refused."""
    src = "john doe, JOHN\nDOE and John Doe; id 48213; ann@example.com\n"
    vals = Values.parse("person_name: [John Doe]\ncustomer_id: [48213]\n", "fuzzy")
    out, _ = Engine(Catalog.load(), config=Config(replace="indexed"), values=vals).mask_text(src)
    assert out == "__FULL_NAME_1__, __FULL_NAME_1__ and __FULL_NAME_1__; id __CUSTOMER_ID_1__; __EMAIL_ADDRESS_1__\n", out
    only = Values.parse('{"customer_id": ["48213"]}', "exact", "only")
    out, _ = Engine(Catalog.load(), config=Config(replace="indexed"), ner=FakeNER("John Doe"), values=only).mask_text(src)
    assert out == "john doe, JOHN\nDOE and John Doe; id __CUSTOMER_ID_1__; ann@example.com\n", out
    for bad, err in (("[a]", "expected a mapping"), ("Person: [a]", "invalid category"), ("a: [x]\nb: [X]", "listed under both"),
                     ("a: [' ,']", "is empty"), ("a: b", "expected a mapping"), ("a: [", "not valid YAML")):
        try:
            Values.parse(bad, "fuzzy")
        except ValueError as e:
            assert err in str(e), (bad, e)
        else:
            raise AssertionError(bad)


def test_indexed_placeholders():
    """Same cases as indexed_placeholders in rust/tests/conformance.rs."""
    src = "ann@example.com bob@example.org ann@example.com 198.51.100.7 password=hunter2hunter2\n"
    out, _ = Engine(Catalog.load(credentials=True), config=Config(replace="indexed")).mask_text(src)
    assert out == "__EMAIL_ADDRESS_1__ __EMAIL_ADDRESS_2__ __EMAIL_ADDRESS_1__ __IP4_ADDRESS_1__ password=__CREDENTIAL_1__\n", out
    data = json.loads(Catalog.load().dumps())
    data["replace"]["placeholder"].update(email="<mail {n}>", ipv4="[ip]")  # {n} kept as it is; added after the rest
    out, _ = Engine(Catalog(data), config=Config(replace="indexed")).mask_text("ann@example.com 198.51.100.7")
    assert out == "<mail 1> [ip]_1", out


def test_replacement_templates():
    data = json.loads(Catalog.load().dumps())
    data["patterns"].append({"id": "last_name.unquoted", "category": "last_name", "regex": "surname=(?P<pii>\\p{Lu}\\p{Ll}+)",
                             "examples": {"match": ["surname=Doe"], "no_match": ["surname=x"]}, "provenance": {"source": "human", "created": "2026-11-23"}})
    data["replace"]["synthetic"].update(email="person{n}@{domain}", ipv6="{nhex}::1")
    data["replace"]["placeholder"]["email"] = "__EMAIL_ADDRESS_{n}__"
    e = Engine(Catalog(data))
    src = "56.25.68.23 56.9.9.9 56.25.68.23 10.1.1.1 ann@corp.example bob@corp.example ann@corp.example cy@x.example surname=Lovelace"
    out, _ = e.mask_text(src)
    assert out == "56.0.0.1 56.0.0.2 56.0.0.1 10.0.0.1 person1@corp.example person2@corp.example person1@corp.example person1@x.example surname=Smith", out
    out, _ = e.mask_text(src, replace="placeholder")
    assert out == ("__IP4_ADDRESS__ __IP4_ADDRESS__ __IP4_ADDRESS__ __IP4_ADDRESS__ __EMAIL_ADDRESS_1__ __EMAIL_ADDRESS_2__ "
                   "__EMAIL_ADDRESS_1__ __EMAIL_ADDRESS_3__ surname=__LAST_NAME__"), out
    data["replace"]["synthetic"]["ipv4"] = "{doc}"
    assert Engine(Catalog(data)).mask_text("ip 56.25.68.23")[0] == "ip 192.0.2.1"
    data["replace"]["synthetic"]["ipv4"] = "{o1}.{o2}.{o3}.{host8}"
    many = " ".join(f"9.9.9.{i}" for i in range(1, 256))
    try:
        Engine(Catalog(data)).mask_text(many)
        raise AssertionError("host8 pool should run out")
    except RuntimeError as err:
        assert "pool exhausted" in str(err)
    for bad, why in [({"ipv4": "{local}"}, "unknown variable {local}"), ({"nosuch": "x"}, "unknown category")]:
        d = json.loads(json.dumps(data))
        d["replace"]["synthetic"].update(bad)
        try:
            Catalog(d)
            raise AssertionError(f"accepted {bad}")
        except CatalogError as err:
            assert why in str(err), err


def test_more_pii_categories():
    src = ("phone: 020 7946 0133, call +44 20 7946 0133 2026; dob: 1984-02-29; created 1984-02-29; "
           "card 4111 1111 1111 1111 order 4111111111111112; IBAN GB82 WEST 1234 5698 7654 32")
    recs = detect(src)
    found = [(r["category"], src.encode()[r["source"][0]:r["source"][1]].decode()) for r in recs if r["type"] == "finding"]
    assert found == [("phone_number", "020 7946 0133"), ("phone_number", "+44 20 7946 0133"), ("date_of_birth", "1984-02-29"),
                     ("payment_card", "4111 1111 1111 1111"), ("iban", "GB82 WEST 1234 5698 7654 32")], found
    out, _, _ = mask(src)
    assert out == ("phone: 000 0000 0001, call +44 00 0000 0002 2026; dob: 1970-01-01; created 1984-02-29; "
                   "card 0000 0000 0000 0018 order 4111111111111112; IBAN GB79 WEST 0000 0000 0000 01"), out
    from nonnymizer.catalog import iban_ok
    assert iban_ok("GB79 WEST 0000 0000 0000 01")
    out, _, _ = mask("dob 07/11/1990 and dob 31/12/1990", replace="placeholder")
    assert out == "dob __DATE_OF_BIRTH__ and dob __DATE_OF_BIRTH__"
    # SSNs: dashed anywhere, spaced or bare only after a field name; synthetic values use area 000, never issued
    src = 'SSN: 536 22 1847, applicant 536-22-1847, 536221847, 666-12-3456, 1-800-55-1234\n{"ssn": "401772093"}'
    out, _, _ = mask(src)
    assert out == 'SSN: 000 00 0001, applicant 000-00-0002, 536221847, 666-12-3456, 1-800-55-1234\n{"ssn": "000000003"}', out
    out, _, _ = mask('{"ssn": "401-77-2093"}', "json", replace="placeholder")
    assert out == '{"ssn": "__SSN__"}', out


def test_credentials_opt_in():
    src = ('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYXJvbEBleGFtcGxlLm5ldCJ9.c2ln\n'
           '{"password": "Correct-Horse-1", "token": "[REDACTED]", "db": "postgresql://app:s3cr3t-pw@db.internal/x"}\n'
           'key AKIAIOSFODNN7EXAMPLE pw: ******\n')
    out, _, _ = mask(src)  # without --credentials only the email inside the JWT is PII
    assert "Correct-Horse-1" in out and "AKIAIOSFODNN7EXAMPLE" in out and "carol@example.net" not in base64.urlsafe_b64decode(out.split(".")[1] + "==").decode()
    e = Engine(Catalog.load(credentials=True))
    out, summary = e.mask_text(src)
    assert summary["status"] == "complete", e.records
    assert out == ('Authorization: Bearer __CREDENTIAL__\n'
                   '{"password": "__CREDENTIAL__", "token": "[REDACTED]", "db": "__CREDENTIAL__"}\n'
                   'key __CREDENTIAL__ pw: ******\n'), out
    assert [r["level"] for r in e.records if r["type"] == "finding"][0] == 0  # the whole JWT, not its decoded parts
    from nonnymizer.catalog import merge
    try:
        Catalog(merge([json.loads(Catalog.load().dumps()), {"categories": ["email"], "patterns": [dict(json.loads(Catalog.load().dumps())["patterns"][0], regex="x+@y")]}]))
        raise AssertionError("conflicting duplicate accepted")
    except CatalogError as err:
        assert "defined differently" in str(err)
    assert main(["check", "--credentials"]) == 0


def test_placeholder_and_locale():
    out, _, _ = mask("ip 10.1.1.1", replace="placeholder")
    assert out == "ip __IP4_ADDRESS__"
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
    ids = [p["id"] for p in json.loads(t.catalog.dumps())["patterns"]]
    assert "person_name.login" in ids and ids == sorted(ids)  # written sorted by id


def test_cli_mask_and_detect(tmp=None):
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        src = Path(d, "in.log")
        src.write_text("user=a%40b.co ip 10.0.0.9\n")
        assert main(["mask", str(src), "--output", str(Path(d, "out.log")), "--report", str(Path(d, "r.jsonl"))]) == 0
        assert Path(d, "out.log").read_text() == "user=user1%40example.com ip 10.0.0.1\n"
        assert main(["detect", str(src), "--report", str(Path(d, "f.jsonl"))]) == 0
        lines = [json.loads(l) for l in Path(d, "f.jsonl").read_text().splitlines()]
        assert [l["type"] for l in lines] == ["finding", "finding", "summary"]
        assert main(["check"]) == 0


def test_hash_tokens():
    # same token as the Rust test hash_tokens in rust/tests/conformance.rs
    e = Engine(config=Config(replace="hash", hash_key="k"))
    assert e.replacer("person_name", "John Baker", "hash") == "__FULL_NAME_dklq23__"
    out, _ = e.mask_text("ip 10.1.1.1 and ip 10.1.1.1, mail ann@example.com\n")
    assert out == "ip __IP4_ADDRESS_ckpzvl__ and ip __IP4_ADDRESS_ckpzvl__, mail __EMAIL_ADDRESS_blvdmq__\n"
    # a token owned by another value gets one more digit
    e = Engine(config=Config(replace="hash", hash_key="k"))
    e.replacer.owner["__FULL_NAME_dklq23__"] = "Someone Else"
    assert e.replacer("person_name", "John Baker", "hash") == "__FULL_NAME_cdklq23__"
    assert Engine(config=Config(replace="hash")).replacer("person_name", "John Baker", "hash") != "__FULL_NAME_dklq23__"
    try:
        Catalog({"schema": 1, "categories": ["email"], "patterns": [], "replace": {"hash": {"email": "__EMAIL__"}}})
        raise AssertionError("a hash template without {hash} must be refused")
    except CatalogError as err:
        assert "{hash}" in str(err)


def test_cli_unmask_and_reverse():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        src, km, out = Path(d, "in.txt"), Path(d, "km.json"), Path(d, "out.txt")
        src.write_text('mail ann@example.com, ip 10.1.1.1\n')
        assert main(["mask", str(src), "--replace", "hash", "--hash-key", "k", "--keymap", str(km), "--output", str(out)]) == 0
        assert out.read_text() == "mail __EMAIL_ADDRESS_blvdmq__, ip __IP4_ADDRESS_ckpzvl__\n"
        assert km.stat().st_mode & 0o077 == 0
        reply = Path(d, "reply.json")
        reply.write_text(json.dumps({"text": "to __EMAIL_ADDRESS_blvdmq__, not __EMAIL_ADDRESS_zzzzzz__"}) + "\n")
        assert main(["unmask", str(reply), "--keymap", str(km), "--output", str(out)]) == 0
        assert json.loads(out.read_text()) == {"text": "to ann@example.com, not __EMAIL_ADDRESS_zzzzzz__"}
        # reverse: COMMAND sees tokens only, its reply is unmasked; the keymap key keeps the tokens stable
        seen = Path(d, "seen.txt")
        cmd = ["--", sys.executable, "-c", f"import sys; t = sys.stdin.read(); open({str(seen)!r}, 'w').write(t); print('re: ' + t.strip())"]
        assert main(["reverse", str(src), "--keymap", str(km), "--output", str(out)] + cmd) == 0
        assert seen.read_text() == "mail __EMAIL_ADDRESS_blvdmq__, ip __IP4_ADDRESS_ckpzvl__\n"
        assert out.read_text() == "re: mail ann@example.com, ip 10.1.1.1\n"
        # masking incomplete (PII in a JSON key): COMMAND is not run
        seen.unlink()
        src.write_text('{"ann@example.com": 1}')
        assert main(["reverse", str(src), "--format", "json"] + cmd) == 2
        assert not seen.exists()
        assert main(["reverse", str(src)]) == 1


def test_cli_help(capsys=None):
    import contextlib
    for argv, needle in (([], "exit codes:"), (["help"], "examples:"), (["help", "mask"], "--mask-keys"),
                         (["help", "train"], "--llm-region")):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert main(argv) == 0
        assert needle in out.getvalue(), argv


def _fixture_values(fx):
    """A fixture's listed values (conformance/values), or None."""
    if "values" not in fx:
        return None
    return Values.parse(fx["values"], fx.get("values_match", "exact"), fx.get("values_mode", "atop"))


def test_conformance_fixtures():
    files = sorted((ROOT / "conformance").rglob("*.json"))
    assert files
    for f in files:
        fx = json.loads(f.read_text())
        dialect = fx.get("sql_dialect")
        cat = Catalog.load(credentials=fx.get("credentials", False))
        recs = list(Engine(cat, config=Config(sql_dialect=dialect), values=_fixture_values(fx)).detect(io.BytesIO(fx["input"].encode()), fx["format"]))
        got = [{k: r[k] for k in ("category", "level", "source", "path", "span")} for r in recs if r["type"] == "finding"]
        assert got == fx["findings"], (f.name, got)
        out, _ = Engine(Catalog.load(credentials=fx.get("credentials", False)), config=Config(sql_dialect=dialect),
                        values=_fixture_values(fx)).mask_text(fx["input"], fx["format"], replace="placeholder")
        assert out == fx["masked"], (f.name, out)


def test_web_explore_segments():
    """The web UI backend splits each conformance input into segments whose cleartext sides join up to the input
    and masked sides to the masked output, with every finding in one segment."""
    sys.path.insert(0, str(ROOT / "web"))
    from server import explore
    for f in sorted((ROOT / "conformance").rglob("*.json")):
        fx = json.loads(f.read_text())
        r = explore({"text": fx["input"], "format": fx["format"], "sql_dialect": fx.get("sql_dialect"),
                     "credentials": fx.get("credentials", False), "replace": "placeholder",
                     **{k: fx[k] for k in ("values", "values_mode", "values_match") if k in fx}})
        marks = [s for s in r["segments"] if not isinstance(s, str)]
        assert "".join(s if isinstance(s, str) else s["clear"] for s in r["segments"]) == fx["input"], f.name
        assert "".join(s if isinstance(s, str) else s["masked"] for s in r["segments"]) == fx["masked"], f.name
        assert sorted(i for s in marks for i in s["ids"]) == list(range(len(r["findings"]))), f.name


def test_invalid_yaml_is_an_input_error():
    """Invalid YAML is a ValueError (the CLI's input error) that does not quote the input."""
    try:
        Engine().mask_text('GET /x {"email": "bob@example.org", "x": 1}\n', "yaml")
        raise AssertionError("no error")
    except ValueError as e:
        assert "line 1, column" in str(e) and "bob" not in str(e), e


def test_ner_span_strips_whitespace():
    from types import SimpleNamespace
    from nonnymizer.ner import _strip
    assert _strip(SimpleNamespace(text="Martha Manley\n", start_char=11, end_char=25)) == (11, 24)
    assert _strip(SimpleNamespace(text=" Ann", start_char=3, end_char=7)) == (4, 7)


def test_web_examples_mask_cleanly():
    """Each example text of the web UI masks in its own format, with findings and nothing left unresolved, and the
    listed values example (fuzzy, as its button sets it) finds something in each."""
    sys.path.insert(0, str(ROOT / "web"))
    from server import explore
    examples = ROOT / "web" / "src" / "examples"
    for name, fmt in (("logs.txt", "text"), ("events.jsonl", "jsonl"), ("customer.json", "json"),
                      ("billing.yaml", "yaml"), ("shop.sql", "sql")):
        r = explore({"text": (examples / name).read_text(), "format": fmt, "sql_dialect": "mysql", "credentials": True,
                     "values": (examples / "values.yaml").read_text(), "values_match": "fuzzy"})
        assert r["findings"] and not r["notes"] and not any(f["unresolved"] for f in r["findings"]), (name, r["notes"])
        assert any(f["pattern"] == "values" for f in r["findings"]), name


def test_web_explore_indexed_placeholders():
    sys.path.insert(0, str(ROOT / "web"))
    from server import explore
    masked = lambda r: [s["masked"] for s in r["segments"] if not isinstance(s, str)]
    r = explore({"text": "a@example.com b@example.com a@example.com 198.51.100.7 password=hunter2hunter2",
                 "replace": "indexed", "credentials": True})
    assert masked(r) == ["__EMAIL_ADDRESS_1__", "__EMAIL_ADDRESS_2__", "__EMAIL_ADDRESS_1__", "__IP4_ADDRESS_1__",
                         "__CREDENTIAL_1__"], masked(r)
    assert masked(explore({"text": "a@example.com b@example.com", "replace": "placeholder"})) == ["__EMAIL_ADDRESS__"] * 2


def test_web_explore_ner():
    sys.path.insert(0, str(ROOT / "web"))
    import server
    saved = server.ner_models, server.ner_model
    server.ner_models, server.ner_model = lambda: ["fake"], lambda model, case: FakeNER("Brent Lovelace")
    try:
        r = server.explore({"text": 'Brent Lovelace {"email": "brent@example.com"}', "ner": "fake", "replace": "placeholder"})
        assert [(f["category"], f["pattern"]) for f in r["findings"]] == [("person_name", "ner"), ("email", "email.basic")]
        assert r["segments"][0] == {"clear": "Brent Lovelace", "masked": "__FULL_NAME__", "ids": [0]}
        for bad in ({"ner": "/tmp/model"}, {"ner": "fake", "ner_case": "upper"}):
            try:
                server.explore({"text": "x", **bad})
                raise AssertionError(bad)
            except ValueError:
                pass
    finally:
        server.ner_models, server.ner_model = saved


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
