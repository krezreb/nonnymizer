"""Run with `python -m pytest tests` or `python tests/test_nonnymizer.py`. No S1 server needed."""

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nonnymizer import Anonymizer, Config, KevClient, KevError  # noqa: E402
from nonnymizer.core import find_patterns  # noqa: E402


class FakeKev:
    """Answers like an S1 model would if it knew exactly which strings are names and addresses."""

    def __init__(self, names=(), addresses=(), present=None):
        self.names, self.addresses, self.present = set(names), set(addresses), present
        self.calls = 0

    def ask(self, state, questions):
        self.calls += 1
        out = {}
        for qid, q in questions.items():
            ins = q["instructions"]
            known = self.names if "person" in ins else self.addresses
            m = re.match(r'Is the text (".*") \(occurrence', ins)
            if m:
                yes = json.loads(m.group(1)) in known
            else:
                yes = self.present if self.present is not None else any(k in state for k in known)
            out[qid] = {"type": "noul", "noul": 0.97 if yes else 0.02}
        return out


def cats(text):
    return [(f.category, text[f.start:f.end]) for f in find_patterns(text)]


def test_patterns():
    assert cats("mail bob.smith@mail.example.org.") == [("email", "bob.smith@mail.example.org")]
    assert cats("bad .bob@x.com a..b@x.com c@x.c c@-x.com") == []
    assert cats("at 10.0.0.1, not 999.1.1.1 or v1.2.3.4.5 or 01.2.3.4") == [("ipv4", "10.0.0.1")]
    assert cats("host 2001:db8::1. Time 12:30:45, MAC 00:1a:2b:3c:4d:5e, std::vector, ::") == [("ipv6", "2001:db8::1")]
    # mapped address: one IPv6 finding wins over the embedded IPv4 after resolution
    found = Anonymizer(FakeKev()).detect("x ::ffff:10.0.0.1 y").findings
    assert [(f.category, f.start, f.end) for f in found] == [("ipv6", 2, 17)]


def test_anonymize_end_to_end():
    text = "Contact Alice Martin at alice@corp.io from 10.1.2.3. Alice Martin lives at 12 Rue de la Paix, Paris."
    kev = FakeKev(names={"Alice Martin"}, addresses={"12 Rue de la Paix, Paris"})
    r = Anonymizer(kev).anonymize(text)
    assert r.status == "complete" and not r.unresolved, r.unresolved
    assert [(f.category, text[f.start:f.end]) for f in r.findings] == [
        ("person_name", "Alice Martin"), ("email", "alice@corp.io"), ("ipv4", "10.1.2.3"),
        ("person_name", "Alice Martin"), ("postal_address", "12 Rue de la Paix, Paris")]
    assert r.text == ("Contact James Smith at user1@example.com from 192.0.2.1. James Smith lives at 1 Maple Street, Springfield.")
    assert "text" not in json.dumps(r.to_dict()) and "Alice" not in json.dumps(r.to_dict())


def test_locale_and_unsupported_locale():
    kev = FakeKev(names={"Bob"})
    assert Anonymizer(kev, Config(locale="de")).anonymize("Hi Bob").text == "Hi Lukas"
    r = Anonymizer(kev, Config(locale="xx")).anonymize("Hi Bob")
    assert r.text == "Hi James" and "not supported" in r.warnings[0]


def test_unresolved_is_strict():
    kev = FakeKev(present=True)  # says names exist but accepts no span
    r = Anonymizer(kev).anonymize("Hello there, mail a@b.co")
    assert r.status == "incomplete" and r.text is None and r.unresolved
    r = Anonymizer(kev, Config(partial=True)).anonymize("Hello there, mail a@b.co")
    assert r.text == "Hello there, mail user1@example.com"


def test_question_budget():
    r = Anonymizer(FakeKev(names={"Ann"}), Config(max_questions=5)).detect("one two three Ann")
    assert r.status == "incomplete" and "budget" in r.unresolved[0].reason


def test_no_model_is_incomplete():
    r = Anonymizer(None).anonymize("a@b.co")
    assert r.status == "incomplete" and r.text is None and "disabled" in r.warnings[0]


def test_chunk_boundary_dedup():
    text = ("word " * 40) + "Grace Hopper" + (" word" * 40)
    cfg = Config(chunk_chars=60, overlap_chars=30)
    r = Anonymizer(FakeKev(names={"Grace Hopper"}), cfg).detect(text)
    assert [text[f.start:f.end] for f in r.findings] == ["Grace Hopper"]
    assert r.status == "complete"


def test_direct_mode_skips_presence():
    kev = FakeKev(names={"Ann"})
    r = Anonymizer(kev, Config(presence=False)).detect("hi Ann")
    assert kev.calls == 2 and [f.category for f in r.findings] == ["person_name"]  # one request per category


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


def test_kev_down_is_unresolved():
    r = Anonymizer(KevClient("http://127.0.0.1:9", retries=0, timeout=2)).detect("Hi Ann")
    assert r.status == "incomplete" and len(r.unresolved) == 2


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
