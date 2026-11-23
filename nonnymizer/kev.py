"""Client for a local S1 model server, such as Kev (TypeSafe System One API, POST /v1/systemone)."""

import json
import urllib.error
import urllib.request


class KevError(Exception):
    """S1 call failed. Messages never include request or response bodies, which can hold PII."""


class KevClient:
    def __init__(self, base_url="http://127.0.0.1:8009", model="kev-latest", api_key=None, timeout=120.0, retries=2):
        self.url = base_url.rstrip("/") + "/v1/systemone"
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.retries = retries

    def ask(self, state, questions):
        """Send one request; return {question_id: answer}. Retries only transport errors and 5xx."""
        body = json.dumps({"state": state, "model": self.model, "questions": questions}).encode()
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(self.url, body, headers)
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    answers = json.load(r)["answers"]
                break
            except urllib.error.HTTPError as e:
                if e.code < 500 or attempt == self.retries:
                    raise KevError(f"S1 server returned HTTP {e.code}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                if attempt == self.retries:
                    raise KevError(f"S1 server unreachable at {self.url}: {type(e).__name__}") from None
            except (ValueError, KeyError):
                raise KevError("S1 response is not a System One answer object") from None
        return check_answers(questions, answers)


def check_answers(questions, answers):
    """Validate a System One answer object against the questions asked."""
    if not isinstance(answers, dict):
        raise KevError("S1 response is not a System One answer object")
    for qid, q in questions.items():
        a = answers.get(qid)
        if q["type"] == "noul" and not (isinstance(a, dict) and isinstance(a.get("noul"), (int, float)) and 0 <= a["noul"] <= 1):
            raise KevError(f"S1 answer for question {qid!r} is missing or invalid")
    return answers
