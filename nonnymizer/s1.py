"""S1 model helpers: windows, presence questions, optional span localization, and the Bedrock backend.

An S1 backend is anything with ask(state, questions) -> answers in System One form (see kev.KevClient).
"""

import json
import re

from .kev import KevError, check_answers

DESCRIPTIONS = {
    "email": "an email address",
    "ipv4": "an IPv4 address",
    "ipv6": "an IPv6 address",
    "person_name": "a person's name",
    "first_name": "a person's first name",
    "last_name": "a person's last name",
    "postal_address": "a postal address",
    "phone_number": "a phone number",
    "date_of_birth": "a date of birth",
    "payment_card": "a payment card number",
    "iban": "a bank account number (IBAN)",
    "credential": "a password, API key, access token, private key or other credential",
}
_TARGET = {"person_name": "a person's full name", "postal_address": "a complete postal address"}
PLACEHOLDER_NOTE = "Tokens such as [PII_EMAIL] are placeholders for data that was already removed; they are not personal data."


def describe(category):
    return DESCRIPTIONS.get(category, category.replace("_", " "))


def windows(text, size, overlap):
    """(start, end) windows of at most `size` chars, cut at whitespace where possible, never starting mid-word."""
    out, start, n = [], 0, len(text)
    while start < n:
        end = min(n, start + size)
        if end < n:
            cut = max(text.rfind(" ", start + size // 2, end), text.rfind("\n", start + size // 2, end))
            if cut > start:
                end = cut
        out.append((start, end))
        if end >= n:
            break
        nxt = max(end - overlap, start + 1)
        while nxt < end and not text[nxt - 1].isspace():
            nxt += 1
        start = nxt
    return out


def presence(client, texts, categories):
    """One request per text; returns [{category: probability}]."""
    qs = {c: {"type": "noul", "instructions": f"Does this text contain {describe(c)}? {PLACEHOLDER_NOTE}"} for c in categories}
    return [{c: client.ask(t, qs)[c]["noul"] for c in categories} for t in texts]


_WORD = re.compile(r"\w+(?:['’.-]\w+)*")


def locate(client, text, categories, cfg):
    """Score contiguous word windows as exact entities. Returns ([(category, start, end, score)], [(category, reason)])."""
    words = [m.span() for m in _WORD.finditer(text)]
    cands = [(words[i][0], words[j][1]) for i in range(len(words))
             for j in range(i, min(i + cfg.max_span_tokens, len(words)))]
    spans, unresolved = [], []
    for c in categories:
        if len(cands) > cfg.max_questions:
            unresolved.append((c, f"{len(cands)} candidates exceed question budget {cfg.max_questions}"))
            continue
        qs = {}
        for k, (s, e) in enumerate(cands):
            span = text[s:e]
            qs[f"q{k}"] = {"type": "noul", "instructions":
                           f"Is the text {json.dumps(span, ensure_ascii=False)} (occurrence {text.count(span, 0, s) + 1} of that exact string)"
                           f" exactly {_TARGET.get(c, describe(c))}, with no missing or extra words?"}
        ans = client.ask(text, qs) if qs else {}
        hits = [(c, s, e, ans[f"q{k}"]["noul"]) for k, (s, e) in enumerate(cands) if ans[f"q{k}"]["noul"] >= cfg.span_threshold]
        if not hits:
            unresolved.append((c, "S1 model reports this category present but accepted no span"))
        spans += hits
    return spans, unresolved


class BedrockS1:
    """S1 model deployed on AWS Bedrock (for example through Custom Model Import), called with InvokeModel."""

    def __init__(self, model_arn, region):
        import boto3  # optional dependency: pipx inject nonnymizer 'anthropic[bedrock]'

        self.model_arn = model_arn
        self.client = boto3.client("bedrock-runtime", region_name=region)

    def ask(self, state, questions):
        # ponytail: assumes the deployed model accepts and returns the System One JSON body unchanged;
        # Stage 3 must verify this per model and add a request/response mapping if it does not
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            r = self.client.invoke_model(modelId=self.model_arn, contentType="application/json", accept="application/json",
                                         body=json.dumps({"state": state, "questions": questions}))
            answers = json.loads(r["body"].read())["answers"]
        except ClientError as e:
            raise KevError(f"Bedrock S1 call failed: {e.response.get('Error', {}).get('Code', 'error')}") from None
        except BotoCoreError as e:
            raise KevError(f"Bedrock S1 call failed: {type(e).__name__}") from None
        except (ValueError, KeyError):
            raise KevError("Bedrock S1 response is not a System One answer object") from None
        return check_answers(questions, answers)
