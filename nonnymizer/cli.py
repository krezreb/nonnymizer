"""nonnymizer CLI. Exit codes: 0 complete, 1 invalid input or failure, 2 unresolved findings or incomplete coverage."""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .core import FORMATS, Anonymizer, Config
from .kev import KevClient


def _write_atomic(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent or ".", delete=False) as tmp:
        tmp.write(data)
    os.replace(tmp.name, path)


def main(argv=None):
    p = argparse.ArgumentParser(prog="nonnymizer", description="Detect PII and replace it with synthetic values.")
    p.add_argument("command", choices=["detect", "anonymize"])
    p.add_argument("input", nargs="?", help="input file (default: stdin)")
    p.add_argument("--format", default="text", choices=FORMATS)
    p.add_argument("--encoding", default="utf-8")
    p.add_argument("--output", help="anonymize: write output here instead of stdout")
    p.add_argument("--report", help="write the JSON report here (detect without --report prints it to stdout)")
    p.add_argument("--partial", action="store_true", help="anonymize: emit output even when processing is incomplete")
    p.add_argument("--kev-url", default="http://127.0.0.1:8009")
    p.add_argument("--kev-model", default="kev-latest")
    p.add_argument("--no-model", action="store_true", help="pattern detectors only; names and addresses are not checked")
    p.add_argument("--direct", action="store_true", help="score candidate spans without the presence question")
    p.add_argument("--locale", default="en")
    p.add_argument("--chunk-chars", type=int, default=Config.chunk_chars)
    p.add_argument("--overlap-chars", type=int, default=Config.overlap_chars)
    p.add_argument("--max-window", type=int, default=Config.max_window)
    p.add_argument("--max-questions", type=int, default=Config.max_questions)
    p.add_argument("--presence-threshold", type=float, default=Config.presence_threshold)
    p.add_argument("--span-threshold", type=float, default=Config.span_threshold)
    a = p.parse_args(argv)

    if a.output and a.input and Path(a.output).resolve() == Path(a.input).resolve():
        p.error("--output must not overwrite the input file")
    try:
        raw = Path(a.input).read_bytes() if a.input else sys.stdin.buffer.read()
        text = raw.decode(a.encoding)
    except (OSError, UnicodeDecodeError, LookupError) as e:
        print(f"nonnymizer: cannot read input: {e}", file=sys.stderr)
        return 1

    cfg = Config(chunk_chars=a.chunk_chars, overlap_chars=a.overlap_chars, presence=not a.direct,
                 presence_threshold=a.presence_threshold, span_threshold=a.span_threshold, max_window=a.max_window,
                 max_questions=a.max_questions, locale=a.locale, partial=a.partial)
    kev = None if a.no_model else KevClient(a.kev_url, a.kev_model, api_key=os.environ.get("KEV_API_KEY"))
    engine = Anonymizer(classifier=kev, config=cfg)
    try:
        result = engine.detect(text, a.format) if a.command == "detect" else engine.anonymize(text, a.format)
        out = None if result.text is None else result.text.encode(a.encoding)
    except (ValueError, RuntimeError) as e:  # includes UnicodeEncodeError for replacements the encoding can't hold
        print(f"nonnymizer: {e}", file=sys.stderr)
        return 1

    for w in result.warnings:
        print(f"nonnymizer: warning: {w}", file=sys.stderr)
    for u in result.unresolved:
        print(f"nonnymizer: unresolved {u.category} in [{u.start}, {u.end}): {u.reason}", file=sys.stderr)
    print(f"nonnymizer: {result.status}, {len(result.findings)} findings, {len(result.unresolved)} unresolved", file=sys.stderr)

    report = json.dumps(result.to_dict(), indent=2).encode() + b"\n"
    if a.report:
        _write_atomic(a.report, report)
    elif a.command == "detect":
        sys.stdout.buffer.write(report)
    if a.command == "anonymize":
        if out is None:
            print("nonnymizer: no output written (incomplete; use --partial to override)", file=sys.stderr)
        elif a.output:
            _write_atomic(a.output, out)
        else:
            sys.stdout.buffer.write(out)
    return 0 if result.status == "complete" else 2


if __name__ == "__main__":
    sys.exit(main())
