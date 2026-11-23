"""nonny: the nonnymizer CLI. Exit codes: 0 complete, 1 invalid input or failure, 2 unresolved findings or incomplete coverage."""

import argparse
import ipaddress
import json
import os
import sys
import tempfile
import tomllib
from dataclasses import fields
from pathlib import Path
from urllib.parse import urlparse

from .catalog import Catalog, CatalogError
from .engine import FORMATS, Config, Engine
from .layers import SQL_DIALECTS
from .kev import KevClient, KevError


def _size(v):
    mult = {"k": 1024, "m": 1024 * 1024}.get(v[-1:].lower(), 1)
    return int(v[:-1] if mult > 1 else v) * mult


def _write_atomic(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
    os.replace(tmp.name, path)


def _err(msg):
    print(f"nonny: {msg}", file=sys.stderr)


def _is_loopback(url):
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parser():
    p = argparse.ArgumentParser(prog="nonny", description="Find PII in nested encodings and mask it with synthetic values.")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--catalog", action="append", help="pattern catalog JSON; repeat to merge several (default: built-in)")
    common.add_argument("--credentials", action="store_true", help="also detect credentials (passwords, API keys, tokens, private keys)")
    common.add_argument("--format", default="text", choices=FORMATS)
    common.add_argument("--encoding", default="utf-8")
    common.add_argument("--sql-dialect", choices=SQL_DIALECTS, help="required with --format sql")
    common.add_argument("--config", help="TOML config with [s1] and [llm] sections (default: ./nonnymizer.toml if present)")
    common.add_argument("--chunk-size", type=_size, default=Config.chunk_size, help="bytes per chunk; k and M suffixes (default 12k)")
    common.add_argument("--back-context", type=int, default=Config.back_context)
    common.add_argument("--max-region", type=_size, default=Config.max_region)
    common.add_argument("--max-depth", type=int, default=Config.max_depth)
    common.add_argument("--max-decoded", type=int, default=Config.max_decoded_factor, help="decoded size limit as a multiple of the scanned text")
    common.add_argument("--max-document", type=_size, default=Config.max_document)

    s1 = argparse.ArgumentParser(add_help=False)
    s1.add_argument("--s1", choices=["http", "bedrock"], help="S1 backend (default: [s1].backend from the config, else none)")
    s1.add_argument("--s1-url", help="System One server URL for the http backend")
    s1.add_argument("--s1-model", help="model name (http) or model ARN (bedrock)")
    s1.add_argument("--s1-region", help="AWS region for the bedrock backend")
    s1.add_argument("--s1-window", type=int, help="S1 window size in tokens (default 384; approximated as 4 characters per token)")
    s1.add_argument("--s1-threshold", type=float)
    s1.add_argument("--allow-remote", action="store_true", help="allow sending input text to non-local backends")

    d = sub.add_parser("detect", parents=[common, s1], help="report PII spans without changing the input")
    d.add_argument("input", nargs="?", help="input file (default: stdin)")
    d.add_argument("--report", help="write JSON Lines here instead of stdout")
    d.add_argument("--s1-localize", action="store_true", help="experimental: locate contextual entities with the S1 model")

    m = sub.add_parser("mask", parents=[common], help="replace catalog matches; no models, no network")
    m.add_argument("input", nargs="?", help="input file (default: stdin)")
    m.add_argument("--output", help="write here instead of stdout (atomic; nothing is written if processing stops)")
    m.add_argument("--report", help="write JSON Lines findings here")
    m.add_argument("--replace", default="synthetic", choices=["synthetic", "placeholder"])
    m.add_argument("--locale", default="en")
    m.add_argument("--partial", action="store_true", help="write output even when findings are unresolved")
    m.add_argument("--mask-keys", action="store_true", help="also replace PII in JSON and YAML mapping keys")

    t = sub.add_parser("train", parents=[common, s1], help="amend the catalog with an S1 model and an LLM")
    t.add_argument("inputs", nargs="*", help="files or directories (default: stdin)")
    t.add_argument("--out", help="write the amended catalog here")
    t.add_argument("--in-place", action="store_true", help="overwrite --catalog")
    t.add_argument("--report", help="write the training report JSON here (default: stderr)")
    t.add_argument("--llm-model")
    t.add_argument("--llm-region")
    t.add_argument("--llm-effort", choices=["low", "medium", "high", "xhigh", "max"])
    t.add_argument("--max-rounds", type=int, default=3)
    t.add_argument("--max-llm-attempts", type=int, default=2)

    c = sub.add_parser("check", help="validate a catalog and run its examples")
    c.add_argument("--catalog", action="append")
    c.add_argument("--credentials", action="store_true")
    return p


def _load_config(a):
    path = a.config or ("nonnymizer.toml" if Path("nonnymizer.toml").exists() else None)
    if not path:
        return {}
    with open(path, "rb") as f:
        return tomllib.load(f)


def _make_s1(a, conf):
    sc = conf.get("s1", {})
    backend = a.s1 or sc.get("backend")
    if not backend:
        return None
    allow = a.allow_remote or sc.get("allow_remote", False)
    if backend == "http":
        url = a.s1_url or sc.get("url", "http://127.0.0.1:8009")
        if not _is_loopback(url) and not allow:
            raise ValueError(f"S1 server {url} is not local; pass --allow-remote or set allow_remote in [s1]")
        _err(f"input text is sent to the S1 server at {url}")
        return KevClient(url, a.s1_model or sc.get("model", "kev-latest"), api_key=os.environ.get("KEV_API_KEY"))
    if not allow:
        raise ValueError("the bedrock S1 backend sends input to AWS; pass --allow-remote or set allow_remote in [s1]")
    from .s1 import BedrockS1

    model, region = a.s1_model or sc.get("model"), a.s1_region or sc.get("region")
    if not model or not region:
        raise ValueError("the bedrock S1 backend needs a model ARN and a region")
    _err(f"input text is sent to the Bedrock S1 model {model} in {region}")
    return BedrockS1(model, region)


def _config(a, conf, **extra):
    sc = conf.get("s1", {})
    kw = dict(chunk_size=a.chunk_size, back_context=a.back_context, max_region=a.max_region, max_depth=a.max_depth,
              max_decoded_factor=a.max_decoded, max_document=a.max_document, sql_dialect=a.sql_dialect)
    tokens = getattr(a, "s1_window", None) or sc.get("window_tokens")
    if tokens:
        kw["s1_window"] = tokens * 4  # ponytail: 4 chars per token for Latin scripts; use the S1 tokenizer if CJK windows run long
    if getattr(a, "s1_threshold", None) is not None:
        kw["s1_threshold"] = a.s1_threshold
    if "thresholds" in sc:
        kw["s1_thresholds"] = dict(sc["thresholds"])
    kw.update(extra)
    return Config(**{k: v for k, v in kw.items() if k in {f.name for f in fields(Config)}})


def _open_input(path):
    return open(path, "rb") if path else sys.stdin.buffer


def main(argv=None):
    a = _parser().parse_args(argv)
    try:
        catalog = Catalog.load(a.catalog, credentials=a.credentials)
    except (OSError, ValueError) as e:
        _err(f"cannot load catalog: {e}")
        return 1
    if a.command == "check":
        errs = catalog.check_examples()
        for e in errs:
            _err(e)
        print(f"{len(catalog.patterns)} patterns, {len(errs)} example failures", file=sys.stderr)
        return 1 if errs else 0
    try:
        conf = _load_config(a)
        s1 = _make_s1(a, conf) if a.command in ("detect", "train") else None
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        _err(str(e))
        return 1
    except ImportError as e:
        _err(f"{e}; install with: pipx inject nonnymizer 'anthropic[bedrock]'")
        return 1
    try:
        if a.command == "detect":
            return _detect(a, conf, catalog, s1)
        if a.command == "mask":
            return _mask(a, conf, catalog)
        return _train(a, conf, catalog, s1)
    except (OSError, ValueError, UnicodeError, RuntimeError) as e:  # undecodable input, invalid JSON/YAML, exhausted pools
        _err(f"cannot process input: {e}")
        return 1


def _detect(a, conf, catalog, s1):
    engine = Engine(catalog, s1, _config(a, conf, localize=a.s1_localize))
    out = open(a.report, "w", encoding="utf-8") if a.report else sys.stdout
    try:
        with _open_input(a.input) as inp:
            for rec in engine.detect(inp, a.format, a.encoding):
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")
    finally:
        if a.report:
            out.close()
    for w in rec["warnings"]:
        _err(f"warning: {w}")
    _err(f"{rec['status']}, {rec['findings']} findings, {rec['unresolved']} unresolved")
    return 0 if rec["status"] == "complete" else 2


def _mask(a, conf, catalog):
    if a.output and a.input and Path(a.output).resolve() == Path(a.input).resolve():
        _err("--output must not overwrite the input file")
        return 1
    engine = Engine(catalog, None, _config(a, conf, replace=a.replace, locale=a.locale, partial=a.partial, mask_keys=a.mask_keys))
    if a.output:
        out = tempfile.NamedTemporaryFile(dir=Path(a.output).parent, delete=False)
    else:
        out = sys.stdout.buffer
    try:
        with _open_input(a.input) as inp:
            summary = engine.mask(inp, out, a.format, a.encoding)
    finally:
        if a.output:
            out.close()
    if a.output:
        if summary["output"] == "written":
            os.replace(out.name, a.output)
        else:
            os.unlink(out.name)
    if a.report:
        _write_atomic(a.report, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in engine.records).encode())
    for r in engine.records:
        if r["type"] == "unresolved":
            _err(f"unresolved {r.get('category', '')} at bytes {r['source']}: {r['reason']}")
    for w in summary["warnings"]:
        _err(f"warning: {w}")
    _err(f"{summary['status']}, {summary['findings']} findings, {summary['unresolved']} unresolved")
    if summary["output"] == "stopped":
        _err("output stopped at the first unresolved finding (use --partial to override)")
    return 0 if summary["status"] == "complete" else 2


def _train(a, conf, catalog, s1):
    from .train import BedrockLLM, LLMError, Trainer

    if not (a.out or a.in_place):
        _err("train needs --out or --in-place")
        return 1
    if a.in_place and (not a.catalog or len(a.catalog) > 1 or a.credentials):
        _err("--in-place needs exactly one --catalog and no --credentials")
        return 1
    if s1 is None:
        _err("train needs an S1 backend (--s1 or [s1] in the config)")
        return 1
    lc = conf.get("llm", {})
    if not (a.allow_remote or lc.get("allow_remote", False)):
        _err("the bedrock LLM backend sends masked input to AWS; pass --allow-remote or set allow_remote in [llm]")
        return 1
    region, model = a.llm_region or lc.get("region"), a.llm_model or lc.get("model", "anthropic.claude-opus-5-5")
    if not region:
        _err("the LLM backend needs a region (--llm-region or [llm].region)")
        return 1
    try:
        llm = BedrockLLM(region, model, a.llm_effort or lc.get("effort", "high"))
    except ImportError as e:
        _err(f"{e}; install with: pipx inject nonnymizer 'anthropic[bedrock]'")
        return 1
    _err(f"masked input text is sent to the Bedrock LLM {model} in {region}")
    trainer = Trainer(catalog, s1, llm, _config(a, conf), a.max_rounds, a.max_llm_attempts, log=lambda m: _err(m))
    paths = [Path(p) for p in a.inputs]
    files = [f for p in paths for f in (sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p])]
    try:
        if files:
            for f in files:
                with open(f, "rb") as inp:
                    trainer.run(str(f), inp, a.format, a.encoding)
        else:
            trainer.run("<stdin>", sys.stdin.buffer, a.format, a.encoding)
    except LLMError as e:
        _err(f"stopping: {e}")
        trainer.report["errors"].append(str(e))
    dest = a.catalog[0] if a.in_place else a.out
    _write_atomic(dest, trainer.catalog.dumps().encode())
    report = json.dumps(trainer.report, indent=2) + "\n"
    if a.report:
        _write_atomic(a.report, report.encode())
    else:
        sys.stderr.write(report)
    r = trainer.report
    _err(f"{r['windows']} windows, {r['s1_positive_raw']} S1-positive, {len(r['amendments'])} amendments, "
         f"{r['unresolved']} unresolved; catalog written to {dest}")
    return 1 if r["errors"] else 2 if r["unresolved"] else 0


if __name__ == "__main__":
    sys.exit(main())
