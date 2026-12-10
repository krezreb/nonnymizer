"""nonny: the nonnymizer CLI. Exit codes: 0 complete, 1 invalid input or failure, 2 unresolved findings or incomplete coverage."""

import argparse
import io
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import fields
from pathlib import Path
from urllib.parse import urlparse

from .catalog import Catalog, CatalogError
from .engine import FORMATS, Config, Engine, unmasker
from .layers import SQL_DIALECTS
from .ner import CASES
from .values import MATCHES, MODES, Values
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


EXIT_CODES = """exit codes:
  0  complete
  1  invalid input, configuration or catalog, or a processing failure
  2  unresolved findings or incomplete coverage (mask output stopped unless --partial)"""

OVERVIEW = f"""examples:
  nonny mask app.log --output masked.log
  cat app.log | nonny mask --replace placeholder
  nonny mask dump.sql --format sql --sql-dialect mysql --credentials --output masked.sql
  nonny detect events.jsonl --format jsonl --report findings.jsonl
  nonny reverse -- llm 'summarize this ticket' < ticket.txt
  nonny check --catalog my-patterns.json

PII is found inside nested encodings (JSON strings, YAML scalars, SQL strings and comments,
Base64, URL encoding, HTML entities) and replaced in place, keeping each encoding valid.
Run "nonny help <command>" or "nonny <command> --help" for each command's options.

Every option can also be set with an environment variable: NONNY_ and the option name in
capitals with underscores (--ner-case lower is NONNY_NER_CASE=lower). Switches take 1/0,
true/false, yes/no or on/off; repeated options (--catalog) take a list separated by "{os.pathsep}".
The command line wins over the environment, and the environment over the config file.

{EXIT_CODES}"""

FORMATS_HELP = """formats:
  text    streamed in chunks; logs, stack traces, emails (default)
  jsonl   streamed, cut at line ends; invalid lines are reported
  sql     streamed, cut after statements; needs --sql-dialect
  json    read whole (up to --max-document); keys reported only, unless --mask-keys
  yaml    read whole; plain, quoted, literal and folded scalars are edited in place"""

MASK_EPILOG = f"""examples:
  nonny mask app.log --output masked.log
  cat app.log | nonny mask > masked.log
  nonny mask config.yaml --format yaml --output masked.yaml
  nonny mask events.jsonl --format jsonl --mask-keys > masked.jsonl
  nonny mask dump.sql --format sql --sql-dialect mysql --output masked.sql --report findings.jsonl
  nonny mask app.log --replace placeholder     # __EMAIL_ADDRESS__, __IP4_ADDRESS__, ...
  nonny mask app.log --replace indexed         # __EMAIL_ADDRESS_1__, __EMAIL_ADDRESS_2__, ... one number per value
  nonny mask app.log --ner en_core_web_md --ner-case lower   # also person names (spaCy)
  nonny mask app.log --values people.yaml --values-match fuzzy  # also these names, in any case or spacing
  nonny mask app.log --values people.yaml --values-mode only    # only these values: no catalog, no NER
  nonny mask app.log --replace hash --keymap map.json        # __FULL_NAME_e2g478__; undo with nonny unmask

Replacements are consistent within a run: the same value always gets the same
replacement. By default an IPv4 address keeps its first octet (56.25.68.23 becomes
56.0.0.1), emails become userN@example.com and IPv6 addresses use 2001:db8::/32.
Masking is strict: if a finding cannot be replaced safely, output stops there and the
exit code is 2; --partial writes the output anyway.

--replace hash writes tokens such as __FULL_NAME_e2g478__: an HMAC of the value, so the
same value gets the same token in every run that uses the same --hash-key (default: a
random key per run). --keymap FILE saves the key and every token with its original value
(in the clear, mode 0600) for nonny unmask, and reuses them when the file exists.

{FORMATS_HELP}

{EXIT_CODES}"""

UNMASK_EPILOG = f"""examples:
  nonny unmask reply.txt --keymap map.json
  some-tool < masked.json | nonny unmask --keymap map.json --format json

Puts back the original values of the hash tokens listed in the keymap that
"nonny mask --replace hash --keymap" wrote, re-encoding every layer (a value restored
inside a JSON string is escaped). Other text, and tokens not in the keymap, are kept.
A token that cannot be restored is reported and left in place; the output is written.

{FORMATS_HELP}

{EXIT_CODES}"""

REVERSE_EPILOG = f"""examples:
  nonny reverse -- llm -m claude 'summarize this ticket' < ticket.txt
  nonny reverse ticket.txt --ner en_core_web_md --keymap chat.json -- llm -c 'reply to the customer'
  nonny reverse req.json --format json -- curl -s https://api.example/v1/x --data-binary @-

Masks the input with hash tokens, runs COMMAND with the masked text on its stdin, and
puts the original values back into COMMAND's stdout. Use it to send data to a service you
do not trust with PII: only masked text reaches COMMAND, and the mapping stays in memory
(or in --keymap, so that tokens stay the same over several calls). If masking is not
complete, COMMAND is not run. Only what the catalog (and --ner) finds is masked.
COMMAND's stdout is read as text; JSON in it is unescaped and re-escaped correctly.
COMMAND's stderr is passed through unchanged.

exit codes:
  0  complete
  1  invalid input, configuration or catalog, or a processing failure
  2  masking incomplete (COMMAND not run), or a token in the reply could not be restored
  N  COMMAND's own exit code when it fails (its output is still unmasked and written)

{FORMATS_HELP}"""

DETECT_EPILOG = f"""examples:
  nonny detect app.log
  nonny detect events.jsonl --format jsonl --report findings.jsonl
  nonny detect app.log --s1 http --s1-url http://127.0.0.1:8009
  nonny detect app.log --ner en_core_web_md --ner-case lower

Output is JSON Lines: one "finding" record per match (category, pattern, encoding level,
byte range in the input, decoding path, span in the decoded text), "unresolved" records,
and a final "summary". Raw PII is never written to reports. Detect does not fail just
because PII was found.

{FORMATS_HELP}

{EXIT_CODES}"""

TRAIN_EPILOG = f"""examples:
  nonny train tests/corpus/ --catalog patterns.json --out patterns.next.json \\
      --s1 http --llm-region eu-west-1 --allow-remote --report training.json

For each window: ask the S1 model whether there is PII, mask it with the catalog, ask
again, and if PII remains ask the LLM to amend the catalog. Proposed patterns are
validated (dialect, examples, negative corpus) before they are accepted. Use test data
only: unmasked windows go to the S1 model and masked windows go to the LLM.
Needs the Bedrock extras: pipx inject nonnymizer 'anthropic[bedrock]'

{EXIT_CODES}"""

CHECK_EPILOG = """examples:
  nonny check
  nonny check --credentials
  nonny check --catalog my-patterns.json --catalog extra.json

exit codes:
  0  the catalog is valid and every example passes
  1  the catalog is invalid or an example fails"""


class _Fmt(argparse.RawDescriptionHelpFormatter):
    def __init__(self, prog):
        super().__init__(prog, max_help_position=32)


def _catalog_args(p):
    g = p.add_argument_group("catalog")
    g.add_argument("--catalog", action="append", metavar="FILE",
                   help="pattern catalog JSON; repeat to merge several (default: the built-in catalog)")
    g.add_argument("--credentials", action="store_true",
                   help="also detect credentials: passwords, API keys, tokens, private keys (opt-in)")


def _hash_args(g):
    g.add_argument("--hash-key", metavar="KEY",
                   help="HMAC key for hash tokens; prefer the variable, the command line is visible to other users "
                        "(default: the keymap's key, else random per run)")
    g.add_argument("--keymap", metavar="FILE",
                   help="read and update this map of hash tokens to original values (PII in the clear, mode 0600)")


def _parser():
    p = argparse.ArgumentParser(prog="nonny", formatter_class=_Fmt, epilog=OVERVIEW,
                                description="Find PII in logs, data files and nested encodings, and mask it.")
    sub = p.add_subparsers(dest="command", metavar="<command>", title="commands")

    cat = argparse.ArgumentParser(add_help=False)
    _catalog_args(cat)
    common = argparse.ArgumentParser(add_help=False)
    g = common.add_argument_group("input")
    g.add_argument("--format", default="text", choices=FORMATS, help="input format (default: text); see formats below")
    g.add_argument("--encoding", default="utf-8", help="input text encoding (default: utf-8)")
    g.add_argument("--sql-dialect", choices=SQL_DIALECTS, help="SQL string and comment syntax; required with --format sql")
    g.add_argument("--config", metavar="FILE",
                   help="TOML config with [s1] and [llm] sections (default: ./nonnymizer.toml if present)")
    g = common.add_argument_group("processing limits", "sizes accept k and M suffixes (12k, 1M)")
    g.add_argument("--chunk-size", type=_size, default=Config.chunk_size, metavar="SIZE",
                   help="bytes read per chunk (default: 12k)")
    g.add_argument("--back-context", type=int, default=Config.back_context, metavar="N",
                   help="characters kept before each chunk for context (default: %(default)s)")
    g.add_argument("--max-region", type=_size, default=Config.max_region, metavar="SIZE",
                   help="how far a chunk may grow to finish a line, statement or encoded block (default: 1M)")
    g.add_argument("--max-depth", type=int, default=Config.max_depth, metavar="N",
                   help="maximum levels of nested encodings to decode (default: %(default)s)")
    g.add_argument("--max-decoded", type=int, default=Config.max_decoded_factor, metavar="N",
                   help="decoded size limit, as a multiple of the scanned text (default: %(default)s)")
    g.add_argument("--max-document", type=_size, default=Config.max_document, metavar="SIZE",
                   help="largest json or yaml document, which is read whole (default: 256M)")

    s1 = argparse.ArgumentParser(add_help=False)
    g = s1.add_argument_group("S1 model", "a System One model (Kev or similar) that answers whether text contains PII")
    g.add_argument("--s1", choices=["http", "bedrock"], help="S1 backend (default: [s1].backend from the config, else none)")
    g.add_argument("--s1-url", metavar="URL", help="System One server URL for the http backend (default: http://127.0.0.1:8009)")
    g.add_argument("--s1-model", metavar="NAME", help="model name (http, default: kev-latest) or model ARN (bedrock)")
    g.add_argument("--s1-region", metavar="REGION", help="AWS region for the bedrock backend")
    g.add_argument("--s1-window", type=int, metavar="TOKENS", help="window size in tokens (default: 384, about 4 characters per token)")
    g.add_argument("--s1-threshold", type=float, metavar="P", help="score above which a window counts as PII (default: 0.5)")
    g.add_argument("--allow-remote", action="store_true",
                   help="allow sending input text to non-local backends (Bedrock, remote S1 servers)")

    ner = argparse.ArgumentParser(add_help=False)
    g = ner.add_argument_group("NER", "person names from a local spaCy model; optional, see: make install_python_ner")
    g.add_argument("--ner", metavar="MODEL",
                   help="spaCy model: en_core_web_md (fast) or en_core_web_trf (more accurate, slow on CPU)")
    g.add_argument("--ner-case", default="none", choices=CASES,
                   help="change case before NER, offsets kept: lower suits md, title suits trf (default: none)")
    vals = argparse.ArgumentParser(add_help=False)
    g = vals.add_argument_group("listed values", "values known to be PII, by category, from a YAML or JSON file")
    g.add_argument("--values", metavar="FILE",
                   help="mapping of category to values, such as person_name: [Jane Doe, John Smith]; see examples below")
    g.add_argument("--values-mode", default="atop", choices=MODES,
                   help="atop: as well as what the catalog (and --ner) finds (default); only: these values alone")
    g.add_argument("--values-match", default="exact", choices=MATCHES,
                   help="exact (default), or fuzzy: ignore case, accents, whitespace, line breaks and commas")

    d = sub.add_parser("detect", parents=[cat, common, s1, ner, vals], formatter_class=_Fmt, epilog=DETECT_EPILOG,
                       help="report PII spans as JSON Lines without changing the input",
                       description="Report PII spans as JSON Lines without changing the input.")
    d.add_argument("input", nargs="?", help="input file (default: stdin)")
    g = d.add_argument_group("output")
    g.add_argument("--report", metavar="FILE", help="write JSON Lines here instead of stdout")
    s1_group = next(x for x in d._action_groups if x.title == "S1 model")
    s1_group.add_argument("--s1-localize", action="store_true",
                          help="experimental: let the S1 model locate names and addresses")

    m = sub.add_parser("mask", parents=[cat, common, ner, vals], formatter_class=_Fmt, epilog=MASK_EPILOG,
                       help="replace PII with synthetic values or placeholders; no models, no network",
                       description="Replace PII with synthetic values or typed placeholders, using catalog patterns (and --ner, --values).")
    m.add_argument("input", nargs="?", help="input file (default: stdin)")
    g = m.add_argument_group("output")
    g.add_argument("--output", metavar="FILE",
                   help="write here instead of stdout (atomic; nothing is written if processing stops)")
    g.add_argument("--report", metavar="FILE", help="write JSON Lines findings here")
    g.add_argument("--replace", default="synthetic", choices=["synthetic", "placeholder", "indexed", "hash"],
                   help="synthetic: realistic fake values (default); placeholder: __EMAIL_ADDRESS__, __IP4_ADDRESS__, ...; "
                        "indexed: placeholders numbered per value, __EMAIL_ADDRESS_1__, __EMAIL_ADDRESS_2__, ...; "
                        "hash: __FULL_NAME_e2g478__, reversible with --keymap")
    g.add_argument("--locale", default="en", help="locale for synthetic names and addresses: en, fr, de (default: en)")
    g.add_argument("--partial", action="store_true", help="write output even when findings are unresolved")
    g.add_argument("--mask-keys", action="store_true", help="also replace PII in JSON and YAML mapping keys")
    _hash_args(g)

    u = sub.add_parser("unmask", parents=[common], formatter_class=_Fmt, epilog=UNMASK_EPILOG,
                       help="put original values back in place of hash tokens, from a keymap",
                       description="Put the original values back in place of the hash tokens listed in a keymap.")
    u.add_argument("input", nargs="?", help="input file (default: stdin)")
    g = u.add_argument_group("output")
    g.add_argument("--keymap", metavar="FILE", required=True, help="keymap written by nonny mask --replace hash --keymap")
    g.add_argument("--output", metavar="FILE", help="write here instead of stdout (atomic)")

    r = sub.add_parser("reverse", parents=[cat, common, ner, vals], formatter_class=_Fmt, epilog=REVERSE_EPILOG,
                       usage="nonny reverse [input] [options] -- COMMAND [ARG ...]",
                       help="mask the input, pipe it to a command, and unmask the command's output",
                       description="Mask the input with hash tokens, pipe it to COMMAND, and put the original values back "
                                   "into COMMAND's output.")
    r.add_argument("input", nargs="?", help="input file (default: stdin)")
    g = r.add_argument_group("output")
    g.add_argument("--output", metavar="FILE", help="write COMMAND's unmasked output here instead of stdout (atomic)")
    g.add_argument("--report", metavar="FILE", help="write JSON Lines findings of the masking here")
    g.add_argument("--mask-keys", action="store_true", help="also replace PII in JSON and YAML mapping keys")
    _hash_args(g)

    t = sub.add_parser("train", parents=[cat, common, s1, ner], formatter_class=_Fmt, epilog=TRAIN_EPILOG,
                       help="amend the pattern catalog using an S1 model and an LLM on AWS Bedrock",
                       description="Amend the pattern catalog using an S1 model and an LLM on AWS Bedrock.")
    t.add_argument("inputs", nargs="*", metavar="input", help="files or directories of test data (default: stdin)")
    g = t.add_argument_group("output")
    g.add_argument("--out", metavar="FILE", help="write the amended catalog here")
    g.add_argument("--in-place", action="store_true", help="overwrite the single --catalog file instead")
    g.add_argument("--report", metavar="FILE", help="write the training report JSON here (default: stderr)")
    g = t.add_argument_group("LLM", "Claude on AWS Bedrock, credentials from the standard AWS chain")
    g.add_argument("--llm-model", metavar="ID", help="Bedrock model id (default: anthropic.claude-opus-5-5)")
    g.add_argument("--llm-region", metavar="REGION", help="AWS region (or [llm].region in the config)")
    g.add_argument("--llm-effort", choices=["low", "medium", "high", "xhigh", "max"], help="reasoning effort (default: high)")
    g.add_argument("--max-rounds", type=int, default=3, metavar="N", help="amendment rounds per window (default: %(default)s)")
    g.add_argument("--max-llm-attempts", type=int, default=2, metavar="N",
                   help="LLM retries when a proposal fails validation (default: %(default)s)")

    c = sub.add_parser("check", formatter_class=_Fmt, epilog=CHECK_EPILOG, help="validate a catalog and run its examples",
                       description="Validate a pattern catalog against the schema and run every pattern's examples.")
    _catalog_args(c)

    h = sub.add_parser("help", help="show help for a command", description="Show help for nonny or one of its commands.")
    h.add_argument("topic", nargs="?", choices=["detect", "mask", "unmask", "reverse", "train", "check"], metavar="command",
                   help="detect, mask, unmask, reverse, train or check")
    p.set_defaults(_subparsers={"detect": d, "mask": m, "unmask": u, "reverse": r, "train": t, "check": c})
    return p


ENV_PREFIX = "NONNY_"
_TRUE, _FALSE = {"1", "true", "yes", "on"}, {"0", "false", "no", "off", ""}


def _env_name(action):
    return ENV_PREFIX + max(action.option_strings, key=len).lstrip("-").upper().replace("-", "_")


def _env_defaults(parser):
    """Turn NONNY_<OPTION> environment variables into option defaults; returns {dest: list} for append options,
    applied after parsing so that the command line replaces them instead of adding to them."""
    lists = {}
    for action in parser._actions:
        if not action.option_strings or isinstance(action, argparse._HelpAction):
            continue
        name = _env_name(action)
        action.help = f"{action.help} [{name}]" if action.help else f"[{name}]"
        raw = os.environ.get(name)
        if raw is None:
            continue
        if action.nargs == 0:  # store_true
            if raw.strip().lower() not in _TRUE | _FALSE:
                parser.error(f"{name}={raw!r}: expected 1/0, true/false, yes/no or on/off")
            action.default = raw.strip().lower() in _TRUE
            continue
        values = []
        for v in raw.split(os.pathsep) if isinstance(action, argparse._AppendAction) else [raw]:
            try:
                v = action.type(v) if action.type else v
            except (ValueError, TypeError, argparse.ArgumentTypeError) as e:
                parser.error(f"{name}={raw!r}: {e}")
            if action.choices is not None and v not in action.choices:
                parser.error(f"{name}={raw!r}: choose from {', '.join(map(str, action.choices))}")
            values.append(v)
        if isinstance(action, argparse._AppendAction):
            lists[action.dest] = values
        else:
            action.default = values[0]
    return lists


def _parse(argv=None):
    parser = _parser()
    args = sys.argv[1:] if argv is None else list(argv)
    cmd = args[1] if args[:1] == ["help"] and len(args) > 1 else args[0] if args else None
    sp = parser.get_default("_subparsers").get(cmd)  # only the command's own variables, so that help shows them too
    lists = _env_defaults(sp) if sp else {}
    run = []
    if cmd == "reverse" and "--" in args:  # everything after the first -- is COMMAND, options included
        i = args.index("--")
        args, run = args[:i], args[i + 1:]
    a = parser.parse_args(args)
    a.run = run
    for dest, values in lists.items():
        if getattr(a, dest, False) is None:
            setattr(a, dest, values)
    return parser, a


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
    parser, a = _parse(argv)
    if a.command in (None, "help"):
        topic = getattr(a, "topic", None)
        (a._subparsers[topic] if topic else parser).print_help()
        return 0
    try:
        catalog = Catalog.load(a.catalog, credentials=a.credentials) if a.command != "unmask" else None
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
        ner = None
        if getattr(a, "ner", None):
            from .ner import SpacyNER

            ner = SpacyNER(a.ner, a.ner_case)
        values = Values.load(a.values, a.values_match, a.values_mode) if getattr(a, "values", None) else None
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        _err(str(e))
        return 1
    except ImportError as e:
        _err(f"{e}; install with: pipx inject nonnymizer 'anthropic[bedrock]'")
        return 1
    try:
        if a.command == "detect":
            return _detect(a, conf, catalog, s1, ner, values)
        if a.command == "mask":
            return _mask(a, conf, catalog, ner, values)
        if a.command == "unmask":
            return _unmask(a, conf)
        if a.command == "reverse":
            return _reverse(a, conf, catalog, ner, values)
        return _train(a, conf, catalog, s1, ner)
    except (OSError, ValueError, UnicodeError, RuntimeError) as e:  # undecodable input, invalid JSON/YAML, exhausted pools
        _err(f"cannot process input: {e}")
        return 1


def _detect(a, conf, catalog, s1, ner=None, values=None):
    engine = Engine(catalog, s1, _config(a, conf, localize=a.s1_localize), ner, values)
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


def _read_keymap(path, must_exist=False):
    """{"hash_key": ..., "tokens": {token: original}}, or {} for a keymap that does not exist yet."""
    if not must_exist and not Path(path).exists():
        return {}
    with open(path, encoding="utf-8") as f:
        km = json.load(f)
    tokens = km.get("tokens") if isinstance(km, dict) else None
    if not isinstance(tokens, dict) or not all(isinstance(v, str) for v in tokens.values()):
        raise ValueError(f"{path}: not a keymap (expected {{\"hash_key\": ..., \"tokens\": {{token: value}}}})")
    return km


def _write_keymap(path, replacer):
    # _write_atomic's temporary file is created with mode 0600, and keeps it when moved into place
    km = {"hash_key": replacer.hash_key, "tokens": replacer.owner}
    _write_atomic(path, (json.dumps(km, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode())


def _hash_engine(a, conf, catalog, ner, values, **extra):
    """A hash-mode engine seeded from --keymap, if it exists. --hash-key wins over the keymap's key."""
    km = _read_keymap(a.keymap) if a.keymap else {}
    engine = Engine(catalog, None, _config(a, conf, **{**extra, "replace": "hash", "hash_key": a.hash_key or km.get("hash_key")}), ner, values)
    engine.replacer.owner.update(km.get("tokens", {}))
    return engine


def _write_out(a, engine, inp, fmt, report=None, label=""):
    """Run engine.mask from the binary stream inp into --output (atomic) or stdout, write the report and print the
    summary. Returns the exit code."""
    if a.output and a.input and Path(a.output).resolve() == Path(a.input).resolve():
        _err("--output must not overwrite the input file")
        return 1
    if a.output:
        out = tempfile.NamedTemporaryFile(dir=Path(a.output).parent, delete=False)
    else:
        out = sys.stdout.buffer
    try:
        summary = engine.mask(inp, out, fmt, a.encoding)
    finally:
        if a.output:
            out.close()
    if a.output:
        if summary["output"] == "written":
            os.replace(out.name, a.output)
        else:
            os.unlink(out.name)
    return _summarize(engine, summary, report, label)


def _summarize(engine, summary, report=None, label=""):
    if report:
        _write_atomic(report, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in engine.records).encode())
    for r in engine.records:
        if r["type"] == "unresolved":
            _err(f"unresolved {r.get('category', '')} at bytes {r['source']}: {r['reason']}")
    for w in summary["warnings"]:
        _err(f"warning: {w}")
    _err(f"{label}{summary['status']}, {summary['findings']} findings, {summary['unresolved']} unresolved")
    if summary["output"] == "stopped":
        _err("output stopped at the first unresolved finding (use --partial to override)")
    return 0 if summary["status"] == "complete" else 2


def _mask(a, conf, catalog, ner=None, values=None):
    if a.keymap and a.replace != "hash":
        _err("--keymap needs --replace hash")
        return 1
    extra = dict(replace=a.replace, locale=a.locale, partial=a.partial, mask_keys=a.mask_keys)
    if a.replace == "hash":
        engine = _hash_engine(a, conf, catalog, ner, values, **extra)
    else:
        engine = Engine(catalog, None, _config(a, conf, **extra), ner, values)
    with _open_input(a.input) as inp:
        code = _write_out(a, engine, inp, a.format, a.report)
    if a.keymap and engine.records[-1]["output"] == "written":
        _write_keymap(a.keymap, engine.replacer)
    return code


def _unmask(a, conf):
    engine = unmasker(_read_keymap(a.keymap, must_exist=True)["tokens"], _config(a, conf))
    with _open_input(a.input) as inp:
        return _write_out(a, engine, inp, a.format)


def _reverse(a, conf, catalog, ner=None, values=None):
    if not a.run:
        _err("reverse needs a command after --, for example: nonny reverse -- llm 'summarize'")
        return 1
    engine = _hash_engine(a, conf, catalog, ner, values, mask_keys=a.mask_keys)
    masked = io.BytesIO()
    with _open_input(a.input) as inp:
        summary = engine.mask(inp, masked, a.format, a.encoding)
    if _summarize(engine, summary, a.report, "masked: "):
        _err(f"masking is not complete; {a.run[0]} was not run")
        return 2
    if a.keymap:
        _write_keymap(a.keymap, engine.replacer)
    # ponytail: COMMAND's stdout is read whole before unmasking; stream it if interactive replies matter
    try:
        proc = subprocess.run(a.run, input=masked.getvalue(), stdout=subprocess.PIPE)
    except OSError as e:
        _err(f"cannot run {a.run[0]}: {e}")
        return 1
    code = _write_out(a, unmasker(engine.replacer.owner, _config(a, conf)), io.BytesIO(proc.stdout), "text", label="unmasked: ")
    if proc.returncode:
        _err(f"{a.run[0]} exited with code {proc.returncode}")
    return proc.returncode or code


def _train(a, conf, catalog, s1, ner=None):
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
    trainer = Trainer(catalog, s1, llm, _config(a, conf), a.max_rounds, a.max_llm_attempts, log=lambda m: _err(m), ner=ner)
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
