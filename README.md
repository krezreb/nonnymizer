# nonnymizer

nonnymizer finds personal data (email addresses, IP addresses, person names, postal addresses) in logs, stack traces, JSON, JSON Lines, YAML, and SQL dumps, including data hidden inside nested encodings such as a URL-encoded string in a stack trace or JSON inside a Base64 block in a YAML file. It reports where the data is, or replaces it with realistic synthetic values and re-encodes every layer, so the output keeps its format.

```console
$ echo 'GET /login?user=alice%40example.com from 198.51.100.7' | nonnymizer mask
GET /login?user=user1%40example.com from 192.0.2.1
```

There are three modes:

| Mode | What it does | Models | Network |
| - | - | - | - |
| `detect` | Reports PII locations as JSON Lines; never changes the input. Can ask an S1 model whether PII remains after the patterns. | Optional S1 | Only to a configured S1 backend |
| `mask` | Replaces every catalog match with a synthetic value (or a placeholder). | None | Never |
| `train` | Runs test data through an S1 model and an LLM to find PII the catalog misses, and writes an amended catalog. | S1 and LLM | To the configured backends |

Detection is driven by a **pattern catalog**: a JSON file of regular expressions, validators, examples, and an allowlist. The S1 model and LLM are used only to grow that catalog. See [SPECS.md](SPECS.md) for the full design.

There are two implementations that produce identical results:

- **Python** (`nonnymizer/`): all three modes.
- **Rust** (`rust/`): `detect`, `mask`, and `check`, about 10–60 times faster. No S1 backend and no `train`.

## Installation

### Python CLI (pipx)

Requires Python 3.11 or later. From a checkout:

```bash
pipx install .                               # installs the `nonnymizer` command
pipx install '.[bedrock]'                    # with the AWS Bedrock backends used by train mode
pipx inject nonnymizer 'anthropic[bedrock]'  # add the Bedrock backends to an existing install
pipx install --force .                       # reinstall after pulling changes
pipx install --editable .                    # development: the command runs the checkout's code
```

### Rust CLI

Requires a Rust toolchain (stable, 2021 edition):

```bash
cargo install --path rust                    # installs `nonnymizer` into ~/.cargo/bin
cargo build --release --manifest-path rust/Cargo.toml   # or build only: rust/target/release/nonnymizer
```

Both install a command called `nonnymizer`. If you install both, whichever comes first on `PATH` wins.

### S1 model server (optional)

`detect --s1 http` and `train` need a System One (S1) model server. `deploy/kev/` runs the Kev model on an NVIDIA GPU host:

```bash
cd deploy/kev
KEV_API_KEY=$(openssl rand -hex 24) docker compose up -d --build
```

nonnymizer reads `KEV_API_KEY` from its environment and sends it as a bearer token.

## Usage

### Mask

```bash
nonnymizer mask app.log --output masked.log
cat app.log | nonnymizer mask > masked.log
nonnymizer mask config.yaml --format yaml --output masked.yaml
nonnymizer mask events.jsonl --format jsonl --mask-keys > masked.jsonl
nonnymizer mask dump.sql --format sql --sql-dialect mysql --output masked.sql --report findings.jsonl
nonnymizer mask app.log --replace placeholder     # [PII_EMAIL] instead of synthetic values
```

- Replacements are consistent within a run: the same value always gets the same replacement, across chunks and encoding layers. Synthetic values use reserved ranges and domains (`192.0.2.0/24`, `2001:db8::/32`, `example.com`).
- Masking is strict. If a finding cannot be replaced safely (for example, it is inside a JSON key, or a replacement would break the encoding), output stops at that point and the exit code is 2. `--partial` writes the output anyway and reports what was left.
- `--output` is written atomically and is never written if processing stops. The input file is never overwritten.
- Mask mode never uses a model or the network.

### Detect

```console
$ echo 'GET /login?user=alice%40example.com from 198.51.100.7' | nonnymizer detect
{"type": "finding", "category": "email", "pattern": "email.basic", "level": 1, "source": [16, 35], "path": [{"codec": "url", "range": [4, 35]}], "span": [12, 29]}
{"type": "finding", "category": "ipv4", "pattern": "ip.v4", "level": 0, "source": [41, 53], "path": [], "span": [41, 53]}
{"type": "summary", "status": "complete", "findings": 2, "unresolved": 0, "warnings": [...]}
```

Each finding gives its category, the pattern that matched, the encoding level (0 is the input itself), `source` (byte range in the input), `path` (the chain of decoded layers), and `span` (byte range in the innermost decoded text). Raw PII is never written to reports.

With an S1 backend, detect also asks the model whether PII remains after the catalog's matches are masked, and reports positive windows as unresolved:

```bash
nonnymizer detect app.log --s1 http --s1-url http://127.0.0.1:8009 --report findings.jsonl
nonnymizer detect app.log --s1 http --s1-localize        # experimental: let the S1 model locate names and addresses
```

### Train

Train mode needs test data, an S1 backend, and an LLM on AWS Bedrock (credentials from the standard AWS credential chain). Use it on test data only: windows that still look like they contain PII are sent to the S1 model, and masked windows are sent to the LLM.

```bash
nonnymizer train tests/corpus/ --catalog patterns.json --out patterns.next.json \
    --s1 http --llm-region eu-west-1 --allow-remote --report training.json
git diff --no-index patterns.json patterns.next.json     # review the amendments before using them
```

Every pattern the LLM proposes is validated before it is accepted: it must compile in the portable regex dialect, match the PII the S1 model still sees, pass its own and every existing example, avoid the negative corpus, and use invented examples rather than values copied from the input. The input catalog is never overwritten unless you pass `--in-place`.

To train on the Veil test corpus, write its inputs to files first:

```bash
python tests/veil_eval.py --dump-inputs .venv/veil-inputs
nonnymizer train .venv/veil-inputs --out patterns.next.json --s1 http --llm-region eu-west-1 --allow-remote
```

### Configuration file

Backends can be configured in `./nonnymizer.toml` (or `--config FILE`); command-line options override it.

```toml
[s1]
backend = "http"                 # or "bedrock" (model = an ARN, region required)
url = "http://127.0.0.1:8009"
model = "kev-4b"
window_tokens = 384
thresholds = { person_name = 0.5, postal_address = 0.5 }

[llm]
region = "eu-west-1"
model = "anthropic.claude-opus-5-5"
effort = "high"
allow_remote = true              # required for Bedrock; nothing is sent to a remote backend without it
```

### Formats

| `--format` | Read | Notes |
| - | - | - |
| `text` (default) | Streamed in chunks | Logs, stack traces, emails. Embedded JSON objects are detected. |
| `jsonl` | Streamed, cut at line ends | Invalid lines are reported. |
| `sql` | Streamed, cut after statements | Needs `--sql-dialect ansi\|postgres\|mysql\|sqlite`. Strings and comments are edited; identifiers are reported only. |
| `json` | Whole document | Up to `--max-document` (256 MiB). Keys are reported only, unless `--mask-keys`. |
| `yaml` | Whole document | Plain, quoted, literal, and folded scalars are edited in place. |

Nested encodings detected in every format: JSON strings, Base64 (including multi-line blocks and JWT segments), URL encoding, and HTML entities, up to `--max-depth` levels (default 4).

Useful options: `--chunk-size` (default `12k`), `--max-region` (how far a chunk may grow to finish a statement, line, or encoded block; default `1M`), `--encoding` (default `utf-8`; the Rust CLI reads UTF-8 only), `--locale en|fr|de` for synthetic names and addresses. Run `nonnymizer <mode> --help` for the full list.

### Exit codes

| Code | Meaning |
| - | - |
| 0 | Complete. |
| 1 | Invalid input, configuration, or catalog, or a processing failure. |
| 2 | Unresolved findings or incomplete coverage (mask output stopped, unless `--partial`). Detect does not fail just because PII was found. |

### Pattern catalog and allowlist

The built-in catalog is `nonnymizer/patterns.json`. Use your own with `--catalog FILE`, and check it with `nonnymizer check --catalog FILE`, which validates the schema and runs every pattern's examples.

Patterns use the regex syntax shared by RE2 and Rust's `regex` crate: no lookaround or backreferences, and `\w`, `\d`, `\s`, `\b` are ASCII-only (use `\p{L}` and `\p{N}` for any script). A named group `(?P<pii>...)` marks the part to replace when a pattern needs surrounding context.

The `allow` block lists values that are kept on purpose:

```json
"allow": {
  "values": ["support@yourcompany.example"],
  "patterns": ["noreply@[a-z.]+\\.yourcompany\\.example"],
  "networks": ["127.0.0.0/8", "10.0.0.0/8"]
}
```

The default allowlist keeps only loopback, unspecified, and link-local addresses (including `169.254.169.254`).

### Python library

```python
import io
from nonnymizer import Catalog, Config, Engine

engine = Engine(Catalog.load(), config=Config(sql_dialect="mysql"))
masked, summary = engine.mask_text("INSERT INTO u VALUES ('ann@example.com');\n", "sql")
findings = list(engine.detect(io.BytesIO(b"mail bob@example.org"), "text"))
```

## Testing

Set up a development environment with the test dependencies:

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[bedrock]' pytest
```

| Command | What it checks |
| - | - |
| `.venv/bin/python -m pytest tests` (or `.venv/bin/python tests/test_nonnymizer.py`) | Python unit tests, including the shared conformance fixtures. No S1 server or LLM needed: fakes stand in for them. |
| `cargo test --release --manifest-path rust/Cargo.toml` | Rust tests: the same conformance fixtures, catalog examples, regex conversion. |
| `.venv/bin/nonnymizer check` | The built-in catalog's examples. |
| `.venv/bin/python tests/veil_eval.py [--catalog FILE] [--verbose]` | Coverage on the synthetic Veil corpus (`tests/data/veil/`): share of expected values found per category, and values wrongly masked. |
| `.venv/bin/python tests/compare_impls.py [--scale 1.0] [--chunk-size 12k]` | Python and Rust parity and speed. Generates inputs for every format, runs both CLIs, and fails unless masked output and findings are identical. Build the Rust binary first. |

`conformance/` holds the cross-language fixtures: an input, its format, the expected findings, and the expected placeholder output. Add a fixture there when you fix a bug in a codec or format, and both test suites pick it up.

## Repository layout

| Path | Contents |
| - | - |
| `SPECS.md` | Design specification. |
| `nonnymizer/` | Python package: `engine.py` (chunking, scanning, masking), `layers.py` (codecs), `catalog.py`, `s1.py`, `train.py`, `cli.py`. |
| `nonnymizer/patterns.json`, `catalog.schema.json`, `codecs.json` | Shared data, embedded in the Rust build too. |
| `rust/` | Rust implementation. |
| `conformance/` | Cross-language test fixtures. |
| `tests/` | Python tests, Veil evaluation, implementation comparison, Veil corpus data. |
| `deploy/kev/` | Docker setup for a Kev S1 model server. |
