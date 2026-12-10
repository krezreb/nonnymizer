# nonnymizer

nonnymizer finds personal data (email and IP addresses, phone numbers, dates of birth, payment card numbers, IBANs, US Social Security numbers, person names, postal addresses) and, optionally, credentials (passwords, API keys, tokens, private keys) in logs, stack traces, JSON, JSON Lines, YAML, and SQL dumps, including data hidden inside nested encodings such as a URL-encoded string in a stack trace or JSON inside a Base64 block in a YAML file. It reports where the data is, or replaces it with realistic synthetic values and re-encodes every layer, so the output keeps its format.

```console
$ echo 'GET /login?user=alice%40example.com from 198.51.100.7' | nonny mask
GET /login?user=user1%40example.com from 198.0.0.1
```

There are five modes:

| Mode | What it does | Models | Network |
| - | - | - | - |
| `detect` | Reports PII locations as JSON Lines; never changes the input. Can ask an S1 model whether PII remains after the patterns. | Optional S1 | Only to a configured S1 backend |
| `mask` | Replaces every catalog match with a synthetic value, a placeholder, or a hash token. | None | Never |
| `unmask` | Puts the original values back in place of hash tokens, from a keymap. | None | Never |
| `reverse` | Masks the input with hash tokens, pipes it to a command (an LLM client, say), and unmasks the command's output. | None | Only what the command does |
| `train` | Runs test data through an S1 model and an LLM to find PII the catalog misses, and writes an amended catalog. | S1 and LLM | To the configured backends |

Detection is driven by a **pattern catalog**: a JSON file of regular expressions, validators, examples, and an allowlist. The S1 model and LLM are used only to grow that catalog. See [SPECS.md](SPECS.md) for the full design, and [docs/](docs/README.md) for animated overviews of nested formats, patterns, NER routing, and the mask and reverse modes.

There are two implementations that produce identical results:

- **Python** (`nonnymizer/`), command `nonny`: all five modes.
- **Rust** (`rust/`), command `nonnyr`: `detect`, `mask`, and `check`, about 10–60 times faster. No S1 backend, no `train`, `unmask` or `reverse`.

## Installation

### Python CLI (pipx)

Requires Python 3.11 or later. From a checkout, `make install_python` installs (or reinstalls) the `nonny` command. The same with pipx directly:

```bash
pipx install .                               # installs the `nonny` command
pipx install '.[bedrock]'                    # with the AWS Bedrock backends used by train mode
pipx inject nonnymizer 'anthropic[bedrock]'  # add the Bedrock backends to an existing install
pipx install --force .                       # reinstall after pulling changes
pipx install --editable .                    # development: the command runs the checkout's code
```

Person-name detection with a spaCy model (`--ner`, below) is an optional extra. `make install_python_ner` installs `nonny` with spaCy and `en_core_web_md`; `make install_python_ner NER_MODEL=en_core_web_trf NER_TORCH=cpu` installs the transformer model with the CPU build of torch.

### Rust CLI

The Rust CLI, `nonnyr` (`rust/`), has the same `detect`, `mask`, and `check` commands, options, and output as the Python CLI, and is about 10–60 times faster. It builds to a single binary that needs only the standard system libraries (libc, libgcc) at run time.

**Requirements:** Rust 1.82 or later with Cargo, for example from [rustup](https://rustup.rs/). The first build downloads crates from crates.io.

**Build:**

```bash
cargo build --release --manifest-path rust/Cargo.toml
# binary: rust/target/release/nonnyr
```

**Run without installing:**

```bash
rust/target/release/nonnyr mask app.log --output masked.log
cargo run --release --manifest-path rust/Cargo.toml -- detect app.log --credentials   # builds first if needed
```

**Install:** `make install_rust` installs (or reinstalls) `nonnyr`. The same with Cargo directly:

```bash
cargo install --locked --path rust              # puts `nonnyr` in ~/.cargo/bin (make sure it is on PATH)
cargo install --locked --path rust --force      # reinstall after pulling changes
cargo uninstall nonnymizer                      # uninstall takes the package name
```

`make uninstall` removes both commands.

The Rust command is `nonnyr` and the Python command is `nonny`, so both can be installed side by side. Every `nonny` example in this README works with `nonnyr` too, except `train` and the S1 options.

**Test:**

```bash
cargo test --release --manifest-path rust/Cargo.toml   # shared conformance fixtures, catalog examples, templates
```

**Notes:**

- The built-in catalogs (`nonnymizer/patterns.json`, `nonnymizer/credentials.json`), the catalog schema, and `nonnymizer/codecs.json` are compiled into the binary. Rebuild after changing them, or pass edited copies with `--catalog` at run time without rebuilding.
- The binary does not need the repository after it is built; copy it to another machine with the same OS and CPU architecture.
- Not in the Rust CLI: `train`, `unmask`, `reverse`, S1 backends (`--s1`, `--s1-localize`), `--config`, and input encodings other than UTF-8. `detect` reports only catalog matches and says so in its summary warning.
- `python tests/compare_impls.py` checks that both CLIs produce identical output (see [Testing](#testing)).

### S1 model server (optional)

`detect --s1 http` and `train` need a System One (S1) model server. `deploy/kev/` runs the Kev model on an NVIDIA GPU host:

```bash
cd deploy/kev
KEV_API_KEY=$(openssl rand -hex 24) docker compose up -d --build
```

nonny reads `KEV_API_KEY` from its environment and sends it as a bearer token.

## Usage

### Mask

```bash
nonny mask app.log --output masked.log
cat app.log | nonny mask > masked.log
nonny mask config.yaml --format yaml --output masked.yaml
nonny mask events.jsonl --format jsonl --mask-keys > masked.jsonl
nonny mask dump.sql --format sql --sql-dialect mysql --output masked.sql --report findings.jsonl
nonny mask app.log --replace placeholder     # __EMAIL_ADDRESS__, __IP4_ADDRESS__, ... instead of synthetic values
nonny mask app.log --replace indexed         # __EMAIL_ADDRESS_1__, __EMAIL_ADDRESS_2__, ...: the same value keeps its number
nonny mask app.log --replace hash            # __EMAIL_ADDRESS_blvdmq__, __FULL_NAME_e2g478__, ...
nonny mask app.log --values people.yaml      # also these names and addresses; see Listed values
```

- Replacements are consistent within a run: the same value always gets the same replacement, across chunks and encoding layers.
- Replacements come from templates in the catalog; see [Replacement templates](#replacement-templates). By default an IPv4 address keeps its first octet (`56.25.68.23` becomes `56.0.0.1`), emails become `userN@example.com`, IPv6 addresses use `2001:db8::/32`, and names and addresses come from the `--locale` lists.
- Masking is strict. If a finding cannot be replaced safely (for example, it is inside a JSON key, or a replacement would break the encoding), output stops at that point and the exit code is 2. `--partial` writes the output anyway and reports what was left.
- `--output` is written atomically and is never written if processing stops. The input file is never overwritten.
- Mask mode never uses a model or the network.

### Hash tokens

`--replace hash` replaces each value with a token such as `__FULL_NAME_e2g478__`: a keyed hash (HMAC-SHA256) of the value. The same value gets the same token in every run that uses the same key, so tokens can be compared across files and days, but nobody without the key can confirm a guessed value by hashing it.

```bash
export NONNY_HASH_KEY=$(openssl rand -hex 16)          # keep it secret; without a key, each run picks a random one
nonny mask app.log --replace hash --output masked.log
nonny mask app.log --replace hash --keymap map.json    # also save every token with its original value
nonny unmask reply.txt --keymap map.json               # put the original values back
```

The keymap holds the PII in the clear (and the key), so it is written with mode 0600; keep it on the trusted side. When it exists, mask reuses its key and tokens. Unmask restores only the tokens in the keymap, re-encoding every layer (a value restored inside a JSON string is escaped), and leaves the rest of the text as it is. Prefer `NONNY_HASH_KEY` to `--hash-key`, which other users can see in the process list.

### Reverse: send data to a service you do not trust with PII

`nonny reverse` masks its input with hash tokens, runs a command with the masked text on its stdin, and puts the original values back into the command's stdout. The command, and any service it calls, sees only tokens; you see the reply in the clear.

```bash
nonny reverse -- llm -m claude 'Summarize this ticket and draft a reply' < ticket.txt
nonny reverse ticket.txt --ner en_core_web_md --keymap chat.json -- llm -c 'Reply to the customer'
nonny reverse request.json --format json -- curl -s https://api.example/v1/x --data-binary @-
```

- Everything after `--` is the command. Its stderr is passed through unchanged; its stdout is read as text, so JSON in it is unescaped and re-escaped correctly.
- If masking is not complete (a finding that cannot be replaced), the command is not run and the exit code is 2.
- The mapping stays in memory, unless `--keymap` is given: then the same value keeps its token over several calls, for example the turns of a conversation.
- Only what the catalog finds is masked. Add `--ner` for person names, and `--credentials` for passwords and keys; run `nonny detect` on a sample first to see what is found.
- The exit code is the command's own when it fails (its output is still unmasked and written).

### Detect

```console
$ echo 'GET /login?user=alice%40example.com from 198.51.100.7' | nonny detect
{"type": "finding", "category": "email", "pattern": "email.basic", "level": 1, "source": [16, 35], "path": [{"codec": "url", "range": [4, 35]}], "span": [12, 29]}
{"type": "finding", "category": "ipv4", "pattern": "ip.v4", "level": 0, "source": [41, 53], "path": [], "span": [41, 53]}
{"type": "summary", "status": "complete", "findings": 2, "unresolved": 0, "warnings": [...]}
```

Each finding gives its category, the pattern that matched, the encoding level (0 is the input itself), `source` (byte range in the input), `path` (the chain of decoded layers), and `span` (byte range in the innermost decoded text). Raw PII is never written to reports.

With an S1 backend, detect also asks the model whether PII remains after the catalog's matches are masked, and reports positive windows as unresolved:

```bash
nonny detect app.log --s1 http --s1-url http://127.0.0.1:8009 --report findings.jsonl
nonny detect app.log --s1 http --s1-localize        # experimental: let the S1 model locate names and addresses
```

### Person names (NER)

Catalog patterns find names and addresses only in named fields with quoted values (`"first_name": "Léa"`, `"surname": "Dubois"`, `"full_name": "…"`, `"shipping_address": "12 Rue de la Paix, Paris"`). They cannot find a bare name like `brent lovelace`. With `--ner MODEL`, detect, mask, reverse and train also run a local spaCy named entity recognition model on every decoded layer (JSON and YAML mapping keys excepted) and report its PERSON entities as `person_name` findings with pattern `ner`. Nothing leaves the machine.

- The model reads each layer with its context, but a name is kept only where it maps onto decoded text: a span that cuts through an escape or a Base64 block is the model reading encoded bytes, and is dropped. Model output never stops mask.
- Catalog matches win: a name span that runs into an email address keeps only the name.
- Postal addresses outside a named field are not detected.

```bash
nonny mask app.log --ner en_core_web_md --ner-case lower      # fast: ~170 documents/s on one CPU core
nonny mask app.log --ner en_core_web_trf --ner-case title     # more accurate, ~7 documents/s on CPU
```

`--ner-case` changes the case of the text the model sees (offsets are kept): the models rely on capital letters, and the settings above scored best in `bench/names` (overlap F1 0.87 and 0.95 with the name lexicon, 0.76 and 0.93 without). The Rust CLI has no NER.

### Listed values

When you know which names, addresses or other values must not leave, list them by category in a YAML or JSON file and pass it with `--values` (detect, mask, reverse; Python and Rust):

```yaml
person_name:
    - John doe
    - Susanne Beachly

postal_address:
    - 12 rue jean dupont, 75000 Paris
```

```bash
nonny mask app.log --values people.yaml                          # these values as well as what the catalog finds
nonny mask app.log --values people.yaml --values-match fuzzy     # in any case, accents, spacing, line breaks and commas
nonny mask app.log --values people.yaml --values-mode only       # these values alone: no catalog patterns, no NER
```

- `--values-mode atop` (default) masks the listed values as well as what the catalog (and `--ner`) finds. `only` masks the listed values alone.
- `--values-match exact` (default) matches the value as written. `fuzzy` ignores case, accents, whitespace, line breaks and commas: `John doe` then also matches `JOHN DOE`, `john\ndoe` and `John, Doe`, and `12 rue jean dupont, 75000 Paris` matches `12 Rue Jean Dupont\n75000 PARIS`. Other punctuation counts: `Jean-Dupont` does not match `jean dupont`.
- A value is found only as a whole word: `Ann` does not match inside `Joanne` or `Annabel`.
- Values are searched in every decoded layer, like catalog patterns: inside URL encoding, JSON strings, Base64 and so on.
- A listed value wins over a catalog match of the same length, and the allowlist does not apply to it. A longer catalog match that contains it (an email address with the name in it) still wins.
- Every form of a value found fuzzily gets the same replacement, that of the value as listed (`john doe` and `JOHN DOE` both become the same synthetic name). With hash tokens, `nonny unmask` gives back the value as listed.
- Categories are lower case words (`person_name`, `customer_id`). A category the catalog does not know uses `__CATEGORY__` placeholders (`__CUSTOMER_ID__`). Values are read as text, so `48213` or `2026-01-01` need no quotes.
- Findings have the pattern `values` in detect reports.

### Train

Train mode needs test data, an S1 backend, and an LLM on AWS Bedrock (credentials from the standard AWS credential chain). Use it on test data only: windows that still look like they contain PII are sent to the S1 model, and masked windows are sent to the LLM.

```bash
nonny train tests/corpus/ --catalog patterns.json --out patterns.next.json \
    --s1 http --llm-region eu-west-1 --allow-remote --report training.json
git diff --no-index patterns.json patterns.next.json     # review the amendments before using them
```

Every pattern the LLM proposes is validated before it is accepted: it must compile in the portable regex dialect, match the PII the S1 model still sees, pass its own and every existing example, avoid the negative corpus, and use invented examples rather than values copied from the input. The input catalog is never overwritten unless you pass `--in-place`.

To train on the Veil test corpus, write its inputs to files first:

```bash
python tests/veil_eval.py --dump-inputs .venv/veil-inputs
nonny train .venv/veil-inputs --out patterns.next.json --s1 http --llm-region eu-west-1 --allow-remote
```

### Environment variables

Every `nonny` option can also be set with an environment variable named `NONNY_` plus the option name in capitals, dashes as underscores: `--ner-case lower` is `NONNY_NER_CASE=lower`, `--s1-url` is `NONNY_S1_URL`. Switches (`--partial`, `--credentials`) take `1`/`0`, `true`/`false`, `yes`/`no` or `on`/`off`; `NONNY_CATALOG` takes a list separated by `:` (`;` on Windows). The command line wins over the environment, and the environment over the configuration file. `nonny help <command>` shows each option's variable. The Rust CLI reads only `NONNY_HASH_KEY`.

```bash
export NONNY_NER=en_core_web_md NONNY_NER_CASE=lower NONNY_REPLACE=placeholder
nonny mask app.log
```

### Configuration file

Backends can be configured in `./nonnymizer.toml` (or `--config FILE`); command-line options and `NONNY_` variables override it.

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

Useful options: `--chunk-size` (default `12k`), `--max-region` (how far a chunk may grow to finish a statement, line, or encoded block; default `1M`), `--encoding` (default `utf-8`; the Rust CLI reads UTF-8 only), `--locale en|fr|de` for synthetic names and addresses. Run `nonny` for an overview, and `nonny help <command>` or `nonny <command> --help` for every option with examples (`nonnyr <command> --help` for the Rust CLI).

### Exit codes

| Code | Meaning |
| - | - |
| 0 | Complete. |
| 1 | Invalid input, configuration, or catalog, or a processing failure. |
| 2 | Unresolved findings or incomplete coverage (mask output stopped, unless `--partial`). Detect does not fail just because PII was found. |

### Replacement templates

Each category has a synthetic template and a placeholder template in the catalog's `replace` block. Copy `nonnymizer/patterns.json`, edit the block, and pass `--catalog`:

```json
"replace": {
  "synthetic": {
    "email": "user{n}@example.com",
    "ipv4": "{o1}.{host24}",
    "ipv6": "2001:db8::{nhex}",
    "person_name": "{full}",
    "first_name": "{first}",
    "last_name": "{last}",
    "postal_address": "{address}",
    "phone_number": "{digits}",
    "date_of_birth": "{date}",
    "payment_card": "{digits}",
    "iban": "{digits}",
    "ssn": "{digits}"
  },
  "placeholder": {
    "email": "__EMAIL_ADDRESS__",
    "ipv4": "__IP4_ADDRESS__",
    "ipv6": "__IP6_ADDRESS__",
    "person_name": "__FULL_NAME__",
    "first_name": "__FIRST_NAME__",
    "last_name": "__LAST_NAME__",
    "postal_address": "__MAILING_ADDRESS__",
    "phone_number": "__PHONE_NUMBER__",
    "date_of_birth": "__DATE_OF_BIRTH__",
    "payment_card": "__PAYMENT_CARD__",
    "iban": "__IBAN__",
    "ssn": "__SSN__",
    "credential": "__CREDENTIAL__"
  },
  "hash": {
    "email": "__EMAIL_ADDRESS_{hash}__",
    "person_name": "__FULL_NAME_{hash}__",
    ...
  }
}
```

| Variable | Categories | Value |
| - | - | - |
| `{n}` | all, including placeholders (not hash); `--replace indexed` appends `_{n}` to placeholders without it | 1, 2, 3, ... for each distinct original value |
| `{hash}` | hash templates only, and required there | 6 characters `0-9a-z` from a keyed hash of the value; 7 or more if 6 would collide with another value's token |
| `{local}`, `{domain}` | `email` | Parts of the original address |
| `{o1}` … `{o4}` | `ipv4` | Octets of the original address |
| `{host8}`, `{host16}`, `{host24}` | `ipv4` | The counter as the last 1, 2, or 3 octets: `1`, `0.1`, `0.0.1`, ... |
| `{doc}` | `ipv4` | Documentation ranges: `192.0.2.1`, `192.0.2.2`, ... (non-routable) |
| `{nhex}` | `ipv6` | The counter in hexadecimal |
| `{full}`, `{first}`, `{last}` | `person_name`, `first_name`, `last_name` | Synthetic names from the `--locale` lists |
| `{address}`, `{number}`, `{street}`, `{city}` | `postal_address` | Synthetic address parts from the `--locale` lists |
| `{digits}` | `phone_number`, `payment_card`, `iban`, `ssn` | The original with its digits replaced by the counter; separators and letters stay. Phone numbers keep the country code or leading `0`; card numbers get a valid Luhn check digit; IBANs keep the country code and get valid check digits; SSNs start with `000`, an area never issued |
| `{date}` | `date_of_birth` | A date in the original's layout (`1970-01-01`, `01/01/1970`, ...) |

Examples:

| Template | Result |
| - | - |
| `"ipv4": "{o1}.{host24}"` (default) | `56.25.68.23` → `56.0.0.1`; next `56.x.x.x` → `56.0.0.2`; `10.1.1.1` → `10.0.0.1` |
| `"ipv4": "{o1}.{o2}.{o3}.{host8}"` | Keeps the /24: `56.25.68.23` → `56.25.68.1` (at most 254 addresses per /24) |
| `"ipv4": "{doc}"` | Non-routable: `192.0.2.1`, `192.0.2.2`, ... |
| `"email": "person{n}@{domain}"` | Keeps the domain: `ann@corp.example` → `person1@corp.example` |
| `"email": "__EMAIL_ADDRESS_{n}__"` (placeholder) | Numbered placeholders that keep repeated values linked |

Variables taken from the original (`{local}`, `{domain}`, `{o1}`–`{o4}`) get their own counter, so each domain or network starts at 1. A synthetic value is never reused for another original and never equals a value seen in the input. `{host8}` and `{host16}` can run out; processing then stops with an error. Patterns report full names as `person_name`; patterns that know they found only a first or last name (for example a `last_name=` field) use the `first_name` or `last_name` category.

### Categories

| Category | Detected by | Synthetic default |
| - | - | - |
| `email` | Address syntax, validated | `user1@example.com` |
| `ipv4`, `ipv6` | Address syntax, validated (`Chrome/129.0.0.0` is a version, not an address) | `56.0.0.1`, `2001:db8::1` |
| `phone_number` | International numbers (`+44 20 7946 0133`), and national numbers after a field name (`phone:`, `mobile_number=`, `Tel`) | `+44 00 0000 0001` |
| `date_of_birth` | Dates after a field name (`dob`, `date_of_birth`, `birthday`, `Geburtsdatum`, ...); other dates are not personal data | `1970-01-01` |
| `payment_card` | Visa, Mastercard, Amex and Discover number ranges with a valid Luhn checksum | `0000 0000 0000 0018` |
| `iban` | IBAN syntax with valid check digits | `GB79 WEST 0000 0000 0000 01` |
| `ssn` | US Social Security numbers written `123-45-6789`; spaced or bare 9 digits only after a field name (`SSN:`, `social_security_number=`, `ssn#`). Area 000, 666 and 900–999, group 00 and serial 0000 are never issued and are not matched | `000-00-0001` |
| `person_name`, `first_name`, `last_name`, `postal_address` | No built-in patterns yet; add them, or let `train` add them | Locale lists |
| `credential` (opt-in) | See below | `__CREDENTIAL__` |

### Credentials (opt-in)

`--credentials` adds the built-in credential catalog (`nonnymizer/credentials.json`) to whichever catalogs are loaded:

```bash
nonny mask app.log --credentials --output masked.log
nonny detect config.php --credentials
```

It finds values next to fields such as `password`, `db_password`, `client_secret`, `api_key`, `resetToken`, `PHPSESSID` or `salt` (in JSON, YAML, PHP arrays, environment variables and shell-escaped text), `Bearer` tokens, JWTs, AWS access keys, GitHub, Stripe, Slack and SendGrid tokens, Slack webhook URLs, Google OAuth client secrets, database connection URIs with a password, PEM private keys, bcrypt hashes, and `mysql -pPASSWORD`. Values that are already masked (`***`, `[REDACTED]`, `XXXXXX`) are kept. Credentials are replaced with `__CREDENTIAL__`, also in synthetic mode, and with `__CREDENTIAL_<hash>__` in hash mode. When a credential contains encoded data (for example a JWT whose payload holds an email address), the whole credential is replaced in one piece.

### Pattern catalog and allowlist

The built-in catalog is `nonnymizer/patterns.json`. Use your own with `--catalog FILE`, and check it with `nonny check --catalog FILE`, which validates the schema and runs every pattern's examples. Repeat `--catalog` to combine catalogs, for example the built-in one plus your organization's patterns: categories and patterns are merged in order, allowlists are joined, and later replacement templates win. A pattern id that appears twice must have the same definition.

```bash
nonny mask app.log --catalog nonnymizer/patterns.json --catalog ours.json --credentials
```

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

### Web UI

`web/` is an exploratory web UI, after regex101: paste text, pick the format and options, and see every finding highlighted, with the pattern or model that found it. A switch flips the text between cleartext and masked; in the masked view, paste anywhere to replace the text. It runs the Python engine with `--partial`, so a finding that cannot be replaced is shown with the reason instead of stopping the output. Under Advanced options, pick the NER model for person names, and type custom values in YAML or JSON to try [`--values`](#listed-values). The bar at the top shows the `nonny mask` command for the options you picked. The browser remembers your settings in localStorage, but not the text or the custom values, which can hold PII: after a reload you get the example text of the saved format.

Start it with `make up` (`docker compose up --build`) from the repository root, then open http://127.0.0.1:8765; Ctrl+C stops it:

```bash
make up                                                   # with en_core_web_md for person names
make up NER_MODELS="en_core_web_md en_core_web_trf"       # more models to pick from; trf adds CPU torch (much bigger image)
NONNY_HASH_KEY=$(openssl rand -hex 16) make up            # hash tokens that stay the same across restarts
```

The image holds the UI, the Python engine, spaCy, and the `NER_MODELS`. The port is published on localhost only, and the server answers only requests addressed to localhost, because its responses hold the input in the clear. Person names are found with the first model by default; the case setting defaults to what scored best in `bench/names` (lower case for `en_core_web_md`, title case for `en_core_web_trf`) and to the text as written for other models. No S1 model.

Without Docker, for development: run `python web/server.py` with a Python that has the nonnymizer dependencies (and spaCy with a model, for names), and `npm install && npm run dev` in `web/` for Vite with hot reload on http://localhost:5173.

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
| `.venv/bin/nonny check` | The built-in catalog's examples. |
| `.venv/bin/python tests/veil_eval.py [--catalog FILE] [--credentials] [--verbose]` | Coverage on the synthetic Veil corpus (`tests/data/veil/`): share of expected values found per category, and values wrongly masked. With `--credentials`, Veil's credential and secret labels are scored too. |
| `.venv/bin/python tests/compare_impls.py [--scale 1.0] [--chunk-size 12k] [--replace synthetic] [--values FILE --values-match fuzzy --values-mode only]` | Python and Rust parity and speed. Generates inputs for every format, runs both CLIs, and fails unless masked output and findings are identical. Build the Rust binary first. |

`conformance/` holds the cross-language fixtures: an input, its format, the expected findings, and the expected placeholder output. Add a fixture there when you fix a bug in a codec or format, and both test suites pick it up.

## Repository layout

| Path | Contents |
| - | - |
| `SPECS.md` | Design specification. |
| `docs/` | Animated overviews (SVG). |
| `Makefile` | `install_python`, `install_rust`, `uninstall`, and `up` (the web UI) targets. |
| `compose.yaml` | Docker Compose for the web UI (`make up`). |
| `nonnymizer/` | Python package: `engine.py` (chunking, scanning, masking), `layers.py` (codecs), `catalog.py`, `s1.py`, `train.py`, `cli.py`. |
| `nonnymizer/patterns.json`, `catalog.schema.json`, `codecs.json` | Shared data, embedded in the Rust build too. |
| `rust/` | Rust implementation. |
| `conformance/` | Cross-language test fixtures. |
| `tests/` | Python tests, Veil evaluation, implementation comparison, Veil corpus data. |
| `deploy/kev/` | Docker setup for a Kev S1 model server. |
| `web/` | Exploratory web UI (Vite and Vue), its Python backend `server.py`, and its `Dockerfile`. |
