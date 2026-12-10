Build **nonnymizer**, a library and CLI that find personally identifiable information (PII) in text, including PII hidden inside nested encodings, and mask it with realistic synthetic values while preserving the input format and every encoding layer.

Detection and masking run on a **pattern catalog**: versioned, language-neutral regex patterns with validators. PII without a pattern, notably person names in free text, can also go through an optional local **named entity recognition (NER) model** (see Routing: patterns and NER). A **System One (S1) model** and a **large language model (LLM)** are used to grow the catalog: the S1 model answers "is there still PII here?", and the LLM writes or amends patterns when the answer is yes. Production masking needs neither the S1 model nor the LLM.

The first implementation is Python. A Rust implementation is planned for throughput. Shared data files (pattern catalog, codec definitions, conformance fixtures) are read by both; codec and engine logic is implemented once per language.

Status: Draft implementation specification. API names, defaults, and rollout stages below are proposed design choices.

## Terminology

| Term | Meaning |
| - | - |
| S1 model | Any model served behind the System One decision API (`noul`, `choice`, `score` questions over shared state), for example Kev or Jev. The program depends on the S1 interface, never on a specific model. |
| LLM | A general instruction-following model that proposes pattern amendments in train mode. |
| Pattern catalog | JSON file of regex patterns, validators, and examples. Shared by all implementations. |
| Codec catalog | The set of supported encodings and formats, each with a detector, decoder, and encoder. Definitions and test vectors are shared; code is per language. |
| Chunk | A fixed-size slice of the input stream, default 12 KiB. |
| Level | Depth of an encoding layer. Level 0 is the input as parsed by its top-level format; each decoded nested encoding adds one level. |
| Node | One decoded region at one level, with a mapping back to its parent. A node is a format container (a JSON, YAML or SQL string literal, a SQL comment, yielded by the format parser) or a transform (a url, base64 or HTML entity encoding, found anywhere). |
| NER model | An optional local named entity recognition model (spaCy) that finds person names in decoded text. Python only. |
| Window | A slice of decoded text sized for one S1 request. |

## Goals and scope

The program has five modes:

1. **detect** — Locate PII and return categories and span locations. Never modify the input.
2. **train** — Run test data through an S1 model and an LLM to find PII that the current pattern catalog misses, and write an amended catalog.
3. **mask** — Replace PII found by the pattern catalog (and the NER model, when one is given) with synthetic values. No S1 model, no LLM, no network access.
4. **unmask** — Put the original values back in place of hash tokens (`--replace hash`), from a keymap that mask wrote.
5. **reverse** — Mask the input with hash tokens, pipe it to a command (for example an LLM client), and unmask the command's output. The caller sees its data in the clear; the command and the service behind it see only tokens. The command is not run unless masking is complete.

PII categories are email addresses, IPv4 and IPv6 addresses, phone numbers, dates of birth (only next to a field name that says so), payment card numbers, IBANs, US Social Security numbers, person names (full names, and first or last names alone where a pattern knows which it found), and postal addresses. Credentials (passwords, API keys, tokens, private keys) are not personal data but grant access; they are detected only when the opt-in credential catalog is enabled (`--credentials`), and are replaced with `__CREDENTIAL__` (with a hash suffix in hash mode). Treat IP addresses as PII for this product. Support multiple languages, including mixed-language input; publish a tested language list rather than claiming universal coverage.

Required top-level input formats are plain text (including logs and stack traces), JSON Lines, SQL, JSON, and YAML. A format is supported only when its parser, replacement escaping, and output validation are implemented. Supported SQL dialects: `ansi`, `postgres`, `mysql`, and `sqlite`.

Required nested encodings are listed in the codec catalog section. Nesting is arbitrary up to a configured depth: a URL-encoded string inside a stack trace, a Base64 block scalar inside a YAML file, JSON inside that Base64, and so on.

The operation is called masking. It uses synthetic substitution and may preserve repeated-entity relationships; this alone does not establish irreversible anonymization or removal of all identifying context. Mask mode detects only what the catalog expresses, plus person names the optional NER model finds. Names and addresses without a structural anchor (a field name) are not expressible as patterns; addresses without one are not detected, and train mode measures this residual.

Out of initial scope: OCR, images, audio, arbitrary binary files, encryption, compressed payloads, execution of SQL, database migration, encodings not in the codec catalog, and a guarantee of complete PII removal.

## Operating modes

### Mode 1: detect

Input: a file or stdin, a pattern catalog, and optionally an S1 backend.

1. Read the input in chunks with read-ahead (see Program execution).
2. Build the encoding tree for each chunk and run every catalog pattern on the text of every node, at every level.
3. Validate matches, resolve overlaps, and emit findings.
4. If an S1 backend is configured, mask the findings in memory with placeholders and ask the S1 model whether PII remains in each window. Report positive windows as unresolved. This is the same residual check as train mode, without the LLM.

Output: findings as JSON Lines on stdout or `--report`, one finding per line, then one summary line. Findings stream as chunks complete, so detect works on unbounded input.

### Mode 2: train

Input: test data from files, directories, or stdin; a starting pattern catalog; an S1 backend; an LLM backend.

For each chunk, for each node, for each window:

1. Ask the S1 model whether the window contains PII, per category. If negative, continue with the next window. If any catalog pattern matches in an S1-negative window, record the disagreement (possible S1 false negative or pattern false positive).
2. Apply the working catalog and replace matches with **placeholders**, not synthetic values. A synthetic name is still a name, so the S1 model would flag it again. These internal placeholders have the form `[PII_EMAIL]`, `[PII_PERSON_NAME]`, and so on, independent of the configurable placeholder templates, and the S1 questions state that placeholders are not PII.
3. Ask the S1 model again on the masked window. If negative, the catalog covers this window. Continue.
4. If still positive, send the masked window to the LLM with the category list and the IDs and regexes of related catalog patterns. The LLM returns structured JSON: either `no_pii` (a judgement that the S1 answer is a false positive), or a list of amendments. An amendment adds a pattern or modifies an existing one, and carries a category, a regex, an optional validator, synthetic positive examples, negative examples, and a one-line rationale.
5. Validate each amendment (see Amendment validation). Return validation errors to the LLM and retry, up to `--max-llm-attempts` (default 2).
6. Add accepted amendments to the working catalog, so later chunks use them. Repeat from step 2, up to `--max-rounds` (default 3) per window.
7. If the window is still positive after the last round, record it as unresolved.

Output: a new catalog file (`--out`; the input catalog is never overwritten unless `--in-place` is given) and a training report. The report lists amendments with provenance, S1 false-positive judgements, disagreements, unresolved windows, and coverage metrics: the fraction of S1-positive windows before masking, after masking with the starting catalog, and after masking with the final catalog. Review of the catalog diff in version control is the acceptance gate for amendments; train mode does not need a separate review workflow.

Train mode exists for test data. It sends window text to the S1 model and masked window text to the LLM, so residual PII reaches both. If either backend is remote, this is a data-handling decision for the operator (see Model backends).

#### Amendment validation

An amendment is accepted only if all of these hold:

- It conforms to the catalog schema and uses an existing category.
- The regex compiles in the portable dialect, cannot match the empty string, and has a bounded maximum match length (no more than the chunk size).
- It matches at least one region in the masked window that caused the S1-positive answer.
- Every positive example matches, every negative example does not, and the validator, if any, accepts the positive examples.
- Positive examples are synthetic: none of them appears in the window or in the training input. Real PII must never be written into the catalog.
- Every existing pattern's examples still pass with the amended catalog (regression), and the amendment does not match any example in the catalog's negative corpus.

### Mode 3: mask

Input: a file or stdin, a pattern catalog, and optionally a local NER model. Never uses an S1 model, an LLM, or the network.

1. Read the input in chunks with read-ahead.
2. Build the encoding tree, run the catalog (and the NER model) on every node, validate and resolve findings.
3. Generate a replacement for each finding, apply it in the innermost node, and re-encode through every level back to the original encoding (see Codec catalog).
4. Validate the re-encoded output for each format and codec layer that was edited, and write it.

Output: masked text on stdout or `--output`, and an optional report. `complete` status means every catalog and NER match was replaced and every edited layer re-encoded and validated. It does not mean that the output contains no PII.

## Model backends

The S1 model and the LLM are behind two small interfaces. Each mode uses only the interfaces it needs; mask mode uses none.

```python
class S1:
    def presence(self, windows: list[str], categories: list[str]) -> list[dict[str, float]]: ...

class LLM:
    def propose(self, request: ProposalRequest) -> ProposalResponse: ...
```

### S1 backends

| Backend | Transport | Notes |
| - | - | - |
| `http` | `POST /v1/systemone` on a local or self-hosted server | System One API. One `noul` question per category, all questions for a window in one request so the server caches the state. Works for Kev, Jev, and any other server that implements the API. |
| `bedrock` | AWS Bedrock Runtime `InvokeModel` on a configured model ARN | For an S1 model deployed on Bedrock, for example through Custom Model Import. The adapter maps presence questions to the model's request format and must return a decision probability per question. Stage 3 must verify this for the chosen model; if Bedrock cannot return usable decision probabilities for it, the backend is unsupported for that model. |

S1 thresholds are configurable per category. Verify the meaning of each response field for the pinned API, and set thresholds on held-out data at the precision actually served.

S1 windows are separate from I/O chunks. A 12 KiB chunk is larger than the states most S1 models were trained on, so each node is split into windows of at most `--s1-window` tokens (default 384, see the Kev reference below), with configurable overlap. A chunk is S1-positive if any of its windows is positive. Only positive windows go to the LLM, which reduces cost and PII exposure.

### LLM backends

| Backend | Transport | Notes |
| - | - | - |
| `bedrock` | Claude on AWS Bedrock through the Anthropic Python SDK (`AnthropicBedrockMantle` client) | Model ID configurable, default `anthropic.claude-opus-5-5`. Region required. Use structured outputs (`output_config.format` with the amendment JSON schema) so responses parse without string matching. Check `stop_reason` before reading content. |

Other LLM providers are extension points. A first-party Anthropic API backend is the same adapter with a different client class.

### Configuration and credentials

Backends are configured in a TOML file (`--config`, default `./nonnymizer.toml`) and overridable by CLI flags.

```toml
[s1]
backend = "http"                # or "bedrock"
url = "http://127.0.0.1:8009"
model = "kev-4b"
window_tokens = 384
thresholds = { person_name = 0.5, postal_address = 0.5 }

[llm]
backend = "bedrock"
region = "eu-west-1"
model = "anthropic.claude-opus-5-5"
allow_remote = true
```

AWS credentials come from the standard AWS credential chain. Never put credentials in the config file. The `http` backend accepts an optional bearer token from an environment variable.

### Data handling

- Mask mode never opens a network connection.
- A remote backend (Bedrock, or an `http` URL that is not loopback) is used only when its config section sets `allow_remote = true` or `--allow-remote` is given. There is no automatic fallback from a local backend to a remote one.
- At startup, print to stderr which backends will receive input text and where.
- Request and response bodies are never logged. Error messages name the backend and status, not content.

### Reference S1 model: Kev

The default S1 model for development and evaluation is **Kev**, from [jaredpalmer/kev](https://github.com/jaredpalmer/kev), served by the `http` backend.

Pin the Kev 1.0 release: repository tag `kev-1.0` (commit `6b719c3c3f367295f6ef336f4f751cf5ff970abc`) and the matching Hugging Face weight revision, for example `jaredpalmer/kev-4b@v1.0` (revision `139fdd94`). Pin serving dependencies through the repository's lock file. Kev's serving runtime requires Python 3.12 or 3.13. Run the local `kev.serve` server; Kev's own hosted options (such as Modal endpoints) are not used. Do not enable `KEV_TRUNCATE_STATES`; an oversized state must fail with the server's 422 response and be reported. The server serves bf16 by default, and its probabilities differ from the fp32 evaluation path; set thresholds against the precision actually served.

Kev-0.8B, 4B, and 9B were trained mostly on states of at most 384 tokens, and their validated context is 8,192 tokens. Larger S1 windows require measured evidence that quality holds. Kev documents no multilingual or PII training, so per-language quality is a go/no-go gate (see Delivery stages).

Replacing Kev with another S1 model is a config change. Each S1 model needs its own pinned artifact, thresholds, and evaluation results.

### Optional: S1 span localization (detect mode, experimental)

The S1 API returns decisions, not spans. Detect mode may optionally localize contextual entities with the S1 model: tokenize a positive window in the program, keep exact offsets, ask independent `noul` questions for contiguous token windows (up to `--max-span-tokens`, default 8) with each candidate's text and occurrence in the question, and merge accepted adjacent candidates. Cap questions per window. Reaching a cap produces an unresolved result, not a silently skipped candidate. This feature does not affect mask mode, whose output must come from the catalog and the local NER model alone.

## Program execution

### Reading input

- Input is a file or stdin. Read bytes, never the whole stream at once for streaming formats.
- Character encoding is configurable (`--encoding`, default UTF-8). Decode incrementally. Never split a multi-byte character across chunks: move the chunk boundary back to the previous character boundary. Reject undecodable input without lossy conversion.
- Top-level format is set with `--format` (default `text`). `text`, `jsonl`, and `sql` stream. `json` and `yaml` must be parsed as a whole document, so they are read completely up to `--max-document` (default 256 MiB). An input above the limit is an error, not a silent truncation.
- Each streaming format has its own cut rule: `text` cuts at whitespace outside multi-line base64 blocks; `jsonl` cuts only at line ends; `sql` cuts only after a top-level `;` (outside literals, identifiers, and comments). `jsonl` and `sql` use no back context, because each slice starts at a line or statement boundary. A line or statement longer than `--max-region` is reported as unresolved.

### Chunking and read-ahead

Chunk size is set with `--chunk-size` (bytes; accepts `k` and `M` suffixes as multiples of 1024; default `12k`, which is 12,288 bytes).

Each iteration processes chunk N with chunk N+1 as read-ahead, so a match that starts in chunk N and ends in chunk N+1 is not lost:

```
cursor = 0                                 # first input byte not yet emitted
loop:
    buffer = back_context + chunk[N] + chunk[N+1]
    scan buffer (encoding tree + patterns)
    accept findings whose span starts in [cursor, end(chunk N))
    defer findings that start in chunk N+1 to the next iteration
    emit_end = max(end(chunk N), end of last accepted finding)
    write masked output for [cursor, emit_end); cursor = emit_end
    N += 1
```

- **Back context.** The buffer starts with up to `--back-context` bytes (default 1 KiB) before `cursor`, so word boundaries and context-anchored patterns evaluate correctly. Findings that start before `cursor` were handled by an earlier iteration and are ignored.
- **Acceptance uses the PII span**, not the whole regex match. A pattern may match leading context (for example `"email":\s*"`) while only its `pii` group is masked.
- **Match length guarantee.** A finding of at most one chunk in length is always found. A match that ends exactly at the end of the buffer (and not at end of input) is reported as unresolved with reason `possible_truncation`.
- **Encoded regions across chunks.** If a codec detector finds a region that starts in chunk N and continues past the buffer, the reader extends the buffer until the region ends or reaches `--max-region` (default 1 MiB). Beyond the limit, the region is scanned as plain text only and reported as unresolved.
- **Consistency across chunks.** The replacement mapping, the S1 window state, and the working catalog (train mode) persist across chunks for the whole run.
- **Ordering.** Output and findings are written in input order. Parallel processing of chunks is allowed only if it preserves this order and the read-ahead rules.

### Per-chunk pipeline

1. Build the encoding tree for the buffer: run codec detectors on the level-0 text, decode accepted regions into child nodes, and repeat on each child up to `--max-depth` (default 4).
2. Run all catalog patterns on the text of every node at every level. Patterns run on encoded text too, so a false-positive decode never hides PII from the outer level. With a NER model, run it as described in Routing: patterns and NER.
3. Validate matches (category validators), resolve overlaps, and deduplicate findings that refer to the same source bytes through different levels. Prefer the innermost validated finding. A match on an outer level whose span maps exactly onto decoded text moves down to that node; one that cuts through an encoded region is reported as unresolved, unless a decoded finding covers the same bytes.
4. Mode-specific step: emit findings (detect), run the S1/LLM loop (train), or generate replacements and re-encode (mask).
5. Write output and findings for `[cursor, emit_end)`.

### Spans and source locations

Reports must be identical between the Python and Rust implementations, so spans are byte offsets, not character offsets.

- `source`: zero-based, half-open byte range in the original input. For a level-0 finding this is the exact PII span. For a nested finding it is the range of the outermost encoded region that contains it.
- `path`: the chain of nodes from level 0 to the node holding the finding, each with its codec, the structural path where applicable (JSON pointer, YAML path, SQL statement and literal index), and its byte range in its parent.
- `span`: byte range in the UTF-8 decoded text of the innermost node.

```json
{"category": "email", "pattern": "email.basic", "level": 2,
 "source": [1024, 2380],
 "path": [{"codec": "yaml", "at": "/spec/data/config"},
          {"codec": "base64", "range": [0, 1356]}],
 "span": [17, 34]}
```

Raw PII and replacement values are never written to reports unless the caller explicitly opts in.

## Pattern catalog

The pattern catalog is one JSON file. JSON is used because both Python (standard library) and Rust (`serde_json`) read and write it without extra dependencies, and train mode must write it deterministically. A JSON Schema for the catalog lives in the repository and both implementations validate against it on load.

```json
{
  "schema": 1,
  "categories": ["email", "ipv4", "ipv6", "person_name", "postal_address"],
  "patterns": [
    {
      "id": "email.basic",
      "category": "email",
      "regex": "(?i)(?P<pii>[a-z0-9._%+-]+@[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.[a-z]{2,})",
      "validator": "email",
      "examples": {
        "match": ["alice@example.com"],
        "no_match": ["a@b", "user@localhost"]
      },
      "provenance": {"source": "human", "created": "2026-11-23"}
    }
  ],
  "negative_corpus": ["Release 1.2.3.4 shipped", "see RFC 5322"]
}
```

Rules:

- **Regex dialect.** Patterns use only syntax common to RE2 and the Rust `regex` crate: no lookaround, no backreferences, no possessive or atomic groups. Flags are inline (`(?i)`, `(?m)`, `(?s)`). Both engines run in linear time, which matters because train mode accepts patterns written by an LLM. The Python implementation uses the `google-re2` binding, not the standard `re` module, so that both implementations accept the same syntax and neither can backtrack catastrophically.
- **Character classes.** `\w`, `\d`, `\s`, and `\b` are ASCII-only, as in RE2. The Rust `regex` crate makes them Unicode-aware by default, so the Rust implementation must compile them in ASCII mode (for example by rewriting `\w` to `(?-u:\w)`). Patterns use `\p{L}` and `\p{N}` for letters and digits in any script.
- **PII group.** If a pattern has a named group `pii`, only that group is the finding; the rest of the match is context. Otherwise the whole match is the finding.
- **Validators** are named, built-in checks implemented in each language with shared test vectors: `email`, `ipv4`, `ipv6`, `phone` (8 to 15 digits), `luhn` (payment card checksum), `iban` (mod-97 check digits), and `date` (a real calendar date, read as Y-M-D, D/M/Y or M/D/Y). A validator receives the text and the match span and returns the end of the accepted value, or nothing. It checks the value and its boundaries: for example, `Chrome/129.0.0.0` is a version string, not an IPv4 address. Validators may return a shorter span: `ipv6` drops a trailing `:port`, which AWS load balancer logs append to IPv6 addresses without brackets, and `phone` and `iban` drop up to three trailing groups that a greedy match took from the following text. A pattern with an unknown validator fails catalog load.
- **Examples** are test vectors. Both implementations run every example on load in test builds and in train mode. Examples must be synthetic.
- **Combining catalogs.** Several catalogs can be loaded together (`--catalog` repeated, plus the built-in credential catalog with `--credentials`). Categories and patterns are merged in order, negative corpora and allowlists are joined, and later replacement templates win. A pattern id that appears in two catalogs must have identical definitions, so a catalog written by train mode can be loaded again together with the catalogs it was built from.
- **Covering findings.** A finding that contains whole encoded regions (for example a JWT, whose segments are Base64) is replaced at its own level in one piece; findings inside those regions are dropped. A finding that cuts through an encoded region is still reported as unresolved.
- **Allowlist.** The optional `allow` object lists values that are kept on purpose: `values` (exact strings), `patterns` (portable regexes), and `networks` (IP networks in CIDR form). A finding is dropped when it lies inside an occurrence of an allowed value or an allowed pattern match in the same layer, or when it is an IP address inside an allowed network. The default catalog allows only the loopback, unspecified, and link-local networks (including the cloud metadata address `169.254.169.254`); operator addresses and private networks belong in a deployment's own catalog. Train mode excludes allowlisted text when it checks that an amendment matches residual PII, and shows the allowlist to the LLM.
- **Provenance** records `source` (`human` or `llm`), creation date, and for LLM amendments the training run ID, the LLM model ID, and the rationale.
- **Deterministic output.** Train mode writes patterns sorted by `id`, with stable key order and two-space indentation, so catalog diffs are reviewable.

## Routing: patterns and NER

Every route sees decoded text: the encoding tree decodes each nested region into its own node first, so neither patterns nor the NER model need to know about escapes and encodings.

| PII | Route |
| - | - |
| Email, IPv4, IPv6, phone number, payment card, IBAN, SSN | Catalog patterns with validators. Phone numbers without a country code, and dates of birth, need a field name next to the value. |
| Person names in a named field (`"first_name": "…"`, `"surname": "…"`, `"full_name": "…"`) | Catalog patterns (`first_name.field`, `last_name.field`, `person_name.field`). The value must be quoted, so that an unquoted `null` or number is never taken for a name. |
| Postal addresses in a named field (`"address": "…"`, `"shipping_address": "…"`, `"street": "…"`) | Catalog pattern `postal_address.field`. The value must be quoted and contain a space, so that a host name or `ip:port` under an `address` key is not taken for a postal address. |
| Person names anywhere else | The NER model (`--ner MODEL`, a spaCy model), PERSON entities as `person_name` findings with pattern `ner`. |
| Postal addresses anywhere else | Not detected, unless listed (`--values`). |
| Values the user lists (`--values FILE`) | Exact or fuzzy search for each listed value, as findings of its category with pattern `values`. |

NER rules:

- The model runs on the text of every node outside mapping keys, so a value is read with its context (a JSON string with its field name), in batches per scan.
- After the move down to the deepest node (see Per-chunk pipeline), a span is kept only if it maps exactly onto decoded text. A span that cuts through or swallows an encoded region (the model reading escapes or Base64), or that lies in a mapping key, is dropped, not reported as unresolved: model output must never stop mask mode.
- Catalog matches own their text. An NER span that overlaps a catalog finding in the same node keeps only its parts outside it, trimmed to begin and end with a letter or digit (`Alice alice@example.com` gives the name `Alice` and the email).
- The allowlist applies to NER spans as to pattern matches.
- `--ner-case lower|title` changes the case of the text the model sees, without changing any offset.
- Train mode masks with the NER model when one is given, so that the LLM is asked only about PII that neither route finds. The S1 residual check masks NER findings too.
- NER is Python only. Its output depends on the model and its version: pin both (`NER_MODEL`, `NER_MODEL_VERSION` in the Makefile). The conformance fixtures and the Python-Rust comparison run without NER.

Listed values rules (`--values FILE`, both implementations):

- The file is YAML or JSON (read as YAML): a mapping of category to a list of values. Every scalar is read as written (`48213` and `2026-01-01` are text). Categories match `[a-z][a-z0-9_]*`; one the catalog does not know is added to the categories, and its replacements fall back to `__CATEGORY__` placeholders. A value whose searched form is empty, or that is listed under two categories, fails the load.
- `--values-mode atop` (default) adds the listed values to the catalog patterns and NER; `only` uses the listed values alone, without catalog patterns or NER. The allowlist does not apply to listed values.
- `--values-match exact` (default) searches the value as listed. `fuzzy` searches both the value and the text in a folded form: each character in canonical decomposition, without marks (General_Category M), in lower case (full Unicode mapping, character by character), without White_Space characters and commas. A match must begin and end on whole characters of the original text.
- A match is kept only if the characters just before and after it in the original text are not letters, digits or marks (General_Category L, N or M). At each position the longest listed value that is kept wins; the search goes on after it, or one character further if none is kept.
- Listed values are searched in every node, like catalog patterns, and resolved with them: the longer match wins, and a listed value wins a tie. NER spans yield to them as to catalog matches.
- A listed value's replacement is keyed on the value as listed, so every form found fuzzily gets the same replacement (and the keymap of hash tokens holds the value as listed).
- `conformance/values/` holds fixtures with `values`, `values_match` and `values_mode`; `tests/compare_impls.py --values FILE` compares the implementations with a list.

## Codec catalog and nested encodings

### Model

The input is a tree of nodes. Level 0 is the input parsed by its top-level format adapter into text regions (for a stack trace, one region; for YAML, one region per scalar). A codec detector that finds an encoded region in a node's text creates a child node one level deeper, holding the decoded content. Children can contain further encodings.

Example 1, stack trace:

```
level 0  text       ...at handler(Request.java:42) GET /api?user=alice%40example.com ...
level 1  url        user=alice@example.com
```

Example 2, YAML with a Base64 block scalar:

```
level 0  yaml       data:\n  config: |\n    eyJjb250YWN0Ijo...\n    ...
level 1  yaml scalar (indentation and block style removed by the YAML codec)
level 2  base64     {"contact": "bob@example.org", ...}   (decoded bytes, valid UTF-8)
level 3  json       string value "bob@example.org"
```

### Codec entries

Each codec in the catalog defines:

| Field | Meaning |
| - | - |
| `id` | Stable name, for example `url`, `base64`, `html_entities`. |
| `kind` | `container` (a region the format parser yields: JSON, YAML and SQL string literals, SQL comments) or `transform` (a content encoding found anywhere: one region in, one decoded value out). |
| `mapping` | `segment` if each decoded character maps to a contiguous encoded segment (URL, HTML entities, backslash escapes, JSON string escapes), or `block` if not (Base64). |
| `output` | `text` or `bytes`. Bytes become a text node only if they decode as strict UTF-8; otherwise the node is binary, is not scanned, and is reported. |
| `style` | Parameters captured by the detector that the encoder needs to reproduce the original form exactly. |
| `priority` | Order in which detectors are tried when several match the same region. |
| `detect` | Acceptance thresholds for the detector. |

The detector, decoder, and encoder are implemented per language. Their behavior is defined by this specification and by shared test vectors (`conformance/codecs/<id>/`), each listing an input, the expected regions and styles, the decoded values, and the expected re-encoded output after a given edit.

### Initial codecs

| Codec | Kind / mapping | Detection | Style captured |
| - | - | - | - |
| `json` | container | Top-level format, a `{...}` object in text that parses completely as JSON, or a node whose whole text is one JSON string literal with escapes (a double `json_encode`). Yields one `json_string` node per string literal | Indentation is not reformatted: edits are applied to string literals in place |
| `yaml` | container | Top-level format only. Yields one `yaml_scalar` node per string scalar | Scalar style (plain, quoted, literal), indentation. A plain scalar that a replacement would make invalid or change in type is rewritten in single quotes. Folded and multi-line flow scalars are scan-only |
| `jsonl` | container | Top-level format only. Each non-blank line is one JSON document; an invalid line is reported and scanned as plain text | As `json` |
| `sql` | container | Top-level format only, with `--sql-dialect`. Yields `sql_string` nodes for string literals and `sql_comment` nodes for comments. Quoted identifiers are not literals | Quote character and escape convention per literal |
| `sql_string` | container / segment | String literals: `'...'` with doubled quotes in every dialect; backslash escapes in `mysql` (also `"..."` strings) and in `postgres` `E'...'`; `postgres` dollar-quoted `$tag$...$tag$` | Which characters were escaped and how |
| `json_string` | container / segment | String literals of a detected JSON value | Which characters were escaped and how (`\uXXXX`, `\/`) |
| `html_entities` | transform / segment | `&name;`, `&#NNN;`, `&#xHH;` sequences. The region is the run around them up to `<`, `>`, a quote or a line break, spaces included, so a decoded phrase (`José García`) is one node | Named, decimal, or hexadecimal form per character; hex case |
| `url` | transform / segment | At least one `%HH` sequence, and decoding changes the text. The region is the run around it up to whitespace or a character URLs do not contain unescaped. A `%` that starts no valid UTF-8 escape stays a literal character, as WHATWG percent-decoding leaves it (`100%` next to `alice%40example.com`). Form-encoded text without any `%HH` (`name=Alice+Smith`) is not detected | `+` or `%20` for space; hex case; which characters were encoded |
| `base64` | transform / block | Base64 alphabet run of at least 16 characters before any padding (24 when padding is due but missing) that decodes to strict UTF-8 with at least 95% printable characters | Standard or URL-safe alphabet; padding; line width; line ending; indentation is owned by the parent container |

Extension points, not initial requirements: hex, quoted-printable, JWT (three Base64url segments), gzip or zlib inside Base64 (requires a decompressed-size limit), XML.

### Detection rules

- A region is accepted only if it **round-trips**: `encode(decode(region), style) == region`, byte for byte. A region that decodes but does not round-trip is scan-only: findings in it are reported, and mask mode marks them unresolved unless `--partial` is set.
- When detected regions overlap, the highest priority wins and the losing interpretations are not decoded, with one exception: a transform region that strictly contains other transform regions replaces them, and they are detected again in its decoded text one level deeper (a Base64 token in a URL query string: `url`, then `base64` inside it). A contained Base64 block is replaced only if it decodes unchanged in the outer region, where a URL's `+` would become a space. Format containers are never replaced.
- Decoding never runs "until the output stops changing". Depth is bounded by `--max-depth`, total decoded bytes per chunk by `--max-decoded` (default 8 times the chunk size). Reaching a limit is reported.
- Malformed encodings are left untouched and reported.

### Re-encoding after an edit

Only nodes that contain an edit are re-encoded. Nodes without edits keep their original bytes, so false-positive decodes cannot alter the output.

- **Segment codecs**: encode only the replacement value and splice it into the parent at the encoded segment of the original PII span. A character of the replacement is encoded the same way as that character, or a character of the same class, was encoded in the original region; otherwise the codec default applies. A re-encoded block child (a Base64 token in a URL) is spliced the same way, but each character is first encoded as it was inside the span it replaces, so Base64 padding written `%3D` stays `%3D` even where the region also has a literal `=`. Everything outside the span stays byte-for-byte identical.
- **Block codecs**: re-encode the whole edited node with the captured style. For Base64, re-wrap at the captured line width; the parent container (for example the YAML codec) re-applies indentation.
- **Containers**: apply edits to literals in place with format-correct escaping. Parse the edited document again and verify that structure and unrelated content are unchanged.
- Apply edits from the innermost level outward and, within a node, from the last span to the first, so earlier offsets stay valid.

HTML entity handling is required in every format. For example, `alice&#64;example.com` must be detected in its decoded form and replaced with a synthetic email whose at sign is still written `&#64;`. Define and test a deterministic policy for mixed entity styles.

## Format preservation

Use syntax-aware parsing and source edits. Parsing and serializing an entire document is acceptable only when the caller explicitly permits formatting normalization.

For JSON and JSON Lines, preserve value types and structure and escape replacement strings correctly. For YAML, preserve scalar semantics, indentation, quoting, and supported anchors or aliases. Folded (`>`) and multi-line single-quoted scalars are edited in place; an edited multi-line plain scalar is written on one line; multi-line double-quoted scalars are scanned but not edited. For SQL, replace literals with dialect-correct escaping and preserve statement structure. Do not execute input SQL. Database constraints such as column lengths and uniqueness require separately supplied schema constraints.

Validation after masking: JSON, JSON Lines, and YAML are parsed again and their shape (types, keys, and structure, with string values blanked) must equal the input's. SQL is tokenized again and the text outside literals and comments must be identical.

Scan keys, identifiers, and comments for PII. Policies:

- Mapping keys in JSON, JSON Lines, and YAML are reported, not replaced, unless `--mask-keys` is given. Renaming a key can change how a consumer reads the document.
- SQL comments are edited in place; a replacement may not contain a line break or comment delimiter. Quoted SQL identifiers are reported, not replaced.
- YAML comments and anything else outside a string value are reported, not replaced.

Report unsupported regions rather than claiming the whole file was masked.

## Replacement behavior

Replacement output is parametrized by templates in the catalog's `replace` block, one per category and mode:

```json
"replace": {
  "synthetic":   {"email": "user{n}@example.com", "ipv4": "{o1}.{host24}", "ipv6": "2001:db8::{nhex}",
                  "person_name": "{full}", "first_name": "{first}", "last_name": "{last}", "postal_address": "{address}",
                  "phone_number": "{digits}", "date_of_birth": "{date}", "payment_card": "{digits}", "iban": "{digits}",
                  "ssn": "{digits}"},
  "placeholder": {"email": "__EMAIL_ADDRESS__", "ipv4": "__IP4_ADDRESS__", "ipv6": "__IP6_ADDRESS__",
                  "person_name": "__FULL_NAME__", "first_name": "__FIRST_NAME__", "last_name": "__LAST_NAME__",
                  "postal_address": "__MAILING_ADDRESS__", "phone_number": "__PHONE_NUMBER__",
                  "date_of_birth": "__DATE_OF_BIRTH__", "payment_card": "__PAYMENT_CARD__", "iban": "__IBAN__", "ssn": "__SSN__"},
  "hash":        {"email": "__EMAIL_ADDRESS_{hash}__", "person_name": "__FULL_NAME_{hash}__", ...}
}
```

`--replace synthetic` (default) renders the synthetic template; `--replace placeholder` renders the placeholder template; `--replace indexed` renders the placeholder template with `{n}`, adding it when the template has none (`__EMAIL_ADDRESS__` becomes `__EMAIL_ADDRESS_{n}__`, a template not ending in `__` gets `_{n}` at its end); `--replace hash` renders the hash template. A template is literal text with `{variable}` substitutions. Every template may use `{n}` (1, 2, 3, ... for each distinct original value). Synthetic templates may also use:

| Category | Variables |
| - | - |
| `email` | `{local}`, `{domain}` (from the original) |
| `ipv4` | `{o1}`–`{o4}` (original octets); `{host8}`, `{host16}`, `{host24}` (the counter written as the last 1, 2, or 3 octets, starting at 1); `{doc}` (documentation and reserved ranges: `192.0.2.1`, ..., then `198.18.0.0/15`, then `240.0.0.0/4`) |
| `ipv6` | `{nhex}` (the counter in hexadecimal) |
| `person_name` | `{full}` (first and last name, or a first name for a single-word original), `{first}`, `{last}` |
| `first_name`, `last_name` | `{first}`, `{last}` |
| `postal_address` | `{address}` (locale format), `{number}`, `{street}`, `{city}` |
| `phone_number`, `payment_card`, `iban`, `ssn` | `{digits}`: the original with its digits replaced by the counter, keeping separators, letters, the phone country code or leading `0`, and recomputing the Luhn or IBAN check digits |
| `date_of_birth` | `{date}`: a valid date in the original's layout, with equal day and month so either reading is valid |

Rules:

- Variables taken from the original (`{local}`, `{domain}`, `{o1}`–`{o4}`) select a separate counter. With the default `{o1}.{host24}`, `56.25.68.23` becomes `56.0.0.1`, the next distinct `56.x.x.x` address becomes `56.0.0.2`, and the first `10.x.x.x` address becomes `10.0.0.1`. The default keeps an address's first octet, so replacements are routable addresses in the same /8; use `{doc}` for non-routable documentation ranges instead.
- A synthetic value is never reused for a different original and never equals a value already seen in the input; the counter skips such values. A counter that runs out of its range (for example `{host8}` after 254 values) stops processing with an error.
- Placeholders repeat for every value of a category unless their template contains `{n}`, as in `__EMAIL_ADDRESS_{n}__`, which numbers distinct values consistently.
- A category without a synthetic template is replaced by its placeholder; a category without a placeholder template uses `__<CATEGORY>__`.
- Hash templates take only `{hash}`, and must contain it. `{hash}` is computed as HMAC-SHA256 with the hash key over the UTF-8 bytes of `category`, a NUL byte, and the value; the first 8 bytes of the digest are read as a big-endian integer, and its last 6 base-36 digits (`0-9a-z`) are used. If that token already stands for a different value, one more digit is used, up to 12. The hash key is `--hash-key` (or `NONNY_HASH_KEY`), else the keymap's key, else random for the run, so tokens are stable across runs only with the same key. The key prevents anyone without it from confirming a guessed value by hashing it. A category without a hash template uses `__<CATEGORY>_{hash}__`.
- Unknown variables and categories fail catalog load.
- Train mode and the S1 residual check do not use these templates. They mask with fixed internal markers (`[PII_EMAIL]`), which the S1 questions describe as already-removed data.

Default to consistent replacements for the same category and exact decoded value within one run, across chunks and across levels. Do not infer that similar names identify the same person. Cross-run persistence is an optional later feature.

Allow a locale hint for synthetic names and addresses. Report unsupported locales instead of implying locale fidelity. Preserve syntactic and configured field constraints, not necessarily the original length. A replacement must pass the category validator, except a synthetic SSN: it uses area `000`, which is never issued, so that it can never be a real person's number.

Keep the replacement mapping in memory only. Do not log or persist it by default. The exception is the opt-in keymap (`--keymap FILE` with `--replace hash`, and in reverse mode): a JSON file `{"hash_key": ..., "tokens": {token: original}}`, written with mode 0600, that unmask reads. When it exists, mask and reverse reuse its key and tokens, so that a value keeps its token over several calls. Replacements come from per-category counters, so a run is deterministic for a given input and needs no seed.

## Python and Rust implementations

| Shared across languages (data, in the repository) | Per language (code) |
| - | - |
| Pattern catalog and its JSON Schema | Regex engine binding (`google-re2` in Python, `regex` crate in Rust) |
| Codec definitions (ids, kinds, styles, priorities, detection thresholds) | Codec detectors, decoders, and encoders |
| Validator test vectors | Validators |
| Conformance fixtures | Chunked reader, encoding tree, span resolution, replacement generators |
| Report JSON Schema | S1 and LLM adapters |

Conformance fixtures (`conformance/`) contain inputs with expected detect reports and expected mask output in placeholder mode; both implementations run them. Synthetic replacement is deterministic (per-category counters in the same order), so synthetic output is also byte-identical across languages. `tests/compare_impls.py` generates inputs for every format, runs both CLIs, and fails unless masked output and detect findings are identical; it also reports timings.

The Rust implementation (`rust/`) provides `detect`, `mask`, and `check` for every format and codec, with the same options except `--ner`. It embeds the shared catalog, schema, and codec definitions at build time. Train mode, the S1 backends and the NER model stay Python-only: they are bounded by model latency, not by local processing. Rust-specific notes:

- Input encoding is UTF-8 only.
- YAML is parsed with `saphyr-parser` (YAML 1.2). Plain scalars are typed with PyYAML's YAML 1.1 implicit rules, and block scalar spans are normalized to end at the line start, so both implementations select and edit the same scalars.
- Python's `str.isspace` and `str.isprintable` are approximated with Unicode properties; they differ only for rare control and format characters.

## Library and CLI

Proposed Python interface:

```python
catalog = Catalog.load("patterns.json")
engine = Engine(catalog, config=config)                 # mask, detect
engine = Engine(catalog, s1=s1, llm=llm, config=config)  # train, detect with residual check

for finding in engine.detect(stream):
    ...
result = engine.mask(stream, out)        # result.status, result.findings, result.unresolved
training = engine.train(stream)          # training.catalog, training.report
```

The engine takes binary streams, not whole strings, because processing is chunked. Format adapters, codecs, the chunked reader, detectors, S1 and LLM adapters, span resolution, and replacement providers are separate modules that can be tested independently.

Install the CLI with [pipx](https://pipx.pypa.io/), which gives it an isolated environment and puts the `nonny` command on `PATH`:

```bash
pipx install .                               # from a checkout
pipx install '.[bedrock]'                    # with the Bedrock S1 and LLM backends
pipx inject nonnymizer 'anthropic[bedrock]'  # add the Bedrock backends to an existing install
pipx install --force .                       # reinstall after pulling changes
pipx install --editable .                    # development: the CLI runs the checkout's code
```

The Rust CLI, `nonnyr`, has the same commands except `train`:

```bash
cargo install --locked --path rust           # puts `nonnyr` on PATH (~/.cargo/bin)
cargo build --release --manifest-path rust/Cargo.toml && cargo test --release --manifest-path rust/Cargo.toml
```

```bash
nonny detect app.log --catalog patterns.json --report findings.jsonl
nonny detect input.yaml --format yaml --catalog patterns.json --s1 http
nonny train tests/corpus/ --catalog patterns.json --out patterns.next.json --config nonnymizer.toml
cat app.log | nonny mask --catalog patterns.json > masked.log
nonny mask dump.sql --format sql --sql-dialect mysql --catalog patterns.json --output masked.sql
nonny mask events.jsonl --format jsonl --mask-keys > masked.jsonl
```

Common options: `--format`, `--encoding`, `--catalog`, `--chunk-size`, `--back-context`, `--max-region`, `--max-depth`, `--max-decoded`, `--max-document`, `--config`. `--sql-dialect` is required with `--format sql`. Mask options: `--replace`, `--locale`, `--partial`, `--mask-keys`, `--hash-key`, `--keymap`. Unmask options: `--keymap` (required), `--output`. Reverse options: `--output`, `--report`, `--mask-keys`, `--hash-key`, `--keymap`, then `--` and the command. S1 options (detect, train): `--s1`, `--s1-url`, `--s1-model`, `--s1-region`, `--s1-window`, `--s1-threshold`, `--allow-remote`. NER options (detect, mask, reverse, train; Python only): `--ner MODEL`, `--ner-case`. Listed values options (detect, mask, reverse): `--values FILE`, `--values-mode atop|only`, `--values-match exact|fuzzy`. Train options: `--out`, `--in-place`, `--llm-model`, `--llm-region`, `--llm-effort`, `--max-rounds`, `--max-llm-attempts`. `nonny check --catalog FILE` validates a catalog and runs its examples. Machine-readable reports are separate from transformed stdout; diagnostics go to stderr.

Exit codes: 0 for completed processing, 1 for invalid input or processing failure, 2 for unresolved findings or incomplete coverage. Detect does not fail merely because PII was found. Train returns 2 if unresolved windows remain.

Mask mode is strict by default: validate each edited layer before emitting output. On a failure or unresolved finding in streaming mode, stop and write no further output, and exit 2, unless `--partial` is given. Whole-document formats are validated completely before any output is written. Write files atomically after validation, and never overwrite the input file.

## Validation and acceptance

Create a labeled synthetic test corpus with positive and negative examples, exact entity spans, multiple languages, mixed-language strings, and difficult boundaries. Keep development, training, and evaluation data separate; train mode must never see evaluation data.

Required cases include:

- Emails, IPv4, and IPv6, including invalid lookalikes.
- Multi-token names and addresses, repeated values, ambiguous ordinary words, and non-Latin scripts.
- PII crossing chunk boundaries, PII crossing the read-ahead boundary, PII longer than one chunk, and encoded regions crossing chunk boundaries.
- Nested encodings at every supported depth, including the stack-trace and YAML-Base64 examples above, Base64 that decodes to JSON, and regions that look encoded but are not (English words that are valid Base64, `%` in prose).
- Round-trip failures, mixed encoding styles, HTML named, decimal, and hexadecimal entities, and escaped entities inside structured strings.
- Quotes, apostrophes, backslashes, YAML multiline values, SQL dialect escapes, multi-byte characters at chunk boundaries, and malformed input.
- Train mode: S1 false positives, LLM amendments that fail each validation rule, LLM responses that do not parse, exhausted rounds, and catalog regressions.
- Backend failures: timeouts, HTTP errors, oversized states, Bedrock throttling, and missing credentials.

Acceptance requires exact expected spans on deterministic fixtures, correct category-compatible replacements, preserved repeated-value mappings, byte-identical output outside edited spans, and parseable structured output with unchanged structure. Required encoding fixtures must keep their encoding conventions. Python and Rust must produce identical results on the conformance fixtures.

Measure catalog precision and recall, S1 precision and recall, and train-mode residual coverage separately by category and language. Set numerical gates after the S1 feasibility baseline and before claiming language coverage. Passing fixtures does not establish that all unseen PII will be detected.

Verify that mask mode makes no network calls, that remote backends are used only when allowed, and that source content is not exposed through default logs and reports.

## Throughput benchmark

The benchmark must answer: **How much source text can this machine process per second in each mode, at an acceptable detection quality?** Run it on the user's target hardware. No throughput estimate is assumed in this specification.

Record CPU model and core count, RAM, GPU and VRAM or unified memory, OS, power mode, acceleration backend, and runtime versions. Pin the catalog version, codec set, S1 model artifact and quantization, LLM model ID, backend type and region, implementation language and version, chunk size, and corpus version.

### Workloads

- **mask** and **detect without S1**: the primary throughput numbers. Measure per format, per nesting depth, PII-free versus dense-PII, and catalog size. Compare Python and, later, Rust on identical inputs.
- **detect with S1**: S1 requests per MiB, latency, and throughput, for local and Bedrock S1 backends separately.
- **train**: S1 and LLM calls per MiB, LLM tokens and cost per MiB, rounds per window, wall-clock time, and residual coverage achieved.

Measure cold start separately from warm processing. Run at least three repetitions per configuration and a sustained run of at least ten minutes for finalists. Include retries, timeouts, throttling, memory pressure, and thermal degradation.

### Required metrics

| Metric | Definition |
| - | - |
| Source throughput | Unique original input bytes successfully processed divided by total wall-clock seconds; report MiB/s and GiB/hour. Do not count read-ahead, back context, overlap, or retries as additional input. |
| Record throughput | Completed records or documents per second, with record definition and size distribution. |
| Latency | End-to-end p50 and p95 per record or document; cold start separately. |
| Model work | S1 requests and questions per chunk; LLM calls, input and output tokens per chunk; retries. |
| Resources | Peak RAM, VRAM or unified memory; CPU and GPU utilization where available. |
| Quality and reliability | Precision, recall, exact-span accuracy, unresolved fraction, failure rate, and format-validation success, by language and category. |

Report attempted volume, completed volume, partial results, and failures separately. Never inflate throughput by skipping unresolved records or relaxing quality thresholds without disclosure.

Deliver a repeatable command (`nonny benchmark --config benchmark.toml --report benchmark.json`), an environment manifest, raw machine-readable results, and a quality-versus-throughput comparison. Repeat after each new format, codec, or implementation language, and keep the selected baseline for regression detection.

## Delivery stages and open decisions

**Stage 1: Core and mask mode (Python).** Catalog schema, loader, and `google-re2` integration; email and IP patterns and validators; chunked reader with read-ahead and back context; plain-text mask and detect; synthetic and placeholder replacement; byte-offset reports; conformance fixture layout.

**Stage 2: Codec catalog.** `html_entities`, `url`, `json_string`, and `base64` codecs with round-trip detection and re-encoding; encoding tree with levels; JSON and YAML top-level formats; nested JSON. Codec test vectors.

**Stage 3: S1 backends and detect residual check.** `http` backend with pinned Kev 1.0, `bedrock` backend feasibility for an S1 model, S1 windows, thresholds, and the multilingual go/no-go gate. If a language misses the gate, fine-tune from the pinned checkpoint (`--init_from`) on labeled PII data for that language, or drop it from the supported list.

**Stage 4: Train mode.** Bedrock LLM backend, amendment schema and validation, the S1/LLM loop, catalog writing, and the training report. Measure how much name and address coverage patterns can reach.

**Stage 5: Benchmark.** Run the benchmark on target hardware; select chunk size, S1 window, and concurrency defaults.

**Stage 6: Multilingual qualification.** Expanded corpus, final language list and quality gates. (SQL and JSON Lines shipped with the Python implementation.)

**Stage 7: Rust implementation.** Detect and mask first, passing the shared conformance fixtures.

Open decisions:

- Whether a Bedrock-hosted S1 model can return usable decision probabilities, and which S1 model to deploy there.
- Whether sending test data to Bedrock is acceptable, and in which AWS region.
- LLM model choice and per-run cost budget for train mode.
- Names and addresses beyond field-anchored patterns: names go through the optional spaCy NER model (see Routing: patterns and NER). Open: a model that also labels addresses and first or last names (for example a GLiNER PII model), NER quality outside English, and a name lexicon.
- S1 model size and serving backend, thresholds, window size, chunk-size default confirmation, nesting depth and size limits, supported languages and locales, and quality and throughput targets.
