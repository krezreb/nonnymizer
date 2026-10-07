Build **nonnymizer**, a Python library and CLI that detect and classify personally identifiable information in multilingual text, then replace detected values with realistic synthetic equivalents while preserving the input format and encoding.

Use programmatic detectors for predictable patterns and **Kev**, a **Jev API-compatible local model**, for contextual entities such as names and addresses. The first implementation must validate API compatibility, classification and span localization behavior, and achievable throughput on the user's local hardware.

Status: Draft implementation specification. API names, defaults, and rollout stages below are proposed design choices.

## Goals and scope

The library must support two operations: **detect**, which returns classified PII spans without changing the input, and **anonymize**, which replaces those spans with synthetic values of the same category.

Initial PII categories are email addresses, IPv4 and IPv6 addresses, person names, and postal addresses. Treat IP addresses as PII for this product. Support multiple languages, including mixed-language input; publish a tested language list rather than claiming universal coverage.

Required input formats are plain text, JSON, YAML, and SQL. Format support may ship incrementally, but a format is supported only when its parser, replacement escaping, and output validation are implemented. SQL support must name the supported dialects.

The product operation is called anonymization. Its implementation uses synthetic substitution and may preserve repeated-entity relationships; this alone does not establish irreversible anonymization or removal of all identifying context.

Out of initial scope: OCR, images, audio, arbitrary binary files, execution of SQL, database migration, automatic detection of every encoding, and a guarantee of complete PII removal.

## Functional requirements

| Area | Requirement |
| - | - |
| Detection | Return PII category and exact location for every accepted finding. |
| Pattern detection | Use regex candidates plus category-specific validation for emails and IP addresses. |
| Contextual detection | Run Kev locally to classify names and addresses and assist with locating their spans. |
| Replacement | Generate valid synthetic values matching entity category and, where supported, language or locale. |
| Structure | Preserve parseability, document structure, and unrelated content. |
| Encoding | Detect HTML entities in text values, inspect decoded content, and re-encode replacements using the original encoding convention. |
| Interfaces | Expose the same processing engine through Python and a CLI. |
| Local processing | Keep source text, inference, and replacement mapping local; no hosted inference fallback. |
| Uncertainty | Report unresolved or ambiguous findings explicitly; do not present incomplete processing as complete. |

## Processing pipeline

1. Read the input with an explicit format or reliable format detection. Use a configurable character encoding, defaulting to UTF-8. Reject undecodable input without lossy conversion.

2. Parse structured input into editable text regions while retaining source locations, quoting, and escape information.

3. Decode supported encodings within each region and maintain a mapping back to the source.

4. Split logical text into bounded chunks with enough context for classification.

5. Run deterministic detectors and Kev classification.

6. Locate contextual entities, validate their spans, deduplicate overlapping chunks, and resolve detector conflicts.

7. Generate replacements and apply edits through the format and encoding adapters.

8. Parse the result again, verify structural invariants, and return output with a processing report.

The model proposes classifications and spans. Python validates locations and performs all edits; the model must not rewrite complete documents.

## Kev classification and localization experiment

The required inference target is **Kev**, from [jaredpalmer/kev](https://github.com/jaredpalmer/kev). The repository documents Jev-compatible TypeSafe System One serving at `POST /v1/systemone`, with `noul` (yes/no), `choice`, and `score` questions over shared input. Use a Python adapter and local endpoint.

Pin the Kev 1.0 release: repository tag `kev-1.0` (commit `6b719c3c3f367295f6ef336f4f751cf5ff970abc`) and the matching Hugging Face weight revision, for example `jaredpalmer/kev-4b@v1.0` (revision `139fdd94`). Pin serving dependencies through the repository's lock file. Kev's serving runtime requires Python 3.12 or 3.13. Run only the local `kev.serve` server; Kev's hosted deployment options (such as Modal endpoints) are not permitted. Do not enable `KEV_TRUNCATE_STATES`; an oversized state must fail with the server's 422 response and be reported. The server serves bf16 by default, and its probabilities differ from the fp32 evaluation path; set acceptance thresholds against the precision actually served.

Stage 1 must verify the pinned server and TypeSafe SDK integration, endpoint configuration, request and response schemas, authentication if required, timeouts, and error handling. Define PII presence and candidate-span decision questions. Python owns source offsets; do not assume a free-form entity-extraction endpoint. Confirm model licensing, language coverage, context limits, hardware requirements, and confidence behavior on the PII evaluation corpus.

Start with the workflow described in the brief:

1. Submit a chunk as the request state and ask separate `noul` questions for the presence of person names and postal addresses.

2. If a category is detected, tokenize the chunk in Python while retaining exact character offsets.

3. Submit token or contiguous token-window candidates to Kev with surrounding context. Put each candidate's text and occurrence location in its question instructions or shared state; keep a Python mapping from question identifier to the candidate's source span. The documented API does not expose question identifiers to the model.

4. Select strongly supported spans, merge adjacent tokens belonging to one entity, and target those spans for replacement.

Include multi-token windows: testing isolated tokens alone may miss full names and addresses or lose essential context. An unresolved positive chunk remains unresolved; a negative result on individual tokens must not silently clear it.

Compare the two-stage presence-then-localization workflow with directly scoring Python-generated candidate spans in a bounded request. Use independent yes/no questions for candidates when multiple entities can coexist; use choice questions only where alternatives are mutually exclusive. Python resolves accepted candidates to exact original offsets and distinguishes repeated occurrences. Direct free-form span generation is outside the documented decision API and is not a baseline requirement.

Use configurable acceptance thresholds on the appropriate returned decision probabilities. Verify the meaning of each response field for the pinned API; do not equate a choice confidence field with the selected class probability. Evaluate calibration and false-negative behavior on held-out PII data by language and category before choosing thresholds.

Bound candidate generation, calls, and retries per chunk. Cap candidate window length in tokens (configurable; start at the longest expected name or address line, for example 8 tokens) and cap decision questions per chunk. A chunk of n tokens with windows up to length w yields roughly n × w candidates, so these caps dominate throughput. Kev caches the state across questions in one request, so put all of a chunk's candidate questions in as few requests as the server's token budget allows. Reaching any limit must produce an unresolved result rather than an unbounded loop or a silently skipped candidate.

Evaluate pass count, precision, recall, exact span accuracy, latency, and memory use. Choose the simplest workflow that meets agreed quality targets; no fixed pass count is assumed in advance.

## Chunking and source locations

| Format | Initial chunking approach |
| - | - |
| Plain text | Paragraphs or lines, split into bounded overlapping windows when needed. |
| JSON | String values with object paths and nearby field context. Split oversized values without losing source mapping. |
| YAML | Scalar values with mapping or sequence context, including multiline scalars. |
| SQL | Parsed literal values with statement and column context where available. |

Chunk size and overlap must be configurable and compatible with Kev's context limit and local inference runtime. Default to about 384 tokens per chunk: Kev-0.8B, 4B, and 9B were trained mostly on states of at most 384 tokens, and their validated context is 8,192 tokens. Larger chunks require measured evidence that quality holds. Preserve enough neighboring text to recognize entities crossing chunk boundaries. Deduplicate findings by source span and category.

Define spans as zero-based, half-open Python string character offsets, not byte offsets. Internally retain both decoded-region offsets and mappings to original source ranges. A finding must identify its region or structural path and original source location.

Scan keys, identifiers, and comments for potentially uncovered PII. Automatic replacement in those regions requires an explicit format-specific policy because renaming them can alter semantics. Report unsupported regions rather than silently claiming the entire file was anonymized.

## Format and encoding preservation

Use syntax-aware parsing and source edits where practical. Parsing and serializing an entire document is acceptable only when the selected mode explicitly permits formatting normalization.

For JSON, preserve value types and structure and correctly escape replacement strings. For YAML, preserve scalar semantics, indentation, quoting, and supported anchors or aliases; reject unsupported constructs. For SQL, replace supported literals with dialect-correct escaping and preserve statement structure. Do not execute input SQL. Parseability is required; database constraints such as column lengths and uniqueness require separately supplied schema constraints.

HTML entity handling is required even when the surrounding file is JSON, YAML, SQL, or plain text. For example, an email stored as `alice&#64;example.com` must be detected in its decoded form and replaced with a synthetic email whose at-sign remains encoded in the same decimal-entity style.

Track encoding layers in order: file character encoding, format escaping, and embedded HTML entities. Decode from the outside inward and encode replacements in reverse order. Preserve named, decimal, or hexadecimal entity conventions where applicable; define and test a deterministic policy for mixed styles.

Do not repeatedly decode arbitrary text until it changes no further. Bound supported layers, preserve untouched source text, and report malformed or unsupported encodings. Additional encodings such as URL encoding or Base64 are extension points, not initial requirements.

## Replacement behavior

Generate category-compatible synthetic values: email for email, IPv4 for IPv4, IPv6 for IPv6, person name for person name, and address for address. Use documented non-routable or example-value policies for network identifiers.

Default to consistent replacements for the same category and exact decoded value within one processing run. Do not infer that similar names identify the same person. Cross-run persistence and cross-field entity linking are optional later features.

Allow a locale hint for synthetic names and addresses. Report unsupported locales instead of implying locale fidelity. Preserve syntactic and configured field constraints, not necessarily original character length.

Maintain an in-memory mapping to reuse replacements and avoid accidental collisions between distinct input values where uniqueness is required. Do not log or persist the mapping by default. Deterministic seeds may be supported for reproducible tests.

Resolve overlapping detections before editing. Prefer validated specific spans over broad uncertain candidates; unresolved conflicts must be reported. Apply final source edits without invalidating remaining offsets.

## Python library and CLI

Proposed public interface:

```python
engine = Anonymizer(classifier=kev_adapter, config=config)

report = engine.detect(text, format="json")
result = engine.anonymize(text, format="json")

result.text
result.findings
result.unresolved
result.status
```

Provide file and stream helpers around the same engine. Separate format adapters, encoding adapters, chunking, detectors, the Kev adapter, span resolution, and replacement providers so each can be tested independently.

A finding includes category, original source span, structural path where applicable, detector, acceptance signal or optional confidence, language hint, and encoding metadata. Raw PII and replacement mappings must be omitted from serialized reports by default.

Command name:

```bash
nonnymizer detect input.json --format json --report findings.json
nonnymizer anonymize input.sql --format sql --sql-dialect DIALECT --output sanitized.sql
cat input.txt | nonnymizer anonymize --format text > sanitized.txt
```

Configuration covers model path and runtime, format, SQL dialect, language or locale hints, chunk limits, acceptance thresholds, call budget, and replacement policy. Machine-readable reports must be separate from transformed stdout; diagnostics go to stderr.

Proposed exit codes: 0 for completed processing, 1 for invalid input or processing failure, and 2 for unresolved findings or incomplete coverage. Detect mode does not fail merely because PII was found.

Default anonymization is strict: validate the complete result before emitting transformed output. Failures or unresolved findings produce no final output unless the caller explicitly opts into partial output. Write files atomically after validation and leave source files unchanged by default.

## Validation and acceptance

Create a labeled synthetic test corpus with positive and negative examples, exact entity spans, multiple languages, mixed-language strings, and difficult boundaries. Keep development and evaluation examples separate.

Required cases include:

- Emails, IPv4, and IPv6, including invalid lookalikes.

- Multi-token names and addresses, repeated values, ambiguous ordinary words, and non-Latin scripts.

- Entities crossing chunk boundaries and duplicate detections from overlapping chunks.

- HTML named, decimal, and hexadecimal entities, mixed encoded and unencoded text, and escaped entities inside structured strings.

- Quotes, apostrophes, backslashes, YAML multiline values, SQL dialect escapes, and malformed input.

- Ambiguous model output, invalid offsets, conflicting spans, runtime failure, and exhausted call budgets.

Acceptance requires exact expected replacement spans on deterministic fixtures, correct category-compatible replacements, preserved repeated-value mappings, and parseable structured output with unchanged structure and unrelated content. Required encoding fixtures must retain their encoding conventions.

Measure contextual precision, recall, and span accuracy separately by category and language. Set numerical quality and performance gates after the Kev feasibility baseline and before claiming supported language coverage. Passing fixtures does not establish that all unseen PII will be detected.

Verify that source content is not sent to external inference services or exposed through default logs and reports.

## Local hardware throughput benchmark

The benchmark must answer: **How much source text can this machine classify and anonymize per second, at an acceptable detection quality?** Run it on the user's actual target hardware. Hardware details and required workload volume remain to be supplied or collected at execution time; no throughput estimate is assumed in this specification.

Record CPU model and core count, RAM, GPU and VRAM or unified memory, OS, power mode, acceleration backend, and runtime versions. Pin the Kev model artifact and quantization, Jev API version, Python adapter version, serving runtime, context size, prompts, sampling settings, and benchmark corpus version.

### Measurement layers

Measure the same classification workload at three layers where the integration permits:

- Direct local model requests, to establish inference cost.

- Requests through the Python Jev API adapter to Kev, to quantify client, transport, and response-validation overhead.

- Complete library and CLI processing, including parsing, decoding, chunking, every classification and localization call, replacement, validation, and output writing.

A direct-runtime measurement is a comparison baseline. The required integration uses Kev's Jev-compatible local API through the Python adapter. Clearly label unavailable measurement layers and instrument available stage timings.

### Workload and configuration matrix

Include PII-free, sparse-PII, and dense-PII inputs; short and long values; supported languages and mixed-language input; plain text and implemented structured formats; encoded text; and unique versus repeated entities. Use representative labeled synthetic fixtures and report results separately by workload.

Compare presence screening followed by token-window localization with direct candidate-span scoring. Vary questions per request, packed versus separate questions, chunk size, overlap, concurrency, and batching where supported. Compare hardware-compatible Kev checkpoints or quantizations while holding the corpus and quality evaluation constant. Include a deterministic-detector-only baseline, clearly labeled as lacking contextual PII coverage.

Measure cold model loading separately from warmed inference. Run at least three measured repetitions per selected configuration and a sustained run of at least ten minutes for finalists. Record cache behavior and distinguish uncached processing from cache-assisted results. Include queueing, retries, timeouts, memory failures, and thermal or memory-pressure degradation.

### Required metrics

| Metric | Definition |
| - | - |
| Source throughput | Unique original input bytes successfully processed divided by total wall-clock seconds; report MiB/s and projected GiB/hour. Do not count overlap, repeated prompts, or retries as additional source input. |
| Record throughput | Successfully completed records or documents per second, with record definition and size distribution. |
| Latency | End-to-end p50 and p95 per record or document, including queueing; report cold-start latency separately. |
| Model work | Requests and decision questions per source chunk and completed record; questions per request and per second; retries; input tokens where available. Report API output-token accounting separately from measured inference work, and do not use it as a proxy for source throughput. |
| Resources | Peak RAM and VRAM or unified memory usage; CPU/GPU utilization where available. |
| Quality and reliability | Entity precision, recall, exact-span accuracy, unresolved fraction, failure rate, and format-validation success, by language and PII category. |

Report attempted volume, successfully completed volume, partial results, and failures separately. Never inflate throughput by skipping unresolved records, omitting localization calls, or relaxing quality thresholds without disclosure.

### Deliverables and decision gate

Provide a repeatable benchmark command or script, configuration and environment manifest, machine-readable raw results, and a comparison table of quality versus throughput and memory use. Include a proposed CLI entry point such as `nonnymizer benchmark --config benchmark.yaml --report benchmark.json`.

Select the fastest stable configuration that meets agreed quality requirements, and record the resulting model, runtime, chunk size, overlap, concurrency, and call budget. Establish numerical quality gates before selecting the winner; report when no candidate meets them.

Use measured sustained source throughput to estimate completion time for a stated file or dataset size, with variability and cold-start overhead. Repeat full pipeline benchmarks as JSON, YAML, and SQL adapters become available and retain the selected baseline for detecting performance regressions.

## Delivery stages and open decisions

**Stage 1 — Kev integration feasibility.** Validate the local System One endpoint and Python adapter, pin Kev 1.0 (repository tag, weight revision, and serving runtime), and build a labeled multilingual corpus. Multilingual quality is a go/no-go gate: Kev documents no multilingual or PII/entity training, so measure presence and localization quality per language, including non-Latin scripts and mixed-language input. If a language misses the agreed gate, fine-tune from the pinned checkpoint (`--init_from`) on labeled PII data for that language, or drop it from the supported list. Implement presence screening plus token-window localization and compare it with direct candidate-span scoring. Deliver an executable prototype and a quality baseline.

**Stage 2 — Local hardware benchmarking.** Run the repeatable benchmark described above on the user's target machine. Quantify sustainable throughput and quality for the candidate configurations before committing to model, chunking, and concurrency defaults. Deliver raw results, a reproducible configuration, capacity estimates, and the selected operating point. Repeat end-to-end measurements after format adapters are complete.

**Stage 3 — Core library and CLI.** Implement shared detection and replacement APIs, plain text processing, email and IP detectors, bounded chunking, consistent replacements, and explicit unresolved results.

**Stage 4 — Format and encoding adapters.** Add JSON, YAML, and selected SQL dialect support, HTML entity handling, source mappings, escaping, and output validation. Validate each adapter before advertising support.

**Stage 5 — Multilingual qualification.** Expand the corpus, finalize language coverage and quality gates, and document limitations and performance.

Decisions to resolve through feasibility and benchmarking: Kev 1.0 model size (0.8B, 4B, 9B, or 27B) and serving backend; adapter configuration; target hardware profile; supported languages and locales; SQL dialects and constructs; chunk and overlap defaults; acceptance thresholds; model call limits; concurrency; and quality and throughput targets.

The immediate starting point is a small Python prototype that classifies a text chunk with Kev, tokenizes positive chunks, asks Kev to identify likely name or address spans, and replaces validated spans with synthetic equivalents.


