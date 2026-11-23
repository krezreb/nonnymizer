# Synthetic Evaluation Gauntlet

`cases.json` is a versioned, synthetic corpus for comparing detector profiles.
It must not be replaced with copied customer, employee, production, or private
company data. Representative shapes discovered later should be recreated with
fictional values.

`matomo-cloud-cases.json` is a curated application profile derived from the
Matomo Cloud static sensitive-shape inventory. It contains 15 high-value cases,
retains the source case and finding IDs for traceability, and remains entirely
fictional. Its embedded `test_data_notice` records that the values are
non-operational test data. They nevertheless use production-shaped names,
credentials, identifiers, and syntax: obvious `FAKE` markers can change model
behavior and therefore make an AI-detector evaluation less representative.

`cmp-001-matomo-codebase-cases.json` is the broader codebase-derived corpus. It
contains 30 complete synthetic emission units selected from code evidence by
log/email likelihood, disclosure consequence, and shape diversity. It covers
logs, exceptions, command output, operational and support email, HTTP
diagnostics, and one structured WAF sample. Keep this corpus separate from the
smaller curated profile so detector changes can be compared against both.

Use the
[codebase-derived realistic corpus prompt](prompts/codebase-realistic-redaction-corpus.md)
to produce a reviewable follow-on corpus from a shape inventory and concrete
code evidence. Generate it at a new path first; do not overwrite the curated
baseline until the cases and their synthetic-data safety have been reviewed.

The [model and profile scorecard](model-profile-scorecard.md) is the maintained
index of detection quality, diagnostic runtime, and evaluation changes. Update
it whenever a full evaluation establishes a new model/profile result or a
targeted run materially changes how an existing result should be interpreted.
Never overwrite historical rows or present a partial run as a full-corpus
comparison.

Each case declares:

- exact values and categories that must be redacted;
- the primary detection responsibility for each value, either explicitly or
  from the category's documented default;
- exact values that must survive unchanged;
- deterministic exact-value or regular-expression allowlists; and
- a short statement of the behavior being evaluated;
- optional exact-size synthetic padding for upper-bound tests;
- optional overlapping batch dimensions; and
- optional JSON or YAML syntax and parsed-shape validation after redaction.

The evaluator treats an unexpected redaction as a failure as well as a missed
redaction. It independently reconstructs output from the source and manifest,
so a manifest cannot claim a redaction that the returned text did not perform.
The primary optimisation metric is **protection recall**: the proportion of
expected sensitive values fully covered by a verified final redaction. A wider
span or different category counts as protected, because disclosure prevention
is the first concern. **Boundary recall** records exact source ranges while
ignoring category, and **exact recall** requires both boundary and category to
agree. Category agreement is reported over boundary matches. This separation
prevents a taxonomy translation from being mistaken for a detection miss while
still exposing classification quality and unnecessarily broad removal.
Unexpected redactions, changes to preserved values, invalid structure, and
runtime errors remain guardrails; recall must not be improved by redacting
indiscriminately.

Every expected redaction is also grouped by its primary detection
responsibility:

- `generic_privacy`: conventional personal information that a general privacy
  detector should understand;
- `generic_secret`: credentials and access-bearing secrets that are not unique
  to one application;
- `domain_structured`: stable application-specific syntax suitable for a
  reviewed deterministic recognizer; and
- `domain_contextual`: information whose sensitivity depends on business or
  application meaning.

If `responsibility` is omitted, personal-information categories default to
`generic_privacy`, credentials and secrets default to `generic_secret`, and
the remaining domain categories default to `domain_contextual`. Corpus authors
should override that default when a stable domain shape makes
`domain_structured` the more accurate expectation.

Reports retain final, deterministic-stage, AI-stage, and named-detector P/B/E
metrics under both `recall_by_category` and `recall_by_responsibility`.
`missed_protection` makes the remaining gaps directly visible. These groupings
identify likely calibration, recognizer, or fine-tuning work; they do not change
whether a case passes and they do not excuse a final disclosure.
Each evaluation runs the real combined gateway and passively records correct
detections at three points: the deterministic stage, the AI detector stage, and the
final merged output. It also records correct detections found by both stages.
Exact, boundary, and protection counts are retained for each stage and each
named detector. Stage counts can overlap and must not be added together. Every
reviewed full-corpus finding must preserve these measurements so changes to
rules, prompts, models, taxonomy mappings, and integration can be distinguished.
The scorecard keeps the latest three runs for each model/corpus combination;
its profile column records which profile set each run used, and its change log
remains append-only.
Declared JSON and YAML inputs also fail if the reduced output no longer parses
or changes container/scalar shape. It continues after individual errors so one
approved invocation produces a complete report rather than stopping at the
first incompatible response.

Run the complete corpus against the configured endpoint:

```shell
VEIL_OPENAI_BASE_URL=http://localhost:12434/engines/v1 \
VEIL_OPENAI_API_KEY=not-needed \
VEIL_MODEL=docker.io/ai/gemma4:e4b-mlx-4bit \
uv run veil-eval --report evaluations/results/gemma4-e4b-mlx-4bit.json
```

Run the Matomo Cloud profile separately:

```shell
VEIL_OPENAI_BASE_URL=http://localhost:12434/engines/v1 \
VEIL_OPENAI_API_KEY=not-needed \
VEIL_MODEL=docker.io/ai/gemma4:e4b-mlx-4bit \
uv run veil-eval \
  --profile profiles/matomo-cloud.yaml \
  --corpus evaluations/matomo-cloud-cases.json \
  --report evaluations/results/gemma4-e4b-mlx-4bit-matomo-cloud-profiled.json
```

The production Presidio architecture evaluates its AI detector independently,
without deterministic candidate hints. Instrumentation observes stage results
without changing input or detections, so deterministic and AI recall remain
separately measurable.

Use `--repetitions N` to measure repeated-run stability. Start with one
repetition: this runner is deliberately serial so the first result measures the
model contract without adding concurrency pressure.

Use repeatable `--case` options for a focused rerun after a finding, for example:

```shell
uv run veil-eval \
  --case mixed-credential-shapes \
  --case batch-comparison-single \
  --case batch-comparison-multiple
```

Local reports label execution as `shared_uncontrolled_host` and timing as
`diagnostic_only`. Latency on a developer workstation can be affected by other
work and must not be treated as comparative performance or production-capacity
evidence. A controlled, resource-isolated harness will be required before
setting performance thresholds.

The upper-bound fixtures generate their repeated safe filler in memory. This
keeps the committed corpus reviewable while making the materialized input size
exact. The multi-batch cases use overlap so values near a boundary are visible
in full to at least one request. Detection results are translated back to global
offsets, deduplicated, and rendered once against the original document.

Invalid model JSON, schema violations, and quoted values absent from the source
receive one bounded correction request containing validation advice. Truncated,
refused, ambiguous repeated-value, and protected-range-overlapping responses are
also rejected. A second invalid response fails closed. Transport retries remain
the responsibility of the configured API client and are separate from this
semantic correction.

The report includes reduced synthetic output up to 10,000 characters for
diagnosis, but never includes raw model responses or a placeholder-to-source
mapping. Larger outputs record their length and are omitted so stress reports
remain reviewable. Reports are ignored by Git until a reviewed result is
intentionally selected as a repository artifact.

Concise reviewed observations belong in [`findings/`](findings/) rather than
committing raw reports. The first expanded Gemma baseline is recorded in
[`01-gemma4-e4b-mlx-expanded-baseline.md`](findings/01-gemma4-e4b-mlx-expanded-baseline.md).
The first unprofiled result against the Matomo Cloud corpus is recorded in
[`03-gemma4-e4b-mlx-matomo-cloud-baseline.md`](findings/03-gemma4-e4b-mlx-matomo-cloud-baseline.md).
The baseline-plus-context comparison is recorded in
[`04-gemma4-e4b-mlx-matomo-cloud-profiled.md`](findings/04-gemma4-e4b-mlx-matomo-cloud-profiled.md).
The first post-hardening combined run and isolated detector comparison are
recorded in
[`05-gemma4-e4b-mlx-matomo-cloud-hardened-baseline.md`](findings/05-gemma4-e4b-mlx-matomo-cloud-hardened-baseline.md).
The production-path comparison of candidate hints enabled and disabled is
recorded in
[`06-gemma4-e4b-mlx-candidate-hint-comparison.md`](findings/06-gemma4-e4b-mlx-candidate-hint-comparison.md).
The first production-bound Presidio and Privacy Filter result is recorded in
[`07-presidio-privacy-filter-matomo-cloud-baseline.md`](findings/07-presidio-privacy-filter-matomo-cloud-baseline.md).
The realistic-fixture tuning pass and expanded stage measurements are recorded
in
[`08-presidio-privacy-filter-realistic-fixture-tuning.md`](findings/08-presidio-privacy-filter-realistic-fixture-tuning.md).
The first category and detection-responsibility omission scan is recorded in
[`09-privacy-filter-responsibility-omission-scan.md`](findings/09-privacy-filter-responsibility-omission-scan.md).
The first codebase-derived baseline and its protected-range reconciliation are
recorded in
[`10-presidio-privacy-filter-codebase-corpus-baseline.md`](findings/10-presidio-privacy-filter-codebase-corpus-baseline.md)
and
[`11-allowlist-reconciliation-follow-up.md`](findings/11-allowlist-reconciliation-follow-up.md).
The public-hostname policy correction and narrow baseline-rule follow-up are
recorded in
[`12-public-hostname-policy-and-baseline-rules.md`](findings/12-public-hostname-policy-and-baseline-rules.md).
The high-value domain-structured omission pass is recorded in
[`13-domain-structured-omission-slice.md`](findings/13-domain-structured-omission-slice.md).
The scored Presidio context pilot and rejected generic-login recognizer are
recorded in
[`14-presidio-contextual-recognizer-pilot.md`](findings/14-presidio-contextual-recognizer-pilot.md).
