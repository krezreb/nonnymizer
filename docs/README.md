# How nonny works

Short animations of what `nonny` does with a file. Each one loops. With reduced motion turned on in your system settings, each shows its last step as a still image. The examples are real `nonny` output, except the NER model's spans, which depend on the model.

- [Traversing nested formats](#traversing-nested-formats)
- [Finding known patterns](#finding-known-patterns)
- [Routing other PII to NER](#routing-other-pii-to-ner)
- [Operating modes: mask and reverse](#operating-modes-mask-and-reverse)

## Traversing nested formats

nonny reads the input as a tree of nodes. Level 0 is the input parsed by its format (`--format`). Each region that a codec detector finds and decodes (a YAML or JSON string, Base64, URL encoding, HTML entities, a SQL literal or comment) becomes a child node one level deeper, up to `--max-depth` (default 4). A region is decoded only if it round-trips: encoding the decoded value gives back the same bytes.

Patterns run on the text of every node. Mask replaces a value in its innermost node, then re-encodes each edited layer outward. Nodes without an edit keep their original bytes, so a false-positive decode cannot change the output.

Open one format at a time:

<details open>
<summary><b>YAML</b>: a Base64 block that holds JSON</summary>

![A YAML file holds a Base64 block that holds JSON. nonny decodes each layer down to the JSON strings, finds an email and an IP address there, replaces them, and re-encodes every layer back out.](nested-yaml.svg)

`nonny mask config.yaml --format yaml`. The report gives the path of each finding: `yaml_scalar /data/config › base64 › json_string /contact`, level 3. Base64 is re-encoded as a whole block, and the YAML parent puts the indentation back.

</details>

<details>
<summary><b>SQL</b>: JSON in a string literal, and an email in a comment</summary>

![A PostgreSQL dump has a comment with an email and an INSERT whose string literal holds JSON. The comment and the literal are level 1 nodes, the JSON strings level 2. Mask replaces the values and re-quotes the literal.](nested-sql.svg)

`nonny mask dump.sql --format sql --sql-dialect postgres`. String literals and comments are edited in place, with the dialect's quoting and escapes. Quoted identifiers are reported, never edited. The input is read statement by statement, so a dump of any size streams.

</details>

<details>
<summary><b>Logs</b>: a stack trace with a URL-encoded query and a Base64 token</summary>

![A log line holds an IP address, and the stack trace below it a URL-encoded query string. The URL decodes to an email and a Base64 token, the token to JSON with the same email. Each value is replaced where it was found, and the URL keeps its %40 style.](nested-logs.svg)

`nonny mask app.log` (`--format text` is the default). The same email is found at level 1 in the query string and at level 3 inside the token, and gets the same replacement in both. Each re-encoded layer keeps the original's style: `%40` stays `%40`.

</details>

<details>
<summary><b>JSON</b>: escaped JSON inside a string, and an HTML entity</summary>

![A JSON payload string holds escaped JSON whose contact string writes the at sign as an HTML entity. The email is only visible after three decodes. Mask replaces it and writes the at sign as the same entity again.](nested-json.svg)

`nonny mask events.json --format json`. The email address is written `bob&#64;example.org` inside an escaped JSON string, so no pattern can see it until level 3. The replacement goes back out as `user1&#64;example.com`, escaped as `\"…\"`. Keys are reported, not replaced, unless `--mask-keys`.

</details>

See [Codec catalog and nested encodings](../SPECS.md#codec-catalog-and-nested-encodings).

## Finding known patterns

Some classes of PII follow an easily identifiable pattern: an email address, an IP address, a card number with a valid checksum, an IBAN, a value after a field name such as `"first_name":`. nonny finds these with the regular expressions in its pattern catalog.

![The pattern catalog lists regexes with validators. On a three-line log, the ipv4 validator rejects a browser version, the allowlist keeps 127.0.0.1, the Luhn check rejects one of two card numbers, and a field pattern finds only the value of first_name.](patterns.svg)

The catalog (`nonnymizer/patterns.json`) is a list of regular expressions in the syntax that RE2 and Rust's `regex` crate share, so matching runs in linear time and both implementations agree. A match is a finding only if:

1. the regex matches (a candidate),
2. the category's validator accepts the value and its boundaries (`ipv4`, `luhn`, `iban`, `date`, ...),
3. the allowlist does not keep it (loopback and link-local addresses by default).

A pattern with a `(?P<pii>...)` group uses the text around the value as context, such as a field name, and only the group is the finding. Every pattern carries `match` and `no_match` examples that `nonny check` runs. See [Pattern catalog and allowlist](../README.md#pattern-catalog-and-allowlist).

## Routing other PII to NER

Other PII, such as names, doesn't follow a pattern that is easy to find. It gets routed to a named entity recognition (NER) model.

![The catalog finds a first name in a named field and an email address. A local spaCy model tags person names in free text. Catalog matches win where the two overlap.](ner-routing.svg)

A bare name such as `brent lovelace` looks like any two words, so a regex cannot tell it apart. With `--ner MODEL`, a local spaCy model also reads every decoded node, except mapping keys, and its PERSON entities become `person_name` findings with pattern `ner`. Nothing leaves the machine.

| PII | Route |
| - | - |
| Email, IP address, phone number, payment card, IBAN, SSN | Catalog patterns with validators |
| Names and addresses in a named, quoted field | Catalog patterns (`first_name.field`, `postal_address.field`, ...) |
| Person names anywhere else | The NER model |
| Postal addresses anywhere else | Not detected |

When the results merge, catalog matches own their text: an NER span that overlaps one keeps only its part outside, trimmed. An NER span that cuts through an escape or a Base64 block is dropped, not reported as unresolved, so model output never stops mask. See [Routing: patterns and NER](../SPECS.md#routing-patterns-and-ner).

## Operating modes: mask and reverse

![Mask writes the input back with synthetic values, placeholders or hash tokens. Reverse masks your text with hash tokens, runs a command that sees only tokens, and unmasks the command's reply.](modes.svg)

**mask** is the regular mode: one pass on your machine, with no model and no network. `--replace` picks synthetic values (default), placeholders, or hash tokens. The same value always gets the same replacement, across chunks and layers. If a finding cannot be replaced safely, mask stops with exit code 2.

**reverse** is for a command or service you do not trust with PII, such as an LLM client:

```bash
nonny reverse -- llm -m claude 'Summarize this ticket and draft a reply' < ticket.txt
```

It masks the input with hash tokens, runs the command with the masked text on stdin, and puts the original values back into the command's stdout. The keymap stays in memory, or in `--keymap FILE` (mode 0600) to keep tokens stable over several calls. The command does not run unless masking is complete. See [Reverse](../README.md#reverse-send-data-to-a-service-you-do-not-trust-with-pii).

The other modes: `detect` reports findings as JSON Lines without changing the input, `unmask` restores hash tokens from a keymap, and `train` grows the catalog with an S1 model and an LLM.

## Editing the animations

Each animation is one hand-written SVG file with CSS keyframes and no script, so GitHub renders it as an image. Steps are timed in percent of the loop (24 seconds, except the mask lane in `modes.svg`, which uses 12). Captions share one keyframe and use a negative `animation-delay` to pick their step. The four `nested-*.svg` files use the same keyframes and layout, so a new format starts as a copy of one of them. GitHub has no tabs in Markdown, so the formats are `<details>` blocks. Open a file in a browser to preview it.
