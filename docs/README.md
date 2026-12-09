# How nonny works

Four short animations of what `nonny` does with a file. Each one loops. With reduced motion turned on in your system settings, each shows its last step as a still image. The examples are real `nonny` output, except the NER model's spans, which depend on the model.

- [Traversing nested formats](#traversing-nested-formats)
- [Finding known patterns](#finding-known-patterns)
- [Routing other PII to NER](#routing-other-pii-to-ner)
- [Operating modes: mask and reverse](#operating-modes-mask-and-reverse)

## Traversing nested formats

![A YAML file holds a Base64 block that holds JSON. nonny decodes each layer down to the JSON strings, finds an email and an IP address there, replaces them, and re-encodes every layer back out.](nested-formats.svg)

nonny reads the input as a tree of nodes. Level 0 is the input parsed by its format (`--format`). Each region that a codec detector finds and decodes (a YAML or JSON string, Base64, URL encoding, HTML entities, a SQL literal) becomes a child node one level deeper, up to `--max-depth` (default 4). A region is decoded only if it round-trips: encoding the decoded value gives back the same bytes.

Patterns run on the text of every node. Mask replaces a value in its innermost node, then re-encodes each edited layer outward. Nodes without an edit keep their original bytes, so a false-positive decode cannot change the output.

The report gives the path: `yaml_scalar /data/config › base64 › json_string /contact`, level 3. See [Codec catalog and nested encodings](../SPECS.md#codec-catalog-and-nested-encodings).

## Finding known patterns

![The pattern catalog lists regexes with validators. On a three-line log, the ipv4 validator rejects a browser version, the allowlist keeps 127.0.0.1, the Luhn check rejects one of two card numbers, and a field pattern finds only the value of first_name.](patterns.svg)

The catalog (`nonnymizer/patterns.json`) is a list of regular expressions in the syntax that RE2 and Rust's `regex` crate share, so matching runs in linear time and both implementations agree. A match is a finding only if:

1. the regex matches (a candidate),
2. the category's validator accepts the value and its boundaries (`ipv4`, `luhn`, `iban`, `date`, ...),
3. the allowlist does not keep it (loopback and link-local addresses by default).

A pattern with a `(?P<pii>...)` group uses the text around the value as context, such as a field name, and only the group is the finding. Every pattern carries `match` and `no_match` examples that `nonny check` runs. See [Pattern catalog and allowlist](../README.md#pattern-catalog-and-allowlist).

## Routing other PII to NER

![The catalog finds a first name in a named field and an email address. A local spaCy model tags person names in free text. Catalog matches win where the two overlap.](ner-routing.svg)

A bare name such as `brent lovelace` has no structure a regex can rely on. With `--ner MODEL`, a local spaCy model also reads every decoded node, except mapping keys, and its PERSON entities become `person_name` findings with pattern `ner`. Nothing leaves the machine.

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

Each animation is one hand-written SVG file with CSS keyframes and no script, so GitHub renders it as an image. Steps are timed in percent of the loop (24 seconds, except the mask lane in `modes.svg`, which uses 12). Captions share one keyframe and use a negative `animation-delay` to pick their step. Open a file in a browser to preview it.
