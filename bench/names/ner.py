"""Named entity recognition bench for person names: spaCy models on the labelled name corpus (corpus.py).

    pip install spacy && python -m spacy download en_core_web_sm      # and _md, _lg, _trf
    python bench/names/ner.py [--models en_core_web_sm,en_core_web_md,en_core_web_lg,en_core_web_trf] [--limit N]
                              [--case none,lower,title] [--lexicon [--words /usr/share/dict/words]] [--layers]

--case normalizes the text before NER, one run per mode: none (as written), lower (all lowercase), title (the first
letter of every word uppercase, the rest lowercase). The models are trained on cased text, so this measures how much
casing drives their decisions. Spans map back to the original text: characters whose case change would alter their
length are left as they are.

--lexicon adds the name lexicon (make_lexicon.py patterns, matched with RE2 as the product would) on its own, and
combined with every model run: the union of both, where a lexicon span replaces the NER spans it overlaps (the
lexicon span is the bare first and last name). Combined time is NER time plus lexicon time. Needs google-re2.

--layers decodes each document with nonny's encoding tree (nonnymizer.layers: JSON strings, url, base64, HTML, up
to 4 levels, as the engine does on text input) and runs NER and the lexicon on every layer. Spans map back to the
raw document the way nonny reports a finding's source (a base64 layer maps to the whole base64 run); where spans
from different layers overlap, the deepest layer's span is kept. Mapping keys (JSON, YAML) are not scanned: nonny
never replaces them, and NER on a bare key ("id", "lang") guesses. Tree building time is added to every run.

PERSON entities with no letter (a bare number) are dropped in every mode.

Each model runs only the components NER needs (tok2vec or transformer, ner); PERSON entities are the predictions.
Scores: exact (the predicted byte span equals the gold span) and overlap (any overlap counts, so "Mr Bradley"
for gold "Bradley" counts). Results go to --out as JSON (spans and counts, no document text) and a Markdown
summary on stdout, followed by what each model found in the example sentences.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]  # corpus, make_lexicon; nonnymizer (--layers)

import corpus  # noqa: E402
import make_lexicon  # noqa: E402

# (text, names that must be found); hand-written cases with the gold value as it appears in the text
EXAMPLES = [
    ("Hello Mr Bradley, how was your day", ["Bradley"]),
    ("This message was brought to you by our marketing dept, special thanks to Pete Wilson", ["Pete Wilson"]),
    ('{"name": "Martha Manley", "favorite_animal": "dogs"}', ["Martha Manley"]),
    ("qsdf qsdf brent lovelace sdlksdfg ", ["brent lovelace"]),
]
KEEP = {"tok2vec", "transformer", "ner"}


def example_docs():
    docs = []
    for i, (text, names) in enumerate(EXAMPLES):
        spans = [(text.index(n), text.index(n) + len(n)) for n in names]
        gold = [[len(text[:s].encode()), len(text[:e].encode())] for s, e in spans]
        docs.append({"id": f"example-{i}", "text": text, "gold": gold, "source": "example", "context": "example", "case": "as-is"})
    return docs


def _same_len(c, mapped):
    return mapped if len(mapped) == 1 else c


def normalize(text, case):
    """Change case without changing any character offset."""
    if case == "lower":
        return "".join(_same_len(c, c.lower()) for c in text)
    if case == "title":
        out, prev = [], ""
        for c in text:
            out.append(_same_len(c, c.lower() if prev.isalnum() or (prev and prev in "'’") else c.upper()))
            prev = c
        return "".join(out)
    return text


def layer_nodes(docs, layers):
    """Per document, the texts to scan: the document alone, or every decoded layer of nonny's encoding tree."""
    from nonnymizer.layers import Node, build

    if not layers:
        return [[Node(d["text"], "text")] for d in docs]
    return [[n for n in build(d["text"], "text", 4, 8 * max(len(d["text"]), 65536))[0].walk() if not n.key] for d in docs]


def to_doc(docs, nodes, spans):
    """Character spans per node -> UTF-8 byte spans of the raw document; deeper layers win overlaps."""
    from nonnymizer.engine import _src

    out = []
    for d, ns, ss in zip(docs, nodes, spans):
        kept = []
        for n, sp in sorted(zip(ns, ss), key=lambda x: -x[0].level):
            for x in sp:
                x = _src(n, *x)
                if not any(_ov(x, k) for k in kept):
                    kept.append(x)
        t = d["text"]
        out.append(sorted((len(t[:a].encode()), len(t[:b].encode())) for a, b in kept))
    return out


def _ov(a, b):
    return a[0] < b[1] and b[0] < a[1]


def score(docs, preds):
    n_pred = n_gold = exact = pred_ov = gold_ov = 0
    for d, p in zip(docs, preds):
        g, p = {tuple(x) for x in d["gold"]}, set(p)
        n_pred, n_gold, exact = n_pred + len(p), n_gold + len(g), exact + len(g & p)
        pred_ov += sum(any(_ov(x, y) for y in g) for x in p)
        gold_ov += sum(any(_ov(y, x) for x in p) for y in g)

    def ratio(a, b):
        return a / b if b else 0.0

    def f1(p, r):
        return 2 * p * r / (p + r) if p + r else 0.0

    pe, re_, po, ro = ratio(exact, n_pred), ratio(exact, n_gold), ratio(pred_ov, n_pred), ratio(gold_ov, n_gold)
    return {"gold": n_gold, "predicted": n_pred, "precision": pe, "recall": re_, "f1": f1(pe, re_),
            "precision_overlap": po, "recall_overlap": ro, "f1_overlap": f1(po, ro)}


def slices(docs, preds):
    out = {}
    for key in ("source", "case", "context"):
        for v in sorted({d[key] for d in docs}):
            idx = [i for i, d in enumerate(docs) if d[key] == v]
            s = score([docs[i] for i in idx], [preds[i] for i in idx])
            s["docs"], s["docs_with_predictions"] = len(idx), sum(1 for i in idx if preds[i])
            out[f"{key}:{v}"] = s
    return out


def run_model(nlp, case, nodes, batch_size):
    """PERSON character spans per document and node, and the seconds NER took."""
    texts = [normalize(n.text, case) for ns in nodes for n in ns]
    with nlp.select_pipes(enable=[p for p in nlp.pipe_names if p in KEEP]):
        t = time.perf_counter()
        flat = iter([[(e.start_char, e.end_char) for e in doc.ents if e.label_ == "PERSON" and any(c.isalpha() for c in e.text)]
                     for doc in nlp.pipe(texts, batch_size=batch_size)])
        dt = time.perf_counter() - t
    return [[next(flat) for _ in ns] for ns in nodes], dt


def lexicon(cache, n_surnames, words):
    """Name lexicon matcher: text -> character spans, with the make_lexicon.py patterns and RE2 (as in the product)."""
    import re2

    opts = re2.Options()
    opts.max_mem = 256 << 20  # word-list patterns overflow RE2's default 8 MiB DFA budget
    rxs = [re2.compile(p["regex"], opts) for p in make_lexicon.build(cache, n_surnames, words)[0]["patterns"]]

    def find(text):
        return sorted({m.span(1) for rx in rxs for m in rx.finditer(text)})
    return find


def combine(lex, ner):
    """Union; a lexicon span replaces the NER spans it overlaps."""
    return sorted(set(lex) | {n for n in ner if not any(_ov(n, x) for x in lex)})


def result(label, case, docs, preds, seconds, load_s):
    chars = sum(len(d["text"]) for d in docs)
    return {"model": label, "case": case, "load_s": load_s, "seconds": seconds, "docs_per_s": len(docs) / seconds,
            "chars_per_s": chars / seconds, **score(docs, preds), "slices": slices(docs, preds),
            "predictions": {d["id"]: p for d, p in zip(docs, preds)}}


def report(results, docs):
    rows = ["| model | P | R | F1 | P overlap | R overlap | F1 overlap | docs/s | KB/s | load s |",
            "| - | - | - | - | - | - | - | - | - | - |"]
    for r in results:
        rows.append(f"| {r['model']} | {r['precision']:.2f} | {r['recall']:.2f} | {r['f1']:.2f} | {r['precision_overlap']:.2f} | "
                    f"{r['recall_overlap']:.2f} | {r['f1_overlap']:.2f} | {r['docs_per_s']:.0f} | {r['chars_per_s'] / 1000:.0f} | "
                    f"{r['load_s']:.1f} |")
    rows += ["", "Recall (overlap) per slice; for source:negative, documents with any prediction (false positives).", "",
             "| slice | docs | " + " | ".join(r["model"] for r in results) + " |", "| - | - |" + " - |" * len(results)]
    for k in results[0]["slices"]:
        cells = [str(r["slices"][k]["docs_with_predictions"]) if k == "source:negative" else f"{r['slices'][k]['recall_overlap']:.2f}"
                 for r in results]
        rows.append(f"| {k} | {results[0]['slices'][k]['docs']} | " + " | ".join(cells) + " |")
    by_id = {d["id"]: d for d in docs}
    rows += ["", "Examples: what each model marked as PERSON.", "",
             "| example | " + " | ".join(r["model"] for r in results) + " |", "| - |" + " - |" * len(results)]
    for i, (text, _) in enumerate(EXAMPLES):
        b = by_id[f"example-{i}"]["text"].encode()
        cells = [", ".join(b[s:e].decode() for s, e in r["predictions"][f"example-{i}"]) or "(none)" for r in results]
        rows.append(f"| `{text}` | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", default="en_core_web_sm,en_core_web_md,en_core_web_lg,en_core_web_trf")
    ap.add_argument("--cache", default=os.environ.get("NAMES_CACHE", str(HERE / ".cache")), help="Census list cache (make_lexicon.py)")
    ap.add_argument("--surnames", type=int, default=50000)
    ap.add_argument("--docs", type=int, default=400, help="generated documents (plus negatives, Veil cases and examples)")
    ap.add_argument("--formats", type=int, default=200, help="structured and encoded documents (corpus.py); 0 for the original corpus")
    ap.add_argument("--limit", type=int, help="run on a deterministic sample of this many corpus documents (examples always run)")
    ap.add_argument("--case", default="none", help="comma-separated: none, lower, title (one run per model and mode)")
    ap.add_argument("--lexicon", action="store_true", help="also run the name lexicon, alone and combined with each model")
    ap.add_argument("--words", default="/usr/share/dict/words", help="dictionary word list for the lexicon's common-word filter")
    ap.add_argument("--layers", action="store_true", help="scan every decoded layer (nonny's encoding tree), not only the raw text")
    ap.add_argument("--batch-size", type=int, default=64)
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()

    docs = corpus.build(make_lexicon.first_names(a.cache), make_lexicon.surnames(a.cache, a.surnames), a.docs, n_formats=a.formats)
    if a.limit:
        import random
        docs = random.Random(7).sample(docs, min(a.limit, len(docs)))
    docs += example_docs()
    t = time.perf_counter()
    nodes = layer_nodes(docs, a.layers)
    tree_s = time.perf_counter() - t
    results = []
    if a.lexicon:
        t = time.perf_counter()
        find = lexicon(a.cache, a.surnames, a.words)
        lex_load = time.perf_counter() - t
        t = time.perf_counter()
        lex = to_doc(docs, nodes, [[find(n.text) for n in ns] for ns in nodes])
        lex_s = time.perf_counter() - t + tree_s
        results.append(result("lexicon", "none", docs, lex, lex_s, lex_load))
    import spacy

    for m in a.models.split(","):
        t = time.perf_counter()
        nlp = spacy.load(m)
        load_s = time.perf_counter() - t
        for case in a.case.split(","):
            print(f"running {m} case={case}", file=sys.stderr)
            spans, dt = run_model(nlp, case, nodes, a.batch_size)
            preds, dt = to_doc(docs, nodes, spans), dt + tree_s
            label = m if case == "none" else f"{m} ({case})"
            results.append(result(label, case, docs, preds, dt, load_s))
            if a.lexicon:
                results.append(result(f"{label} + lexicon", case, docs, [combine(x, y) for x, y in zip(lex, preds)], dt + lex_s,
                                      load_s + lex_load))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / time.strftime("ner-%Y%m%d-%H%M%S.json")
    counts = {k: sum(1 for d in docs if d["source"] == k) for k in sorted({d["source"] for d in docs})}
    path.write_text(json.dumps({"documents": counts, "cores": os.cpu_count(), "layers": a.layers, "nodes": sum(map(len, nodes)), "spacy": spacy.__version__, "results": results}, indent=1) + "\n")
    print(f"documents: {len(docs)} {counts}; layers: {a.layers} ({sum(map(len, nodes))} texts scanned)\n")
    print(report(results, docs))
    print(f"\nfull results: {path}", file=sys.stderr)


if __name__ == "__main__":
    main()
