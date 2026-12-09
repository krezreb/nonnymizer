"""Person names from a spaCy named entity recognition (NER) model; an optional extra: pipx inject nonnymizer spacy.

The engine runs the model on every decoded layer (mapping keys excepted) and reports PERSON entities as
person_name findings with pattern "ner". Measured on bench/names (Census, international, structured and encoded
names): en_core_web_md with case "lower" for speed, en_core_web_trf with case "title" for accuracy.
"""

CASES = ("none", "lower", "title")
_KEEP = {"tok2vec", "transformer", "ner"}


def _strip(ent):
    """An entity's span without surrounding whitespace: spaCy can tag a final newline token as part of a name."""
    t = ent.text
    s = ent.start_char + len(t) - len(t.lstrip())
    return s, s + len(t.strip())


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


class SpacyNER:
    def __init__(self, model, case="none", batch_size=64):
        try:
            import spacy
        except ImportError:
            raise ValueError("--ner needs spaCy: pipx inject nonnymizer spacy (or make install_python_ner)") from None
        try:
            self.nlp = spacy.load(model)
        except OSError:
            raise ValueError(f"spaCy model {model!r} is not installed; see make install_python_ner") from None
        self.nlp.select_pipes(enable=[p for p in self.nlp.pipe_names if p in _KEEP])
        self.case, self.batch_size = case, batch_size

    def find(self, texts):
        """Character spans of person names, one list per text."""
        docs = self.nlp.pipe((normalize(t, self.case) for t in texts), batch_size=self.batch_size)
        return [[_strip(e) for e in d.ents if e.label_ == "PERSON" and any(c.isalpha() for c in e.text)]
                for d in docs]
