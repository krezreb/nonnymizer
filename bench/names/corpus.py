"""Labelled name corpus for the bench: documents with gold byte spans of person names. Deterministic for a seed.

Each document: {"id", "text", "gold": [[start, end], ...] (UTF-8 byte offsets), "source", "context", "case"}.

source    census       first and last name sampled from the lexicon's own Census lists (flatters the lexicon)
          intl         hand-written international names, mostly not in the Census lists
          first_only   a first name alone: a known blind spot of the pair lexicon
          negative     no name; dictionary pairs, product terms, identifiers that look like names
          veil         Veil corpus cases with a person_name redaction (real-world shaped)
context   gibberish, log, prose, signature, kv, json, dense (a ~1500-character log window with one name)
case      lower, title, upper
"""

import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

INTL = [
    "Oluwaseun Adeyemi", "Siobhán Ní Bhriain", "Nguyen Thi Hoa", "Wojciech Kowalczyk", "Aarav Venkataraman",
    "Mehmet Yılmaz", "Ngozi Okonkwo", "Søren Kierkegaard", "Björn Lindqvist", "Giulia Bianchi", "Matteo Ferraro",
    "Zoltán Horváth", "Katarzyna Nowak", "Dmitri Volkov", "Anastasia Petrova", "Hiroshi Tanaka", "Yuki Watanabe",
    "Min-jun Park", "Seo-yeon Kim", "Wei Zhang", "Xiu Ying Chen", "Priya Raghunathan", "Rohan Deshpande",
    "Fatima Al-Zahra", "Youssef Benali", "Amira Haddad", "Thandiwe Mokoena", "Kwame Mensah", "Abebe Bekele",
    "Léa Fontaine", "Théo Garnier", "Margaux Lefèvre", "Jürgen Hoffmann", "Annika Schäfer", "Lars Øvergaard",
    "Pedro Albuquerque", "Joaquín Echeverría", "Lucía Domínguez", "Camila Restrepo", "Tomás Villalobos",
    "Ivana Novaković", "Miloš Petrović", "Eero Mäkinen", "Aino Virtanen", "Ioana Popescu", "Andrei Ionescu",
    "Kalani Akana", "Tavita Faleolo", "Ayşe Demir", "Arash Tehrani", "Shirin Ghorbani", "Noa Ben-David",
    "Eitan Shapira", "Bao Tran", "Ha-eun Choi", "Ricardo Quaresma", "Brigid Ó Súilleabháin", "Ngaio Te Rangi",
    "Svetlana Kuznetsova", "Mateusz Wiśniewski",
]

NEGATIVE = [
    "grant access", "will power", "mark down", "rose garden", "brown fox", "page miller index", "Apache Spark",
    "Jenkins Pipeline", "Goal Conversion", "Heatmap Session", "Tag Manager", "Custom Dimension", "Media Analytics",
    "Form Analytics", "Funnel Report", "Cohort Table", "Ecommerce Order", "Tracking Code", "Site Search",
    "Content Tracking", "Crash Analytics", "Session Recording", "carpenter ant", "baker street", "summer rain",
    "april showers", "the young lions", "virginia creeper", "chase bank", "wells fargo", "johnson controls",
    "warren buffett effect", "golden gate", "abbey road", "frank discussion", "bill payment", "sterling silver",
    "drew attention", "faith based", "hunter green", "major release", "ray tracing", "dale earnhardt",
    "user_4821", "svc-backup-02", "qsdf qsdf", "lkjhg poiuy", "zxcv mnbv",
]

TEMPLATES = {
    "gibberish": "qsdf qsdf {x} sdlksdfg ",
    "log": "2026-11-23 10:42:17 INFO [auth] user {x} logged in from 203.0.113.42 session=8f2c1a\n",
    "prose": "Hi support, my colleague {x} cannot open the dashboard since yesterday, can you check?\n",
    "signature": "Thanks for your help,\n{x}\nHead of Marketing, Example Corp\n",
    "kv": "ts=1795537331 action=export customer_name={x}; plan=business region=eu\n",
    "json": '{{"event": "invite", "owner": "{x}", "site_id": 12, "role": "admin"}}\n',
}
DENSE_LINES = [
    "2026-11-23 10:{m:02d}:{s:02d} INFO [core] archiving finished for site {n} in {t} ms\n",
    "2026-11-23 10:{m:02d}:{s:02d} DEBUG [db] query took {t} ms rows={n}\n",
    "2026-11-23 10:{m:02d}:{s:02d} WARN [http] slow request GET /index.php?module=API&idSite={n} {t} ms\n",
    "2026-11-23 10:{m:02d}:{s:02d} INFO [queue] processed {n} requests from 198.51.100.{n} in {t} ms\n",
]


def _case(name, case):
    return name.lower() if case == "lower" else name.upper() if case == "upper" else name.title()


def _doc(i, text, spans, source, context, case):
    gold = [[len(text[:s].encode()), len(text[:e].encode())] for s, e in spans]
    return {"id": f"{source}-{context}-{i}", "text": text, "gold": gold, "source": source, "context": context, "case": case}


def _place(r, context, x):
    if context != "dense":
        tpl = TEMPLATES[context]
        pre = tpl[:tpl.index("{x}")].replace("{{", "{").replace("}}", "}")
        post = tpl[tpl.index("{x}") + 3:].replace("{{", "{").replace("}}", "}")
        return pre + x + post, len(pre)
    lines = [r.choice(DENSE_LINES).format(m=r.randrange(60), s=r.randrange(60), n=r.randrange(1, 250), t=r.randrange(5, 900))
             for _ in range(19)]
    k = r.randrange(len(lines))
    text = "".join(lines[:k]) + f"2026-11-23 10:42:17 INFO [auth] user {x} logged in from 203.0.113.42\n"
    start = len(text) - len(f"{x} logged in from 203.0.113.42\n")
    return text + "".join(lines[k:]), start


def veil_docs():
    docs = []
    for f in sorted((ROOT / "tests" / "data" / "veil").glob("*.json")):
        for c in json.loads(f.read_text())["cases"]:
            vals = [x["value"] for x in c["redact"] if x["category"] == "person_name"]
            if not vals:
                continue
            spans = []
            for v in vals:
                i = c["input"].find(v)
                while i >= 0:
                    spans.append((i, i + len(v)))
                    i = c["input"].find(v, i + 1)
            docs.append(_doc(len(docs), c["input"], sorted(set(spans)), "veil", "veil", "as-is"))
    return docs


def build(first, last, n=400, seed=42):
    """first, last: the lexicon's lowercase first-name and surname lists (census names are sampled from them)."""
    r = random.Random(seed)
    contexts = list(TEMPLATES) + ["dense"]
    docs = []
    for i in range(n):
        source = r.choices(["census", "intl", "first_only"], [5, 3, 1])[0]
        context, case = r.choice(contexts), r.choice(["lower", "title", "upper"])
        if source == "census":
            mid = f" {r.choice('abcdefghjklmnprstw')}." if r.random() < 0.15 else ""
            name = f"{r.choice(first)}{mid} {r.choice(last)}"
        elif source == "intl":
            name = r.choice(INTL)
        else:
            name = r.choice(first)
        x = _case(name, case)
        text, start = _place(r, context, x)
        docs.append(_doc(i, text, [(start, start + len(x))], source, context, case))
    for i, neg in enumerate(NEGATIVE):
        context, case = r.choice(contexts), r.choice(["lower", "title"])
        text, _ = _place(r, context, _case(neg, case) if case == "lower" else neg)
        docs.append(_doc(i, text, [], "negative", context, case))
    return docs + veil_docs()
