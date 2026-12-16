"""Analyzer ablation for the advanced setup: one change to the cveText chain at a time.

Needs a running Solr (port 8983). Creates one collection per variant, indexes the
collection, runs the four queries and evaluates against qrels_template.csv.
    venv/bin/python analyzer_ablation.py [--container NAME]
"""
import argparse
import copy
import json
import subprocess
import urllib.request

from evaluate import load_qrels, metrics
from generate_qrels import QUERIES, SETUPS, get_solr_doc_ids

SOLR = "http://localhost:8983/solr"
STOP, STEM = "solr.StopFilterFactory", "solr.KStemFilterFactory"
VARIANTS = {
    "current": lambda f: f,
    "no_stemming": lambda f: [x for x in f if x["class"] != STEM],
    "porter": lambda f: [{"class": "solr.PorterStemFilterFactory"} if x["class"] == STEM else x for x in f],
    "english_stopwords": lambda f: [dict(x, words="lang/stopwords_en.txt") if x["class"] == STOP else x for x in f],
    "no_possessive": lambda f: [x for x in f if x["class"] != "solr.EnglishPossessiveFilterFactory"],
    "no_ascii_folding": lambda f: [x for x in f if x["class"] != "solr.ASCIIFoldingFilterFactory"],
}


def post(url, payload):
    request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(request).read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--container", default="my-solr")
    args = ap.parse_args()

    qrels = load_qrels()
    relevant = {q: {d for d, r in qrels[q].items() if r} for q in qrels}
    schema = json.load(open("schema_advanced.json", encoding="utf-8"))
    docs = open("final_cves.json", "rb").read()

    print(f"{'variant':<20}{'P@10':>6}{'MAP':>6}{'unjudged@10':>13}")
    for name, change in VARIANTS.items():
        variant = copy.deepcopy(schema)
        for field_type in variant["add-field-type"]:
            for analyzer in ("indexAnalyzer", "queryAnalyzer"):
                field_type[analyzer]["filters"] = change(field_type[analyzer]["filters"])
        core = f"ablation_{name}"
        subprocess.run(["docker", "exec", args.container, "solr", "create", "-c", core], check=True, capture_output=True)
        post(f"{SOLR}/{core}/schema", json.dumps(variant).encode())
        post(f"{SOLR}/{core}/update/json/docs?commit=true", docs)
        run = {q: get_solr_doc_ids(f"{SOLR}/{core}/select", t, SETUPS["advanced"]) for q, t in QUERIES.items()}
        res = [metrics(run[q], relevant[q]) for q in run]
        unjudged = sum(d not in qrels[q] for q in run for d in run[q][:10])
        print(f"{name:<20}{sum(r['p10'] for r in res) / 4:>6.2f}{sum(r['ap'] for r in res) / 4:>6.2f}{unjudged:>13}")


if __name__ == "__main__":
    main()
