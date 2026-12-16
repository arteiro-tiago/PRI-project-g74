import csv
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SOLR_URLS = {
    "simple": "http://localhost:8983/solr/cves_simple/select",
    "advanced": "http://localhost:8983/solr/cves_advanced/select",
    "expanded_q20": "http://localhost:8983/solr/cves_expanded_q20/select",
}
SEMANTIC_URL = "http://localhost:8983/solr/cves_semantic/select"
SEMANTIC_MODEL = "all-MiniLM-L6-v2"
_semantic_model = None
SEMANTIC_MULTI_URL = "http://localhost:8983/solr/cves_semantic_multi/select"
MULTI_TOPK = 150
HYBRID_DEPTH = 100

CSV_FILENAME = "qrels_template.csv"
EXTRA_QRELS = [Path("doc_expansion") / "qrels_template.csv"]
RUNS_DIR = Path("runs")
ROWS_TO_FETCH = 30
EXTRA_RUNS = ["llm_rerank", "qr_cwe", "qr_llm", "qr_combined", "expanded_q5_short", "expanded_q10_short", "expanded_q10"]

QUERIES = {
    "1": "XSS dashboard administration panel",
    "2": "unauthenticated remote code execution framework",
    "3": "privilege escalation Linux kernel",
    "4": "memory corruption buffer overflow denial of service code execution network services protocols"
}

SETUPS = {
    "simple": {
        "defType": "edismax",
        "qf": "description summary affected cve_id",
    },
    "advanced": {
        "defType": "edismax",
        "qf": "cve_id^10 summary^5 description^3 affected^2 text_all^1",
        "pf": "summary^10 description^5",
        "bq": "cvss_severity:CRITICAL^3 cvss_severity:HIGH^1.5",
    },
    # Doc2Query expansion with 20 queries per CVE (see doc_expansion/): the advanced setup
    # plus the generated queries in the "expansion" field.
    "expanded_q20": {
        "defType": "edismax",
        "qf": "cve_id^10 summary^5 description^3 affected^2 expansion^2 text_all^1",
        "pf": "summary^10 description^5",
        "bq": "cvss_severity:CRITICAL^3 cvss_severity:HIGH^1.5",
    },
}

FIELDNAMES = ["query", "iteration", "document id", "relevant"]


def get_solr_doc_ids(solr_endpoint, query_text, setup_params):
    params = {"q": query_text, "rows": ROWS_TO_FETCH, "fl": "cve_id", "wt": "json"}
    params.update(setup_params)

    url = f"{solr_endpoint}?{urllib.parse.urlencode(params)}"

    with urllib.request.urlopen(url) as response:
        data = json.loads(response.read().decode("utf-8"))

    docs = data.get("response", {}).get("docs", [])
    return [doc["cve_id"] for doc in docs if doc.get("cve_id")]

def solr_knn(url, query_text, top_k, fl="cve_id", fq=None):
    global _semantic_model
    if _semantic_model is None:
        from sentence_transformers import SentenceTransformer
        _semantic_model = SentenceTransformer(SEMANTIC_MODEL)

    embedding = _semantic_model.encode(query_text, convert_to_tensor=False).tolist()
    vector = "[" + ",".join(map(str, embedding)) + "]"
    params = {"q": f"{{!knn f=vector topK={top_k}}}{vector}", "rows": top_k, "fl": fl, "wt": "json"}
    if fq:
        params["fq"] = fq
    request = urllib.request.Request(url, data=urllib.parse.urlencode(params).encode("utf-8"))
    with urllib.request.urlopen(request) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data.get("response", {}).get("docs", [])

def get_semantic_doc_ids(query_text):
    docs = solr_knn(SEMANTIC_URL, query_text, ROWS_TO_FETCH)
    return [doc["cve_id"] for doc in docs if doc.get("cve_id")]

def multi_vector_retriever(mode, vec_types=None):
    fq = "vec_type:(" + " OR ".join(vec_types) + ")" if vec_types else None

    def retrieve(query_text):
        docs = solr_knn(SEMANTIC_MULTI_URL, query_text, MULTI_TOPK, fl="cve_id,score", fq=fq)
        by_cve = {}
        for doc in docs:
            by_cve.setdefault(doc["cve_id"], []).append(doc["score"])
        aggregate = max if mode == "max" else (lambda s: sum(s) / len(s))
        scores = {cve_id: aggregate(s) for cve_id, s in by_cve.items()}
        return sorted(scores, key=scores.get, reverse=True)[:ROWS_TO_FETCH]
    return retrieve

def lexical(setup_name):
    return lambda query_text: get_solr_doc_ids(SOLR_URLS[setup_name], query_text, SETUPS[setup_name])

def scored_lexical(setup_name):
    def fetch(query_text):
        params = {"q": query_text, "rows": HYBRID_DEPTH, "fl": "cve_id,score", "wt": "json"}
        params.update(SETUPS[setup_name])
        url = f"{SOLR_URLS[setup_name]}?{urllib.parse.urlencode(params)}"
        with urllib.request.urlopen(url) as response:
            data = json.loads(response.read().decode("utf-8"))
        return [(d["cve_id"], d["score"]) for d in data.get("response", {}).get("docs", []) if d.get("cve_id")]
    return fetch


def scored_semantic(query_text):
    docs = solr_knn(SEMANTIC_URL, query_text, HYBRID_DEPTH, fl="cve_id,score")
    return [(d["cve_id"], d["score"]) for d in docs if d.get("cve_id")]


def hybrid_retriever(fetchers, fusion="rrf", weights=None, k=60):
    weights = weights or [1.0] * len(fetchers)

    def retrieve(query_text):
        fused = {}
        for fetch, weight in zip(fetchers, weights):
            results = fetch(query_text)
            if not results:
                continue
            if fusion == "rrf":
                for rank, (cve_id, _) in enumerate(results, start=1):
                    fused[cve_id] = fused.get(cve_id, 0.0) + weight / (k + rank)
            else:
                scores = [s for _, s in results]
                low, high = min(scores), max(scores)
                for cve_id, score in results:
                    norm = (score - low) / (high - low) if high > low else 1.0
                    fused[cve_id] = fused.get(cve_id, 0.0) + weight * norm
        return sorted(fused, key=fused.get, reverse=True)[:ROWS_TO_FETCH]
    return retrieve

RETRIEVERS = {
    "simple": lexical("simple"),
    "advanced": lexical("advanced"),
    "expanded_q20": lexical("expanded_q20"),
    "semantic": get_semantic_doc_ids,
    "semantic_multi_max": multi_vector_retriever("max", ["desc", "product", "summary"]),
    "semantic_multi_avg": multi_vector_retriever("avg", ["desc", "product", "summary"]),
    "multi_ctx_max": multi_vector_retriever("max", ["ctx"]),
    "multi_ctx_summary_max": multi_vector_retriever("max", ["ctx", "summary"]),
    "hybrid_rrf": hybrid_retriever([scored_lexical("advanced"), scored_semantic]),
    "hybrid_rrf_sem2": hybrid_retriever([scored_lexical("advanced"), scored_semantic], weights=[1.0, 2.0]),
    "hybrid_linear_50": hybrid_retriever([scored_lexical("advanced"), scored_semantic], fusion="linear", weights=[0.5, 0.5]),
    "hybrid_linear_30": hybrid_retriever([scored_lexical("advanced"), scored_semantic], fusion="linear", weights=[0.3, 0.7]),
}

def run_setup(name, retrieve):
    run_path = RUNS_DIR / f"{name}.json"
    run = {}
    try:
        for q_id, q_text in QUERIES.items():
            print(f"Running query [{q_id}] on '{name}'")
            run[q_id] = retrieve(q_text)
    except (urllib.error.URLError, ImportError) as error:
        print(f"Skipping '{name}' ({error})")
        if run_path.exists():
            with open(run_path, encoding="utf-8") as run_file:
                return json.load(run_file)
        return {}

    with open(run_path, "w", encoding="utf-8") as run_file:
        json.dump(run, run_file, indent=4)
    print(f"Saved ranking to '{run_path}'")
    return run

def load_existing_judgments(path):
    """Keep relevance labels already filled in, so re-running never erases them."""
    if not Path(path).exists():
        return {}

    with open(path, newline="", encoding="utf-8") as csv_file:
        return {
            (row["query"], row["document id"]): row["relevant"]
            for row in csv.DictReader(csv_file)
            if row.get("relevant", "").strip()
        }


def main():
    RUNS_DIR.mkdir(exist_ok=True)
    judgments = {}
    for path in EXTRA_QRELS:
        judgments.update(load_existing_judgments(path))
    judgments.update(load_existing_judgments(CSV_FILENAME))
    pooled_docs = {q_id: set() for q_id in QUERIES}

    for name, retrieve in RETRIEVERS.items():
        run = run_setup(name, retrieve)
        for q_id, doc_ids in run.items():
            pooled_docs.setdefault(q_id, set()).update(doc_ids)

    for name in EXTRA_RUNS:
        extra_path = RUNS_DIR / f"{name}.json"
        if not extra_path.exists():
            continue
        for q_id, doc_ids in json.loads(extra_path.read_text(encoding="utf-8")).items():
            pooled_docs.setdefault(q_id, set()).update(doc_ids[:ROWS_TO_FETCH])
        print(f"Added '{extra_path.name}' to the pool")

    with open(CSV_FILENAME, mode="w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=FIELDNAMES)
        writer.writeheader()
        for q_id, doc_ids in pooled_docs.items():
            for doc_id in sorted(doc_ids):
                writer.writerow({
                    "query": q_id,
                    "iteration": 0,
                    "document id": doc_id,
                    "relevant": judgments.get((q_id, doc_id), ""),
                })

    total = sum(len(doc_ids) for doc_ids in pooled_docs.values())
    kept = sum(1 for key in judgments if key[1] in pooled_docs.get(key[0], set()))
    print(f"File '{CSV_FILENAME}' generated: {total} documents, {kept} already judged, "
          f"{total - kept} to judge")


if __name__ == "__main__":
    main()