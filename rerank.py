"""M3 approach 4: LLM re-ranking on top of the M2 lexical (advanced) run.

Each of the top-N documents retrieved by Solr is scored pointwise (0-3) by an
LLM against the information need; documents are then re-sorted by that score,
using the original lexical rank as tie-breaker. Scores are cached on disk so
re-running never repeats (or pays for) an API call.

Usage:  ANTHROPIC_API_KEY=... venv/bin/python rerank.py [--model MODEL] [--base advanced] [--depth 30]
"""
import argparse
import json
import os
import re
from pathlib import Path


from generate_qrels import QUERIES

RUNS_DIR = Path("runs")
CACHE_PATH = RUNS_DIR / "llm_scores_cache.json"
COLLECTION_PATH = "final_cves.json"

NEEDS = {}  # query id -> full information need text (from information_needs.MD)
for block in re.findall(r"### (\d)\. (.+)", Path("information_needs.MD").read_text(encoding="utf-8")):
    NEEDS[block[0]] = block[1].strip()

PROMPT = """You are judging search results for a CVE (security vulnerability) search engine.

Information need: {need}
Query: {query}

Candidate document:
ID: {cve_id}
Severity: {severity}
CWE: {cwe}
Affected: {affected}
Description: {description}
Advisory summary: {summary}

Rate how well this document satisfies the information need:
0 = not relevant
1 = marginally relevant (right topic, but misses key aspects of the need)
2 = relevant (satisfies the need)
3 = highly relevant (matches every aspect of the need)

Answer with a single digit only."""


def load_env(path=".env"):
    """Minimal .env loader (KEY=value lines) so the API key stays out of the repo."""
    if Path(path).exists():
        for line in Path(path).read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


def load_collection():
    with open(COLLECTION_PATH, encoding="utf-8") as f:
        return {d["cve_id"]: d for d in json.load(f)}


def render(doc, q_id):
    clip = lambda s, n: (str(s) or "")[:n]
    return PROMPT.format(
        need=NEEDS.get(q_id, QUERIES[q_id]), query=QUERIES[q_id], cve_id=doc["cve_id"],
        severity=doc.get("cvss_severity") or "n/a", cwe=clip(doc.get("cwe"), 200),
        affected=clip(doc.get("affected"), 300), description=clip(doc.get("description"), 1800),
        summary=clip(doc.get("summary"), 600) or "n/a",
    )


def score(client, model, prompt):
    msg = client.messages.create(model=model, max_tokens=16, thinking={"type": "disabled"},
                                 messages=[{"role": "user", "content": prompt}])
    m = re.search(r"[0-3]", "".join(b.text for b in msg.content if b.type == "text"))
    return int(m.group()) if m else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--base", default="advanced", help="lexical run to rerank")
    ap.add_argument("--depth", type=int, default=30, help="how many top docs to rerank")
    ap.add_argument("--out", default="llm_rerank", help="name of the run to write in runs/")
    args = ap.parse_args()

    load_env()
    client = None  # created only on a cache miss, so cached runs need no API key
    docs = load_collection()
    base = json.loads((RUNS_DIR / f"{args.base}.json").read_text())
    cache = json.loads(CACHE_PATH.read_text()) if CACHE_PATH.exists() else {}
    out = {}

    for q_id, ranking in base.items():
        scored = []
        for rank, cve_id in enumerate(ranking[:args.depth]):
            key = f"{args.model}|{q_id}|{cve_id}"
            if key not in cache:
                if client is None:
                    import anthropic
                    client = anthropic.Anthropic()
                cache[key] = score(client, args.model, render(docs[cve_id], q_id))
                CACHE_PATH.write_text(json.dumps(cache, indent=1))
            scored.append((-cache[key], rank, cve_id))
        out[q_id] = [c for _, _, c in sorted(scored)] + ranking[args.depth:]
        print(f"Q{q_id}: reranked {len(scored)} docs")

    path = RUNS_DIR / f"{args.out}.json"
    path.write_text(json.dumps(out, indent=4))
    print(f"Saved ranking to '{path}'")


if __name__ == "__main__":
    main()
