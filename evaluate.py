"""Unified evaluation of every retrieval setup (M2 and M3) over one set of judgments.

Prints P@10, nDCG@10, R@30 and AP per system, the results of re-ranking at
different depths, and saves the precision-recall curves.

    venv/bin/python evaluate.py [--latex DIR]   # also write the LaTeX tables used in the report
"""
import argparse
import csv
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

QRELS_FILENAME = "qrels_template.csv"
RUNS_DIR = Path("runs")
FIGURE_PATH = Path("figures") / "pr_curves.png"
K = 10
RECALL_LEVELS = np.linspace(0.0, 1.0, 11)

# run name -> (group, label)
SYSTEMS = {
    "simple": ("Lexical", "Simple"), "advanced": ("Lexical", "Advanced"),
    "semantic": ("Dense", "Single vector"),
    "semantic_multi_max": ("Dense", "Multi-vector, max"), "semantic_multi_avg": ("Dense", "Multi-vector, avg"),
    "multi_ctx_max": ("Dense", "Contextual, max"), "multi_ctx_summary_max": ("Dense", "Ctx. + summary, max"),
    "hybrid_rrf": ("Hybrid", "RRF 1:1"), "hybrid_rrf_sem2": ("Hybrid", "RRF 1:2"),
    "hybrid_linear_50": ("Hybrid", "Linear 0.5/0.5"), "hybrid_linear_30": ("Hybrid", "Linear 0.3/0.7"),
    "qr_cwe": ("Query reform.", "CWE thesaurus"), "qr_llm": ("Query reform.", "LLM keywords"),
    "qr_combined": ("Query reform.", "Combined"),
    "expanded_q5_short": ("Doc. expansion", "5 queries, short"), "expanded_q10_short": ("Doc. expansion", "10 queries, short"),
    "expanded_q10": ("Doc. expansion", "10 queries"), "expanded_q20": ("Doc. expansion", "20 queries"),
    "llm_rerank": ("Re-ranking", "LLM on Advanced"),
    "final_hybrid_rerank": ("Final system", "Hybrid + LLM"),
}
# one representative per approach, used in the figure and in the top-10 tables
MAIN = {
    "advanced": ("Advanced", "#475467", "--"),
    "hybrid_linear_30": ("Hybrid 0.3/0.7", "#1F4FD8", "-"),
    "qr_llm": ("Query reform. (LLM)", "#D4A017", "-"),
    "expanded_q20": ("Doc2Query (q20)", "#2E9E5B", "-"),
    "llm_rerank": ("LLM re-ranking", "#D8561F", "-"),
    "final_hybrid_rerank": ("Hybrid + LLM (final)", "#7A5AF8", "-"),
}


def load_qrels():
    qrels = {}
    with open(QRELS_FILENAME, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            qrels.setdefault(row["query"], {})[row["document id"]] = int(row["relevant"]) > 0
    return qrels


def load_run(name):
    return json.loads((RUNS_DIR / f"{name}.json").read_text())


def metrics(ranking, relevant):
    hits, ap = 0, 0.0
    precisions, recalls = [], []
    for rank, doc in enumerate(ranking, start=1):
        if doc in relevant:
            hits += 1
            ap += hits / rank
        precisions.append(hits / rank)
        recalls.append(hits / len(relevant))
    dcg = sum(1 / math.log2(i + 2) for i, d in enumerate(ranking[:K]) if d in relevant)
    ideal = sum(1 / math.log2(i + 2) for i in range(min(K, len(relevant))))
    p, r = np.array(precisions), np.array(recalls)
    return {
        "p10": sum(d in relevant for d in ranking[:K]) / K,
        "ndcg": dcg / ideal,
        "r30": hits / len(relevant),
        "ap": ap / len(relevant),
        "pr": np.array([p[r >= lv].max() if (r >= lv).any() else 0.0 for lv in RECALL_LEVELS]),
    }


def rerank_at_depth(base, scores, depth, model="claude-haiku-5-5"):
    """Rebuild the re-ranked run for a smaller depth from the cached LLM scores."""
    out = {}
    for q, ranking in base.items():
        head = sorted(ranking[:depth], key=lambda d: -scores[f"{model}|{q}|{d}"])
        out[q] = head + ranking[depth:]
    return out


def evaluate_run(run, relevant):
    res = {q: metrics(run[q], relevant[q]) for q in relevant}
    res["mean"] = {m: np.mean([res[q][m] for q in relevant], axis=0) for m in ("p10", "ndcg", "r30", "ap", "pr")}
    return res


def plot(results, queries):
    fig, axes = plt.subplots(1, 5, figsize=(17, 3.8), sharey=True)
    for ax, q in zip(axes, queries + ["mean"]):
        for name, (label, color, style) in MAIN.items():
            ax.plot(RECALL_LEVELS, results[name][q]["pr"], style, color=color, marker="o", ms=3, label=label)
        ax.set_title("Average" if q == "mean" else f"Q{q}")
        ax.set_xlabel("Recall")
        ax.grid(alpha=0.25)
    axes[0].set_ylabel("Interpolated precision")
    axes[0].set_ylim(0, 1.05)
    fig.legend(*axes[0].get_legend_handles_labels(), loc="lower center", ncol=len(MAIN), frameon=False)
    fig.tight_layout(rect=(0, 0.09, 1, 1))
    FIGURE_PATH.parent.mkdir(exist_ok=True)
    fig.savefig(FIGURE_PATH, dpi=220)


def write_latex(folder, results, qrels, queries):
    folder.mkdir(parents=True, exist_ok=True)
    best = {m: max(results[n]["mean"][m] for n in SYSTEMS) for m in ("p10", "ndcg", "r30", "ap")}
    rows, last = [], None
    for name, (group, label) in SYSTEMS.items():
        if last and group != last:
            rows.append(r"\midrule")
        cells = []
        for m in ("p10", "ndcg", "r30", "ap"):
            v = results[name]["mean"][m]
            cells.append(rf"\textbf{{{v:.2f}}}" if f"{v:.2f}" == f"{best[m]:.2f}" else f"{v:.2f}")
        rows.append(f"{group if group != last else ''} & {label} & " + " & ".join(cells) + r" \\")
        last = group
    (folder / "tab_all.tex").write_text("\n".join(rows) + "\n")

    for metric, fname in (("ap", "tab_ap.tex"), ("p10", "tab_p10.tex")):
        rows = []
        for name, (group, label) in SYSTEMS.items():
            rows.append(f"{group}: {label} & " + " & ".join(f"{results[name][q][metric]:.2f}" for q in queries) + r" \\")
        (folder / fname).write_text("\n".join(rows) + "\n")

    for q in queries:
        runs = {n: load_run(n)[q] for n in MAIN}
        rows = []
        for i in range(K):
            cells = []
            for n in MAIN:
                doc = runs[n][i]
                short = doc.replace("CVE-", "")
                cells.append(rf"\rel{{{short}}}" if qrels[q].get(doc) else short)
            rows.append(f"{i + 1} & " + " & ".join(cells) + r" \\")
        (folder / f"top10_q{q}.tex").write_text("\n".join(rows) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--latex", type=Path, help="folder for the LaTeX table fragments")
    args = ap.parse_args()

    qrels = load_qrels()
    queries = sorted(qrels, key=int)
    relevant = {q: {d for d, rel in qrels[q].items() if rel} for q in queries}
    results = {name: evaluate_run(load_run(name), relevant) for name in SYSTEMS}

    print("Judged / relevant per query: " + ", ".join(f"Q{q} {len(qrels[q])}/{len(relevant[q])}" for q in queries))
    print(f"\n{'system':<24}{'P@10':>7}{'nDCG@10':>9}{'R@30':>7}{'MAP':>7}   AP per query")
    for name in SYSTEMS:
        m = results[name]["mean"]
        per_q = " ".join(f"{results[name][q]['ap']:.2f}" for q in queries)
        print(f"{name:<24}{m['p10']:>7.2f}{m['ndcg']:>9.2f}{m['r30']:>7.2f}{m['ap']:>7.2f}   {per_q}")

    scores = json.loads((RUNS_DIR / "llm_scores_cache.json").read_text())
    print("\nLLM re-ranking depth:")
    for depth in (5, 10, 20, 30):
        m = evaluate_run(rerank_at_depth(load_run("advanced"), scores, depth), relevant)["mean"]
        print(f"  depth {depth:>2}: P@10 {m['p10']:.2f}  nDCG@10 {m['ndcg']:.2f}  MAP {m['ap']:.2f}")

    plot(results, queries)
    print(f"\nSaved precision-recall curves to '{FIGURE_PATH}'")
    if args.latex:
        write_latex(args.latex, results, qrels, queries)
        (args.latex / "pr_curves.png").write_bytes(FIGURE_PATH.read_bytes())


if __name__ == "__main__":
    main()
