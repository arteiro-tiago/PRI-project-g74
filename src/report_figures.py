"""Figures and statistics of the collection used in the report (large fonts).

    venv/bin/python src/report_figures.py OUTPUT_DIR
"""
import sys
from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

from characterizer import BASE_DIR, SEVERITY_COLORS, SEVERITY_ORDER, get_words, text_analysis, top_cwes_vendors_products

OUT = Path(sys.argv[1])
plt.rcParams.update({"font.size": 15, "axes.titlesize": 16})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(OUT / f"{name}.png", dpi=200)
    plt.close(fig)


data = pd.read_json(BASE_DIR / "final_cves.json")
data = data[data["cve_id"].fillna("") != ""].copy()
data["words"] = data["description"].fillna("").map(lambda t: len(get_words(t)))
data["severity"] = data["cvss_severity"].fillna("").str.upper()

scores = pd.to_numeric(data["cvss_score"], errors="coerce").dropna()
fig, (a, b) = plt.subplots(1, 2, figsize=(13, 4.3))
a.hist(scores, bins=20, range=(0, 10), color="#5c6bc0", edgecolor="white")
a.axvline(scores.median(), color="black", linestyle="--", label=f"Median {scores.median():.1f}")
a.set_xlabel("CVSS score"), a.set_ylabel("CVEs"), a.legend()
counts = data["severity"].value_counts()
b.bar([s.title() for s in SEVERITY_ORDER], [counts.get(s, 0) for s in SEVERITY_ORDER],
      color=[SEVERITY_COLORS[s] for s in SEVERITY_ORDER])
b.set_ylabel("CVEs")
save(fig, "cvss")

top = top_cwes_vendors_products(data)
fig, axes = plt.subplots(1, 2, figsize=(13, 4.8))
for ax, kind in zip(axes, ["cwe", "vendor"]):
    t = top[kind].iloc[::-1]
    ax.barh(t[kind], t["cve_count"], color="#5c6bc0")
    ax.set_title("Weakness types" if kind == "cwe" else "Vendors and ecosystems")
    ax.set_xlabel("CVEs")
save(fig, "cwe_vendor")

common_cwes = list(top["cwe"]["cwe"][:6])
by_cwe = [data[data["cwe"].map(lambda c: isinstance(c, list) and w in c)]["words"] for w in common_cwes]
by_sev = [data[data["severity"] == s]["words"] for s in SEVERITY_ORDER]
fig, (a, b) = plt.subplots(1, 2, figsize=(13, 4.5), sharey=True)
a.boxplot(by_sev, tick_labels=[s.title() for s in SEVERITY_ORDER], showfliers=False)
a.set_title("By severity"), a.set_ylabel("Words per description")
b.boxplot(by_cwe, tick_labels=[c.replace("CWE-", "") for c in common_cwes], showfliers=False)
b.set_title("By weakness (CWE number)")
save(fig, "length_by_group")

_, _, phrases, _ = text_analysis(data, top_n=12)
fig, ax = plt.subplots(figsize=(8, 5))
t = phrases["description"].iloc[::-1]
ax.barh(t["phrase"], t["documents"], color="#26a69a")
ax.set_xlabel("Descriptions containing the phrase")
save(fig, "bigrams")

# statistics quoted in the report
words = data["words"]
print("records", len(data), "median words", words.median(), "mean", round(words.mean(), 1), "max", words.max())
print("over 200 words", (words > 200).sum())
print("severity", dict(counts), "median score", scores.median(), "scored", len(scores))
print("status", dict(data["status"].fillna("(none)").value_counts()))
print("with ghsa", (data["ghsa_id"].fillna("") != "").sum(),
      "with summary", (data["summary"].fillna("") != "").sum(),
      "with affected", data["affected"].map(lambda x: bool(x) if isinstance(x, list) else False).sum(),
      "no cwe", data["cwe"].map(lambda x: not x if isinstance(x, list) else True).sum())
print("median words by severity", {s: x.median() for s, x in zip(SEVERITY_ORDER, by_sev)})
print("median words by cwe", {c: (x.median(), len(x)) for c, x in zip(common_cwes, by_cwe)})
print("median words with/without ghsa",
      data[data["ghsa_id"].fillna("") != ""]["words"].median(),
      data[data["ghsa_id"].fillna("") == ""]["words"].median())
print(top["cwe"].to_string(), "\n", top["vendor"].to_string())
print(phrases["description"].to_string())
long = data.sort_values("words").tail(3)
print("longest", list(zip(long["cve_id"], long["words"])))
