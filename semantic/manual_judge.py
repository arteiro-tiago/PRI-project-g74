"""Batch export/import of unjudged rows of qrels_template.csv, for judging in a chat.

Usage (from project root):
    python semantic/manual_judge.py export            # writes semantic/batches/batch_*.txt
    python semantic/manual_judge.py import answers.txt  # fills ONLY the empty 'relevant' cells
Answer lines look like:  Q1 CVE-2017-18568 0
"""
import csv
import json
import re
import shutil
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from generate_qrels import QUERIES, CSV_FILENAME, FIELDNAMES  # noqa: E402

CVES_FILE = "final_cves.json"
BATCH_DIR = Path("semantic/batches")
BATCH_SIZE = 25

# DRAFT criteria: agree on them with the team and keep them identical to how the human judgments were made.
RUBRICS = {
    "1": "Relevant if the vulnerability is a cross-site scripting (XSS) flaw located in an administration, "
         "management or dashboard interface of a web application (e.g. admin panel, management module, "
         "control panel, or one that requires privileged/authenticated admin users). "
         "Generic XSS with no admin/management/dashboard context is NOT relevant.",
    "2": "Relevant if the vulnerability allows remote code execution WITHOUT authentication "
         "(pre-auth / unauthenticated) in a software framework, platform or library. "
         "RCE that requires authentication or local access is NOT relevant.",
    "3": "Relevant if the vulnerability is a privilege escalation (local or otherwise) in the Linux kernel "
         "or a Linux kernel component. Privilege escalation in other software is NOT relevant.",
    "4": "Relevant if the vulnerability is a memory corruption issue (e.g. buffer overflow, out-of-bounds write, "
         "use-after-free) in a network service or protocol implementation that can lead to denial of service "
         "or code execution. Memory bugs in non-network software are NOT relevant.",
}

INSTRUCTIONS = ("Judge each CVE below for the query and criterion. Reply ONLY with one line per CVE, "
                "in the format `Q<query> <CVE-ID> <0 or 1>` (1 = relevant, 0 = not relevant), no explanations.")


def read_rows():
    with open(CSV_FILENAME, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def export():
    with open(CVES_FILE, encoding="utf-8") as f:
        cves = {d["cve_id"]: d for d in json.load(f)}
    todo = [r for r in read_rows() if not r["relevant"].strip() and r["document id"] in cves]

    BATCH_DIR.mkdir(parents=True, exist_ok=True)
    for old in BATCH_DIR.glob("batch_*.txt"):
        old.unlink()

    n_files = 0
    for q_id in QUERIES:
        rows = [r for r in todo if r["query"] == q_id]
        for start in range(0, len(rows), BATCH_SIZE):
            chunk = rows[start:start + BATCH_SIZE]
            lines = [INSTRUCTIONS, "", f"QUERY (Q{q_id}): {QUERIES[q_id]}", f"CRITERION: {RUBRICS[q_id]}", ""]
            for r in chunk:
                d = cves[r["document id"]]
                affected = sorted({f"{a.get('vendor', '')} {a.get('product', '')}".strip()
                                   for a in d.get("affected") or []})
                desc = " ".join((d.get("description") or "").split())[:700]
                lines.append(f"Q{q_id} {d['cve_id']} | {', '.join(affected)[:80]}\n{desc}\n")
            n_files += 1
            (BATCH_DIR / f"batch_{n_files:02d}_Q{q_id}.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(todo)} documents exported into {n_files} files in '{BATCH_DIR}/'")


def import_answers(path):
    answers = {(q, cve): label for q, cve, label in
               re.findall(r"Q(\d+)\s+(CVE-\d{4}-\d+)\s*[:|,\-]?\s*([01])\b", Path(path).read_text(encoding="utf-8"))}
    rows = read_rows()
    shutil.copy(CSV_FILENAME, CSV_FILENAME + ".bak")  # safety backup

    filled = 0
    for r in rows:
        key = (r["query"], r["document id"])
        if not r["relevant"].strip() and key in answers:  # never overwrite existing judgments
            r["relevant"] = answers[key]
            filled += 1
    with open(CSV_FILENAME, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    remaining = sum(1 for r in rows if not r["relevant"].strip())
    unknown = [k for k in answers if k not in {(r["query"], r["document id"]) for r in rows}]
    print(f"Filled {filled} rows ({len(answers)} answers parsed). Still unjudged: {remaining}. Backup: {CSV_FILENAME}.bak")
    if unknown:
        print("Answers that match no row in the CSV (check for typos):", unknown)


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "export":
        export()
    elif len(sys.argv) == 3 and sys.argv[1] == "import":
        import_answers(sys.argv[2])
    else:
        sys.exit(__doc__)