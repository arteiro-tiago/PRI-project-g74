"""Run the 4 information-need queries on one IR method and save its ranking to runs/<method>.json.

Unlike generate_qrels.py, a Solr error stops the run instead of reusing an old ranking.

Usage:  venv/bin/python run_queries.py <method>     e.g. hybrid_linear_30, expanded_q20
"""
import json
import sys

from generate_qrels import QUERIES, RETRIEVERS, RUNS_DIR

TOP_SHOWN = 3


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in RETRIEVERS:
        sys.exit(f"Usage: run_queries.py <method>\nMethods: {', '.join(RETRIEVERS)}")
    method = sys.argv[1]

    run = {}
    for q_id, text in QUERIES.items():
        run[q_id] = RETRIEVERS[method](text)
        print(f'Q{q_id} "{text}"\n    top {TOP_SHOWN}: {", ".join(run[q_id][:TOP_SHOWN])}')

    RUNS_DIR.mkdir(exist_ok=True)
    path = RUNS_DIR / f"{method}.json"
    path.write_text(json.dumps(run, indent=4), encoding="utf-8")
    print(f"Saved ranking to '{path}'")


if __name__ == "__main__":
    main()
