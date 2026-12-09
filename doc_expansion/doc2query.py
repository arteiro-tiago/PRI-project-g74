import json
import sys
from pathlib import Path

import torch
from transformers import AutoModelForSeq2SeqLM, AutoTokenizer

INPUT_FILE = Path("final_cves.json")
OUTPUT_FILE = Path("doc_expansion/cves_expanded.json")

MODEL_NAME = "doc2query/msmarco-t5-base-v1"
TOP_K = 10            # top-k sampling, as in the Doc2Query paper
TEMPERATURE = 1.0     # 1.0 = sample from the model's own distribution
NUM_QUERIES = 20      # queries added to each CVE
MAX_INPUT_TOKENS = 512
MAX_QUERY_TOKENS = 32
BATCH_SIZE = 8
SAVE_EVERY = 50       # batches between saves of partial progress
SEED = 42


def unique(values):
    seen = []
    for value in values:
        value = (value or "").strip()
        if value and value.lower() != "n/a" and value not in seen:
            seen.append(value)
    return seen


def build_text(doc):
    affected = doc.get("affected") or []
    fields = [
        " ".join((doc.get("description") or "").split()),
        " ".join(unique(a.get("vendor") for a in affected)),
        " ".join(unique(a.get("product") for a in affected)),
        (doc.get("summary") or "").strip(),
    ]
    return ". ".join(field for field in fields if field)


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(docs):
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUTPUT_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(docs, f, ensure_ascii=False)
    tmp.replace(OUTPUT_FILE)


def main():
    docs = load_json(INPUT_FILE)

    # Reuse the queries already generated in a previous run.
    previous = {}
    if OUTPUT_FILE.exists():
        previous = {d["cve_id"]: d["expansion"] for d in load_json(OUTPUT_FILE) if d.get("expansion")}
    for doc in docs:
        if doc["cve_id"] in previous:
            doc["expansion"] = previous[doc["cve_id"]]

    todo = [doc for doc in docs if "expansion" not in doc and build_text(doc)]
    if not todo:
        save(docs)
        print(f"All CVEs already expanded: saved {len(docs)} documents to '{OUTPUT_FILE}'")
        return

    device = "cuda" if torch.cuda.is_available() else "cpu"
    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModelForSeq2SeqLM.from_pretrained(MODEL_NAME).to(device).eval()
    torch.manual_seed(SEED)
    print(f"Generating {NUM_QUERIES} queries for {len(todo)} CVEs with '{MODEL_NAME}' on {device} "
          f"(top_k={TOP_K}, temperature={TEMPERATURE})")

    for n, start in enumerate(range(0, len(todo), BATCH_SIZE), 1):
        batch = todo[start:start + BATCH_SIZE]
        inputs = tokenizer([build_text(doc) for doc in batch], max_length=MAX_INPUT_TOKENS,
                           truncation=True, padding=True, return_tensors="pt").to(device)
        with torch.no_grad():
            outputs = model.generate(**inputs, max_length=MAX_QUERY_TOKENS, do_sample=True,
                                     top_k=TOP_K, temperature=TEMPERATURE,
                                     num_return_sequences=NUM_QUERIES)
        queries = tokenizer.batch_decode(outputs, skip_special_tokens=True)
        for i, doc in enumerate(batch):
            doc["expansion"] = [q.strip() for q in queries[i * NUM_QUERIES:(i + 1) * NUM_QUERIES]]

        if n % SAVE_EVERY == 0:
            save(docs)
        print(f"\r  expanded {min(start + BATCH_SIZE, len(todo))}/{len(todo)} CVEs", end="", flush=True)

    print()
    save(docs)
    print(f"Saved {len(docs)} documents to '{OUTPUT_FILE}'")


if __name__ == "__main__":
    sys.exit(main())
