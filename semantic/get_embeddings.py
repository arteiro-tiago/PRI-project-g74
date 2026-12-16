import sys
import json
from sentence_transformers import SentenceTransformer

model = SentenceTransformer("all-MiniLM-L6-v2")


def build_text(doc):
    affected = doc.get("affected") or []
    products = sorted(f"{a.get('vendor', '')} {a.get('product', '')}".strip() for a in affected)
    parts = [" ".join(products), doc.get("description", "")]
    return ". ".join(p for p in parts if p)


if __name__ == "__main__":
    data = [d for d in json.load(sys.stdin) if d.get("cve_id")]  # skip empty records

    texts = [build_text(doc) for doc in data]
    embeddings = model.encode(texts, batch_size=64, show_progress_bar=True, convert_to_tensor=False)

    output = [
        {
            "id": doc["cve_id"],
            "cve_id": doc["cve_id"],
            "cvss_severity": doc.get("cvss_severity"),
            "vector": emb.tolist(),
        }
        for doc, emb in zip(data, embeddings)
    ]
    json.dump(output, sys.stdout, ensure_ascii=False)