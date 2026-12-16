import sys
import json
from sentence_transformers import SentenceTransformer

model = SentenceTransformer("all-MiniLM-L6-v2")
MAX_WORDS = 150

def chunk_words(text, size=MAX_WORDS):
    words = text.split()
    return [" ".join(words[i:i + size]) for i in range(0, len(words), size)] or [""]

def vector_texts(doc):
    """Yield (vec_type, text) pairs: one vector per aspect of the CVE."""
    products = sorted({
        f"{a.get('vendor', '')} {a.get('product', '')}".strip()
        for a in doc.get("affected") or []
        if "n/a" not in f"{a.get('vendor', '')} {a.get('product', '')}".lower()
    })
    product_text = " ".join(products)

    for chunk in chunk_words(doc.get("description") or ""):
        if chunk:
            yield "desc", chunk 
            yield "ctx", f"{product_text}. {chunk}" if product_text else chunk
    if product_text:
        yield "product", product_text
    if (doc.get("summary") or "").strip():
        yield "summary", doc["summary"].strip()

if __name__ == "__main__":
    data = [d for d in json.load(sys.stdin) if d.get("cve_id")]  # skip empty records
    items = [(doc["cve_id"], vt, text) for doc in data for vt, text in vector_texts(doc)]
    embeddings = model.encode([t for _, _, t in items], batch_size=64, show_progress_bar=True, convert_to_tensor=False)

    counters, output = {}, []
    for (cve_id, vt, _), emb in zip(items, embeddings):
        i = counters[(cve_id, vt)] = counters.get((cve_id, vt), -1) + 1
        output.append({"id": f"{cve_id}#{vt}#{i}", "cve_id": cve_id, "vec_type": vt, "vector": emb.tolist()})
    json.dump(output, sys.stdout, ensure_ascii=False)