# abordagem 2: reescreve a query antes de ir para o Solr. usa um dicionário de CWEs e/ou um LLM (Gemini).
# Modos: cwe (só thesaurus), llm (só LLM) e combined (os dois); o resultado fica nas runs/qr_<modo>.json.

import argparse
import json
import math
import os
import re
import time
from pathlib import Path

from generate_qrels import QUERIES, SETUPS, SOLR_URLS, get_solr_doc_ids

QR_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = QR_DIR.parent
RUNS_DIR = PROJECT_ROOT / "runs"
CACHE_PATH = QR_DIR / "qr_cache.json"
THESAURUS_PATH = QR_DIR / "cwe_thesaurus.json"

BASE_SETUP = "advanced"
DEFAULT_MODEL = "gemini-3.8-flash"
MAX_LLM_WORDS = 40
RETRIES = 6

TOP_CWES = 3
MIN_SCORE = 0.15
MAX_TERMS_PER_CWE = 4
EXPANSION_WEIGHT = 0.3
LLM_WEIGHT = 0.5
CWE_BOOST = 2

STOP = {"a", "an", "and", "or", "of", "the", "in", "to", "for", "on", "with", "by", "as", "via"}

REWRITE_PROMPT = """You help a CVE (security vulnerability) search engine built on Solr/BM25.

Information need: {need}
Original query: {query}

Rewrite the query as ONE line of 8-20 keywords that would appear in CVE descriptions
matching the need. Keep the original key terms and add synonyms, abbreviations expanded
(e.g. XSS -> cross-site scripting), and closely related technical terms.
Answer with the keywords only, no punctuation other than spaces."""


def read_needs():
    needs = {}
    text = (PROJECT_ROOT / "information_needs.MD").read_text(encoding="utf-8")
    for q_id, need in re.findall(r"### (\d)\. (.+)", text):
        needs[q_id] = need.strip()
    return needs


NEEDS = read_needs()


def load_env(path=PROJECT_ROOT / ".env"):
    if not Path(path).exists():
        return
    for line in Path(path).read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


#thesaurus de CWE

def tokens(text):
    """Palavras em minúsculas, sem stopwords e sem o 's' final."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {w.rstrip("s") for w in words if w not in STOP}


def load_thesaurus():
    thesaurus = json.loads(THESAURUS_PATH.read_text(encoding="utf-8"))

    df = {}
    for entry in thesaurus.values():
        words = set()
        for term in entry["terms"]:
            words |= tokens(term)
        for w in words:
            df[w] = df.get(w, 0) + 1

    idf = {w: math.log(1 + len(thesaurus) / n) for w, n in df.items()}
    return thesaurus, idf


def match_cwes(query, thesaurus, idf):
    q = tokens(query)
    q_norm = math.sqrt(sum(idf.get(w, 0) ** 2 for w in q)) or 1.0

    scored = []
    for cwe, entry in thesaurus.items():
        best_score, best_term = 0.0, ""
        for term in entry["terms"]:
            words = tokens(term)
            if not words:
                continue
            overlap = sum(idf[w] ** 2 for w in q & words)
            term_norm = math.sqrt(sum(idf[w] ** 2 for w in words)) or 1.0
            score = overlap / (q_norm * term_norm)
            if score > best_score:
                best_score, best_term = score, term
        scored.append((best_score, cwe, best_term))

    scored.sort(reverse=True)
    return [m for m in scored[:TOP_CWES] if m[0] >= MIN_SCORE]


def cwe_expansion(query, resources):
    thesaurus, idf = resources
    phrases = []
    ids = []

    for score, cwe, matched_term in match_cwes(query, thesaurus, idf):
        print(f"    {cwe} ({score:.2f}) {thesaurus[cwe]['name']}  [matched: {matched_term}]")
        ids.append(cwe)
        for term in thesaurus[cwe]["terms"][:MAX_TERMS_PER_CWE]:
            clean = " ".join(re.findall(r"\w+", term))
            if clean and len(clean.split()) <= 5 and clean.lower() not in query.lower():
                phrases.append(f'"{clean}"^{EXPANSION_WEIGHT}')

    bq = " ".join(f'cwe:"{cwe}"^{CWE_BOOST}' for cwe in ids)
    return " ".join(dict.fromkeys(phrases)), bq


# LLM

def ask_gemini(model, prompt):
    """Uma chamada ao Gemini. Se estiver sobrecarregado, espera e tenta outra vez."""
    from google import genai
    from google.genai import types, errors

    client = genai.Client()
    for attempt in range(RETRIES):
        try:
            response = client.models.generate_content(
                model=model, contents=prompt,
                config=types.GenerateContentConfig(temperature=0))
            if not response.text:
                raise RuntimeError("Gemini não devolveu texto")
            return response.text.strip()
        except errors.APIError as e:
            ultima_tentativa = attempt == RETRIES - 1
            if e.code not in (429, 500, 503) or ultima_tentativa:
                raise
            wait = min(60, 2 ** attempt * 5)
            print(f"    erro {e.code}, a tentar outra vez em {wait}s ({attempt + 1}/{RETRIES})")
            time.sleep(wait)


def llm_keywords(model, cache, q_id, original):
    key = f"{model}|llm|{q_id}"
    if key not in cache:
        prompt = REWRITE_PROMPT.format(need=NEEDS.get(q_id, QUERIES[q_id]), query=QUERIES[q_id])
        cache[key] = ask_gemini(model, prompt)
        CACHE_PATH.write_text(json.dumps(cache, indent=1))

    raw = re.sub(r"[^\w\s]", " ", cache[key])
    already_in_query = tokens(original)

    words = []
    for w in raw.split()[:MAX_LLM_WORDS]:
        if w not in words and w.lower().rstrip("s") not in already_in_query:
            words.append(w)

    if not words:
        return ""
    return f"({' '.join(words)})^{LLM_WEIGHT}"


# mantar query

def build_query(mode, q_id, model, cache, resources):
    """Devolve (q, bq extra): a query reescrita e o boost opcional."""
    original = QUERIES[q_id]
    parts = [original]
    bq = ""

    if mode in ("llm", "combined"):
        parts.append(llm_keywords(model, cache, q_id, original))
    if mode in ("cwe", "combined"):
        phrases, bq = cwe_expansion(original, resources)
        parts.append(phrases)

    q = " ".join(p for p in parts if p)
    return q, bq


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--modes", nargs="+", default=["cwe", "llm", "combined"],
                    choices=["cwe", "llm", "combined"])
    args = ap.parse_args()

    load_env()
    RUNS_DIR.mkdir(exist_ok=True)

    resources = None
    if "cwe" in args.modes or "combined" in args.modes:
        resources = load_thesaurus()

    cache = {}
    if CACHE_PATH.exists():
        cache = json.loads(CACHE_PATH.read_text())

    for mode in args.modes:
        run = {}
        for q_id in QUERIES:
            print(f"[{mode}] Q{q_id}")
            q, extra_bq = build_query(mode, q_id, args.model, cache, resources)
            print(f"    q  = {q}")

            params = dict(SETUPS[BASE_SETUP])
            if extra_bq:
                params["bq"] = f"{params['bq']} {extra_bq}"
                print(f"    bq += {extra_bq}")

            run[q_id] = get_solr_doc_ids(SOLR_URLS[BASE_SETUP], q, params)

        path = RUNS_DIR / f"qr_{mode}.json"
        path.write_text(json.dumps(run, indent=4))
        print(f"Saved ranking to '{path}'")


if __name__ == "__main__":
    main()