# usa o MITRE CWE catalog para ir buscar os nomes e os termos relacionados com os CWE's para criar um "dicionário" de termos relacionados.
 
import io
import json
import urllib.request
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
QR_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = QR_DIR.parent
XML_PATH = QR_DIR / "cwec_latest.xml"
COLLECTION_PATH = PROJECT_ROOT / "final_cves.json"
OUT_PATH = QR_DIR / "cwe_thesaurus.json"


def local(tag):
    return tag.rsplit("}", 1)[-1]


def download():
    print(f"Downloading {CWE_URL}")
    with urllib.request.urlopen(CWE_URL) as response:
        data = response.read()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        name = next(n for n in archive.namelist() if n.endswith(".xml"))
        XML_PATH.write_bytes(archive.read(name))


def cwes_in_collection():
    """CWE ids used by our documents (the field may be a list or a ';'-separated string)."""
    used = set()
    for doc in json.loads(COLLECTION_PATH.read_text(encoding="utf-8")):
        value = doc.get("cwe") or []
        values = value.split(";") if isinstance(value, str) else value
        used.update(v.strip() for v in values if v and v.strip().startswith("CWE-"))
    return used


def main():
    if not XML_PATH.exists():
        download()
    used = cwes_in_collection()

    thesaurus = {}
    for weakness in ET.parse(XML_PATH).getroot().iter():
        if local(weakness.tag) != "Weakness" or weakness.get("Status") == "Deprecated":
            continue
        cwe_id = f"CWE-{weakness.get('ID')}"
        if cwe_id not in used:
            continue
        terms = [weakness.get("Name")]
        for node in weakness.iter():
            if local(node.tag) == "Term" and node.text:
                terms.append(node.text.strip())
        thesaurus[cwe_id] = {"name": weakness.get("Name"), "terms": list(dict.fromkeys(terms))}

    OUT_PATH.write_text(json.dumps(thesaurus, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(thesaurus)} of {len(used)} CWEs in the collection found in the catalog -> '{OUT_PATH}'")
    missing = sorted(used - set(thesaurus))
    if missing:
        print("Not in catalog (categories/views/deprecated):", ", ".join(missing[:15]))


if __name__ == "__main__":
    main()