"""Lexical ablation: field weights, phrase boost and severity boost of the advanced setup.

Needs a Solr with the advanced schema and collection in a core named "lex" on port 8990.
"""
import json,urllib.request,urllib.parse
from evaluate import load_qrels,metrics
from generate_qrels import QUERIES,SETUPS
q=load_qrels(); rel={k:{d for d,r in q[k].items() if r} for k in q}
base=dict(SETUPS["advanced"])
def get(t,p,extra={}):
    a={**p,"q":t,"rows":30,"wt":"json","fl":"cve_id,cvss_severity,score",**extra}
    return json.load(urllib.request.urlopen("http://localhost:8990/solr/lex/select",urllib.parse.urlencode(a).encode()))
names="cve_id summary description affected text_all".split()
V={"full":base,"flat weights":{**base,"qf":" ".join(names)},
"no phrase boost":{k:v for k,v in base.items() if k!="pf"},
"no severity boost":{k:v for k,v in base.items() if k!="bq"}}
for f in names[1:]:
    V["drop weight "+f]={**base,"qf":" ".join(x if x.split('^')[0]!=f else f for x in base["qf"].split())}
full={k:[d["cve_id"] for d in get(t,base)["response"]["docs"]] for k,t in QUERIES.items()}
for n,p in V.items():
    docs={k:get(t,p)["response"]["docs"] for k,t in QUERIES.items()}
    run={k:[d.get("cve_id") for d in v] for k,v in docs.items()}
    r={k:metrics(run[k],rel[k]) for k in run}
    sev=sum(str(d.get("cvss_severity")).strip("[]'") in("CRITICAL","HIGH") for v in docs.values() for d in v[:10])
    un=[(k,d) for k in run for d in run[k][:10] if d not in q[k]]
    un30=sum(d not in q[k] for k in run for d in run[k])
    print(f"{n:28} P10={sum(x['p10'] for x in r.values())/4:.3f} MAP={sum(x['ap'] for x in r.values())/4:.3f} sevTop10={sev}/40 changed={sum(len(set(run[k][:10])-set(full[k][:10])) for k in run)} unj10={len(un)} unj30={un30} {un[:6]}")
