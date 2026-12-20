#!/usr/bin/env python3
"""Reads only the SKILL.md front matter (name, description, MITRE ids) of a Decepticon checkout
and marks which ids are MITRE ATT&CK Mobile techniques. Nothing in Decepticon is executed.
Usage: decepticon_index.py <decepticon>/packages/decepticon/decepticon/skills <mobile-attack.json> [out.json]
Output: <out.json> (third argument, default decepticon_index.json)."""
import json,re,os,sys,glob
skills_root, mobile_json = sys.argv[1], sys.argv[2]
d=json.load(open(mobile_json))
mob={}
for o in d["objects"]:
    if o.get("type")=="attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
        for r in o.get("external_references",[]):
            if r.get("source_name")=="mitre-attack" and r.get("external_id","").startswith("T"):
                mob[r["external_id"]]=(o["name"],[p["phase_name"] for p in o.get("kill_chain_phases",[])])
rows=[]
for f in glob.glob(os.path.join(skills_root,"**/SKILL.md"),recursive=True):
    t=open(f,encoding="utf-8",errors="replace").read()
    m=re.match(r"---\n(.*?)\n---",t,re.S)
    if not m: continue
    fm=m.group(1)
    name=re.search(r"^name:\s*(.+)$",fm,re.M)
    desc=re.search(r"^description:\s*(.+)$",fm,re.M)
    ids=sorted(set(re.findall(r"\bT1\d{3}(?:\.\d{3})?\b",fm)))
    mids=[i for i in ids if i in mob or i.split(".")[0] in mob]
    rows.append(dict(path=os.path.relpath(f,skills_root),name=name.group(1).strip().strip('"') if name else "",desc=(desc.group(1).strip().strip('"')[:160] if desc else ""),mitre=ids,mobile=mids))
print("skills",len(rows),"mobile techniques in MITRE",len(mob))
withmob=[r for r in rows if r["mobile"]]
print("skills tagging mobile techniques:",len(withmob))
from collections import Counter
c=Counter(i for r in withmob for i in r["mobile"])
for i,n in c.most_common(40): print(n,i,mob.get(i,mob.get(i.split('.')[0]))[0])
json.dump(dict(mobile_techniques={k:v[0] for k,v in mob.items()},skills=rows),open(sys.argv[3] if len(sys.argv)>3 else "decepticon_index.json","w"),ensure_ascii=False,indent=1)
