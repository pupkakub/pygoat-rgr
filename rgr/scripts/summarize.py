import collections
import json
import os
import sys

out = sys.argv[1]


def load(name):
    p = os.path.join(out, name)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


print(f"=== Зведення: {os.path.basename(out)} ===")
b = load("bandit.json")
if b:
    res = b["results"]
    sev = collections.Counter(r["issue_severity"] for r in res)
    print(f"Bandit: {len(res)} знахідок  " + ", ".join(f"{k}={v}" for k, v in sorted(sev.items())))
    for (tid, name), n in collections.Counter((r["test_id"], r["test_name"]) for r in res).most_common():
        print(f"   {tid} {name}: {n}")
s = load("semgrep.json")
if s:
    res = s["results"]
    print(f"Semgrep: {len(res)} знахідок")
    for rid, n in collections.Counter(r["check_id"].split(".")[-1] for r in res).most_common():
        print(f"   {rid}: {n}")
p = load("pip-audit.json")
if p:
    deps = [d for d in p["dependencies"] if d.get("vulns")]
    nv = sum(len(d["vulns"]) for d in deps)
    print(f"pip-audit: {nv} вразливостей у {len(deps)} пакетах")
    for d in deps:
        print(f"   {d['name']}=={d['version']}: {len(d['vulns'])} -> fix: "
              + ", ".join(sorted({v for x in d['vulns'] for v in x.get('fix_versions', [])[:1]})))
g = load("gitleaks.json")
if g is not None:
    print(f"Gitleaks: {len(g)} знахідок")
    for f in g:
        print(f"   {f['RuleID']}: {f['File']}:{f['StartLine']}")
