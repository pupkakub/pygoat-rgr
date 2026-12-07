import collections
import json
import re
import sys
from pathlib import Path

REPORTS = Path(__file__).resolve().parents[1] / "reports"


def load(phase, name):
    path = REPORTS / phase / name
    if not path.exists() or path.stat().st_size == 0:
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def bandit_line(result):
    for line in result["code"].splitlines():
        number, _, text = line.partition(" ")
        if number.isdigit() and int(number) == result["line_number"]:
            return re.sub(r"\s+", " ", text.strip())[:70]
    return ""


def bandit_keys(phase):
    data = load(phase, "bandit.json") or {"results": []}
    return collections.Counter(
        f"{r['test_id']} {r['filename']}: {bandit_line(r)}" for r in data["results"]
    )


def semgrep_keys(phase):
    data = load(phase, "semgrep.json") or {"results": []}
    return collections.Counter(
        f"{r['check_id'].split('.')[-1]} {r['path']}:{r['extra']['lines'].strip().splitlines()[0][:70]}"
        for r in data["results"]
    )


def pipaudit_keys(phase):
    data = load(phase, "pip-audit.json") or {"dependencies": []}
    return collections.Counter(
        f"{d['name']}=={d['version']} {v['id']}" for d in data["dependencies"] for v in d.get("vulns", [])
    )


def gitleaks_keys(phase):
    data = load(phase, "gitleaks.json") or []
    return collections.Counter(f"{f['RuleID']} {f['File'].replace('/src/', '')}:{f['Match'][:40]}" for f in data)


lines = []
for tool, func in [("Bandit", bandit_keys), ("Semgrep", semgrep_keys), ("pip-audit", pipaudit_keys), ("Gitleaks", gitleaks_keys)]:
    before, after = func("before"), func("after")
    fixed = before - after
    new = after - before
    lines.append(f"== {tool}: до={sum(before.values())} після={sum(after.values())} усунуто={sum(fixed.values())} нових={sum(new.values())}")
    if tool != "pip-audit":
        lines += [f"   - усунуто: {k}" for k in sorted(fixed)]
        lines += [f"   + нове:    {k}" for k in sorted(new)]
text = "\n".join(lines) + "\n"
(REPORTS / "diff_before_after.txt").write_text(text, encoding="utf-8")
sys.stdout.write(text)
