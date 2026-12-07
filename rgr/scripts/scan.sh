#!/usr/bin/env bash
set -uo pipefail
PHASE="${1:?before|after}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$REPO/rgr/reports/$PHASE"
mkdir -p "$OUT"
SCOPE="pygoat introduction challenge manage.py"

echo "[1/4] SAST: Bandit 1.7.10"
docker run --rm -v "$REPO":/src:ro -v "$OUT":/out -w /src python:3.11-slim-bookworm sh -c \
  "pip install -q --disable-pip-version-check bandit==1.7.10 >/dev/null 2>&1 &&
   bandit -c /src/rgr/config/bandit.yaml -r $SCOPE -f json -o /out/bandit.json -q;
   bandit -c /src/rgr/config/bandit.yaml -r $SCOPE -f txt  -o /out/bandit.txt -q; true"

echo "[2/4] SAST: Semgrep 1.95.0 (p/python, p/django, p/secrets)"
docker run --rm -v "$REPO":/src:ro -v "$OUT":/out -w /src semgrep/semgrep:1.95.0 \
  semgrep scan --metrics=off --config p/python --config p/django --config p/secrets \
  --exclude 'migrations' --exclude 'tests*.py' --exclude 'challenge/labs' --json -o /out/semgrep.json $SCOPE >/dev/null 2>"$OUT/semgrep.log" || true

echo "[3/4] SCA: pip-audit 2.7.3 (OSV + PyPI advisory DB)"
docker run --rm -v "$REPO":/src:ro -v "$OUT":/out python:3.11-slim-bookworm sh -c \
  "pip install -q --disable-pip-version-check pip-audit==2.7.3 >/dev/null 2>&1 &&
   pip-audit -r /src/requirements.txt --no-deps --disable-pip -f json -o /out/pip-audit.json;
   pip-audit -r /src/requirements.txt --no-deps --disable-pip -f columns -o /out/pip-audit.txt; true" 2>"$OUT/pip-audit.log"

echo "[4/4] Secrets: Gitleaks 8.21.2 (робоче дерево обсягу аудиту)"
docker run --rm -v "$REPO":/src:ro -v "$OUT":/out zricethezav/gitleaks:v8.21.2 \
  detect --no-git --source /src --config /src/rgr/config/gitleaks.toml \
  --report-format json --report-path /out/gitleaks.json --redact=50 --exit-code 0 >/dev/null 2>"$OUT/gitleaks.log"

python3 -I "$REPO/rgr/scripts/summarize.py" "$OUT" | tee "$OUT/summary.txt"
