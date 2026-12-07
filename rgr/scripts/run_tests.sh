#!/usr/bin/env bash
set -uo pipefail
PHASE="${1:?before|after}"
IMAGE="${2:-rgr-pygoat:$PHASE}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="${3:-$REPO}"
OUT="$REPO/rgr/reports/$PHASE"
mkdir -p "$OUT"
docker run --rm --network none \
  -e DJANGO_SECRET_KEY=rgr-test-only-secret-key-0123456789abcdefghijklmnopqrstuvwxyz \
  -e CSRF_LAB_JWT_SECRET=rgr-test-only-jwt-secret-0123456789abcdefghijklmnopqrstuvwxyz \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$SRC":/app:ro -w /tmp "$IMAGE" \
  python /app/manage.py test introduction.tests_security -v 2 2>&1 | tee "$OUT/regression_tests.txt"
