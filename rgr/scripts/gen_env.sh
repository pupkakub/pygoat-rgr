#!/usr/bin/env bash
set -euo pipefail
ENV_FILE="$(cd "$(dirname "$0")/../deploy" && pwd)/.env"
if [ -f "$ENV_FILE" ]; then
  echo "exists: $ENV_FILE"
  exit 0
fi
umask 077
{
  echo "DJANGO_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))')"
  echo "CSRF_LAB_JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  echo "DJANGO_DEBUG=false"
  echo "DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1"
  echo "DJANGO_CSRF_TRUSTED_ORIGINS=http://localhost:8000,http://127.0.0.1:8000"
  echo "SSRF_ALLOWED_HOSTS=example.com,pypi.org"
} > "$ENV_FILE"
echo "created: $ENV_FILE"
