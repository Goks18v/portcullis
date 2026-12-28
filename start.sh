#!/usr/bin/env bash
# Start Portcullis at http://localhost:8787
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv ] || uv sync --no-dev
[ -f web/dist/scan.html ] || (cd web && npm ci && npm run build)
echo "Portcullis: http://localhost:${PORT:-8787}   (Ctrl+C to stop)"
exec .venv/bin/python -m portcullis.api
