#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/configure.py >/dev/null
exec docker compose -p codesec --env-file .local/compose.env -f docker-compose.yml -f deploy/gitlab.compose.yml "$@"
