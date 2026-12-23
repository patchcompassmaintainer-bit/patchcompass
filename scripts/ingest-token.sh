#!/bin/sh
# Prints the per-asset token used for automatic reports.   ./scripts/ingest-token.sh web-01
set -eu
cd "$(dirname "$0")/.."
exec docker compose exec -T api python -m app.ingest "$@"
