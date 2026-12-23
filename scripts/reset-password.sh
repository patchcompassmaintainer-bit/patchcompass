#!/bin/sh
# Issues a new initial password for a member without signing in, for example when the only
# administrator is locked out or forgot theirs.   ./scripts/reset-password.sh admin
set -eu
cd "$(dirname "$0")/.."
exec docker compose exec -T api python -m app.members reset "$@"
