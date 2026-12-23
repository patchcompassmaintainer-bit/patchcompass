#!/bin/sh
# Creates .env and fills the secrets with random values. An existing .env is left unchanged.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists; leaving it unchanged."
  exit 0
fi
chmod -R a+rX backend/catalog  # readable by the unprivileged user in the containers
umask 077
rand() { openssl rand -hex 24; }
# Assign first: a failure inside the sed arguments would not stop set -e and would write empty secrets
db=$(rand); api=$(rand); ingest=$(rand); admin=$(rand)
sed -e "s/^POSTGRES_PASSWORD=$/POSTGRES_PASSWORD=$db/" \
    -e "s/^API_TOKEN=$/API_TOKEN=$api/" \
    -e "s/^INGEST_SECRET=$/INGEST_SECRET=$ingest/" \
    -e "s/^INITIAL_ADMIN_PASSWORD=$/INITIAL_ADMIN_PASSWORD=$admin/" .env.example > .env
echo "Created .env. Sign in as the first administrator with INITIAL_ADMIN_ID and INITIAL_ADMIN_PASSWORD from it, then add members on the Members page."
