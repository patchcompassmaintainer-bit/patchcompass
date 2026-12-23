#!/bin/sh
# Checks that the version is the same everywhere it is written. Run by CI.   ./scripts/check-version.sh
set -eu
cd "$(dirname "$0")/.."
app=$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' backend/app/__init__.py)
project=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' backend/pyproject.toml | head -n 1)
web=$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' frontend/package.json)
weblock=$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' frontend/package-lock.json | head -n 1)
changelog=$(sed -n 's/^## \[\([^]]*\)\].*/\1/p' CHANGELOG.md | head -n 1)
echo "backend/app/__init__.py=$app backend/pyproject.toml=$project frontend/package.json=$web frontend/package-lock.json=$weblock CHANGELOG.md=$changelog"
[ -n "$app" ] && [ "$app" = "$project" ] && [ "$app" = "$web" ] && [ "$app" = "$weblock" ] && [ "$app" = "$changelog" ] || {
  echo "The versions differ: set the same version in all five places." >&2
  exit 1
}
