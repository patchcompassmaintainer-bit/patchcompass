#!/bin/sh
# Runs the MCP server, which lets Claude and other assistants read PatchCompass, inside the running api container.
#   claude mcp add --scope user patchcompass -- /absolute/path/scripts/mcp.sh
set -eu
# PATH can be minimal when started from a desktop app
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
cd "$(dirname "$0")/.."
exec docker compose exec -T api python -m app.mcp_server
