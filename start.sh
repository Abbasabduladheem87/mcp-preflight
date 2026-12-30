#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "[ERROR] Node.js 20+ is required but was not found on PATH." >&2
  exit 1
fi

MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [ "$MAJOR" -lt 20 ]; then
  echo "[ERROR] Node.js 20 or newer is required. Detected: $(node -v)" >&2
  exit 1
fi

echo "Starting MCP & Agent Skill Preflight Gate Workbench..."
exec node src/server.mjs
