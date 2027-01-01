#!/usr/bin/env bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"
"$PYTHON" -m pip install -e .

if [[ "${1:-}" == "--dry-run" ]]; then
  "$PYTHON" -m keyvault.cli plugin validate
  "$PYTHON" -m keyvault.cli plugin install --harness generic --dry-run
  exit 0
fi

# kv init prompts in the terminal when KEYVAULT_PASSWORD is not already set.
"$PYTHON" -m keyvault.cli init
"$PYTHON" -m keyvault.cli plugin install --harness generic
"$PYTHON" -m keyvault.cli doctor
