#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"

echo "[*] Creating virtual environment at $VENV_DIR..."
python3 -m venv "$VENV_DIR"
# shellcheck source=/dev/null
source "$VENV_DIR/bin/activate"

pip install --upgrade pip
pip install -r "$ROOT_DIR/requirements.txt"
pip install -e "$ROOT_DIR"

echo "[+] Native setup complete."
echo "    Run tool inventory check:  $VENV_DIR/bin/epsilon check"
echo "    Start local stdio MCP:     $VENV_DIR/bin/epsilon mcp --local"
echo "    Start HTTP API server:     $VENV_DIR/bin/epsilon server"
echo "    Start standalone AI CLI:   $VENV_DIR/bin/epsilon chat"
