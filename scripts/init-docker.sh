#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[*] Building and starting Epsilon Kali MCP container..."
docker compose -f "$ROOT_DIR/docker/compose.yml" up -d --build

echo "[*] Waiting for MCP server to be ready..."
until curl -so /dev/null http://localhost:666/mcp 2>/dev/null; do
    sleep 1
done

echo "[+] Epsilon Kali MCP is running at http://localhost:666/mcp"
echo "    Open your AI agent in $ROOT_DIR to auto-detect .mcp.json"
