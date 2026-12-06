#!/bin/bash
set -e

echo "[*] Starting Epsilon Kali API server on 127.0.0.1:5000..."
python3 -m epsilon.server --ip 127.0.0.1 --port 5000 --workspace /tmp/workspace &

echo "[*] Waiting for Epsilon Kali API server..."
until curl -sf http://127.0.0.1:5000/health > /dev/null 2>&1; do
    sleep 1
done
echo "[+] Epsilon Kali API server is ready"

echo "[*] Starting MCP gateway on port 8000..."
exec supergateway \
    --stdio "python3 -m epsilon.mcp_bridge --server http://127.0.0.1:5000" \
    --port 8000 \
    --cors \
    --outputTransport streamableHttp
