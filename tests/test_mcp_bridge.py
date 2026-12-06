"""Tests for epsilon.mcp_bridge (JSON-RPC 2.0 protocol and local/remote backends)."""

from __future__ import annotations

import json
import sys
from unittest import mock

from epsilon.mcp_bridge import (
    SAFETY_INSTRUCTIONS,
    LocalKaliBackend,
    RemoteKaliBackend,
    build_tool_handlers,
    handle_jsonrpc_message,
)


def test_jsonrpc_initialize_and_tools_list():
    backend = LocalKaliBackend()
    handlers = build_tool_handlers(backend)

    init_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        handlers,
    )
    assert init_resp["result"]["protocolVersion"] == "2025-06-18"
    assert SAFETY_INSTRUCTIONS in init_resp["result"]["instructions"]

    list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, handlers)
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"execute_command", "server_health", "http_audit", "list_playbooks", "read_playbook", "nmap_scan"} <= names


def test_jsonrpc_tool_calls():
    backend = LocalKaliBackend()
    handlers = build_tool_handlers(backend)

    health = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "server_health", "arguments": {}}},
        handlers,
    )
    assert health["result"]["isError"] is False
    parsed = json.loads(health["result"]["content"][0]["text"])
    assert parsed["status"] == "healthy"

    cmd_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "execute_command", "arguments": {"command": f"{sys.executable} -c \"print('mcp_ok')\""}},
        },
        handlers,
    )
    assert cmd_resp["result"]["isError"] is False
    assert "mcp_ok" in json.loads(cmd_resp["result"]["content"][0]["text"])["stdout"]

    unknown = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}},
        handlers,
    )
    assert unknown["result"]["isError"] is True


def test_remote_backend_passes_bearer_header():
    backend = RemoteKaliBackend("http://127.0.0.1:5000", api_key="tok123")
    mock_resp = mock.MagicMock(status_code=200)
    mock_resp.json.return_value = {"status": "healthy"}
    with mock.patch("epsilon.mcp_bridge.requests.get", return_value=mock_resp) as m_get:
        res = backend.check_health()
    assert res["status"] == "healthy"
    assert m_get.call_args[1]["headers"]["Authorization"] == "Bearer tok123"
