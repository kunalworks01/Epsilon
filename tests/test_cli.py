"""CLI smoke tests for epsilon.cli."""

from __future__ import annotations

import subprocess
import sys


def test_cli_check_and_playbooks():
    res = subprocess.run([sys.executable, "-m", "epsilon", "check"], capture_output=True, text=True, check=True)
    assert "Epsilon Kali Tool Inventory" in res.stdout

    pb = subprocess.run([sys.executable, "-m", "epsilon", "playbooks", "--read", "protocols/http"], capture_output=True, text=True, check=True)
    assert "HTTP/HTTPS audit playbook" in pb.stdout


def test_cli_forwards_mcp_and_server_flags():
    mcp_help = subprocess.run([sys.executable, "-m", "epsilon", "mcp", "--help"], capture_output=True, text=True, check=True)
    assert "--local" in mcp_help.stdout

    srv_help = subprocess.run([sys.executable, "-m", "epsilon", "server", "--help"], capture_output=True, text=True, check=True)
    assert "--api-key" in srv_help.stdout
