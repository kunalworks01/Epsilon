"""Tests for epsilon.server Flask API."""

from __future__ import annotations

import sys
from unittest import mock

from epsilon.server import create_app


def test_health_and_capabilities():
    app = create_app()
    client = app.test_client()

    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "healthy"
    assert "tools_status" in data

    caps = client.get("/api/capabilities")
    assert caps.status_code == 200
    assert "/api/tools/http_audit" in caps.get_json()["endpoints"]


def test_malformed_json_returns_400_not_500():
    app = create_app()
    client = app.test_client()

    for path in ("/api/command", "/api/tools/nmap", "/api/tools/gobuster", "/api/tools/http_audit"):
        resp = client.post(path, data="not-json", content_type="application/json")
        assert resp.status_code == 400
        assert resp.get_json()["success"] is False


def test_missing_binary_returns_503_not_500():
    app = create_app()
    client = app.test_client()

    with mock.patch("epsilon.server.shutil.which", return_value=None):
        resp = client.post("/api/tools/nmap", json={"target": "127.0.0.1"})
        assert resp.status_code == 503
        assert resp.get_json()["missing_binary"] == "nmap"


def test_generic_command_and_disable_raw_shell():
    app = create_app(allow_raw_shell=True)
    client = app.test_client()

    resp = client.post("/api/command", json={"command": f"{sys.executable} -c \"print('hi')\""})
    assert resp.status_code == 200
    assert "hi" in resp.get_json()["stdout"]

    locked_app = create_app(allow_raw_shell=False)
    locked_client = locked_app.test_client()
    resp_locked = locked_client.post("/api/command", json={"command": "echo hi"})
    assert resp_locked.status_code == 403


def test_api_key_auth_enforcement():
    app = create_app(api_key="super-secret-key")
    client = app.test_client()

    assert client.get("/health").status_code == 200
    assert client.get("/api/capabilities").status_code == 401
    assert client.get("/api/capabilities", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/api/capabilities", headers={"Authorization": "Bearer super-secret-key"}).status_code == 200
    assert client.get("/api/capabilities", headers={"X-API-Key": "super-secret-key"}).status_code == 200


def test_playbooks_endpoints_and_traversal_block():
    app = create_app()
    client = app.test_client()

    listing = client.get("/api/playbooks")
    assert listing.status_code == 200
    assert "http" in listing.get_json()["protocols"]

    ok = client.get("/api/playbooks/protocols/http")
    assert ok.status_code == 200
    assert "gobuster" in ok.get_json()["content"]

    bad = client.get("/api/playbooks/unknown/http")
    assert bad.status_code == 400
