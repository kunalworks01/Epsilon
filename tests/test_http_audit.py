"""Tests for epsilon.http_audit."""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

from epsilon.http_audit import analyze_http_target, fetch_web_text


def _make_cookie(name, value, secure=False, rest=None):
    return SimpleNamespace(
        name=name,
        value=value,
        secure=secure,
        domain="example.com",
        path="/",
        _rest=rest or {},
    )


def test_analyze_http_target_headers_cookies_cors_without_mutating_caller():
    caller_headers = {"X-Custom": "1"}
    fake_resp = SimpleNamespace(
        url="https://example.com/login",
        status_code=200,
        reason="OK",
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Server": "nginx/1.24",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
        content=b"<html>Contact admin@example.com</html>",
        text="<html>Contact admin@example.com</html>",
        history=[],
        cookies=[
            _make_cookie("session", "abc", secure=True, rest={"HttpOnly": None, "SameSite": "Lax"}),
            _make_cookie("weak", "xyz", secure=False, rest={}),
        ],
    )

    with mock.patch("epsilon.http_audit.requests.request", return_value=fake_resp):
        res = analyze_http_target("example.com/login", headers=caller_headers)

    assert caller_headers == {"X-Custom": "1"}
    assert res["success"] is True
    assert res["security"]["is_https"] is True
    findings_text = "\n".join(res["security"]["findings"])
    assert "CORS wildcard origin with Access-Control-Allow-Credentials: true" in findings_text
    assert "Cookie 'weak' missing Secure flag" in findings_text
    assert "Cookie 'weak' missing HttpOnly flag" in findings_text
    assert "Cookie 'session' missing HttpOnly" not in findings_text
    assert "Cookie 'session' missing SameSite" not in findings_text
    assert "Email address detected" in findings_text


def test_fetch_web_text_strips_boilerplate():
    html = b"<html><head><style>body{}</style></head><body><nav>Nav</nav><main>Hello Target</main><script>alert(1)</script></body></html>"
    fake_resp = SimpleNamespace(status_code=200, content=html)
    with mock.patch("epsilon.http_audit.requests.get", return_value=fake_resp):
        res = fetch_web_text("https://example.com")
    assert res["success"] is True
    assert "Hello Target" in res["content"]
    assert "alert(1)" not in res["content"]
    assert "Nav" not in res["content"]
