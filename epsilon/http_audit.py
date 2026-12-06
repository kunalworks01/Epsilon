"""HTTP/HTTPS security header, cookie, CORS, caching, and content analyzer."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Union
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

DEFAULT_USER_AGENT = "EpsilonWebAuditor/1.0"

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS missing - Mitigates downgrade attacks",
    "Content-Security-Policy": "CSP missing - Mitigates XSS and data injection",
    "X-Content-Type-Options": "Should be set to 'nosniff'",
    "X-Frame-Options": "Missing - Prevents clickjacking",
    "Referrer-Policy": "Missing - Controls referrer leakage",
    "Permissions-Policy": "Missing - Restricts browser features",
}

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_API_KEY_RE = re.compile(r"api[_-]?key\s*[:=]\s*['\"]?[a-zA-Z0-9_-]{24,}['\"]?", re.IGNORECASE)


def normalize_url(url: str) -> str:
    """Ensure an HTTP/HTTPS scheme is present on a target URL."""
    cleaned = url.strip()
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def _normalize_headers(headers: Optional[Union[Dict[str, str], str]]) -> Dict[str, str]:
    """Copy caller headers without mutation and parse JSON string headers if given."""
    if headers is None:
        parsed: Dict[str, str] = {}
    elif isinstance(headers, str):
        parsed = json.loads(headers) if headers.strip() else {}
    else:
        parsed = dict(headers)
    parsed.setdefault("User-Agent", DEFAULT_USER_AGENT)
    return parsed


def _audit_cookies(response: requests.Response, is_https: bool) -> tuple[list[dict[str, Any]], list[str]]:
    """Inspect cookie attributes case-insensitively."""
    cookies_out: list[dict[str, Any]] = []
    findings: list[str] = []

    for cookie in response.cookies:
        rest_lower = {str(k).lower(): v for k, v in getattr(cookie, "_rest", {}).items()}
        httponly = "httponly" in rest_lower
        samesite = rest_lower.get("samesite") or "Not Set"

        cookies_out.append(
            {
                "name": cookie.name,
                "value_preview": (
                    cookie.value[:40] + "..." if len(cookie.value) > 40 else cookie.value
                ),
                "httponly": httponly,
                "secure": bool(cookie.secure),
                "samesite": samesite,
                "domain": cookie.domain,
                "path": cookie.path,
            }
        )
        if is_https and not cookie.secure:
            findings.append(f"Cookie '{cookie.name}' missing Secure flag")
        if not httponly:
            findings.append(f"Cookie '{cookie.name}' missing HttpOnly flag")
        if samesite == "Not Set":
            findings.append(f"Cookie '{cookie.name}' missing SameSite attribute")

    return cookies_out, findings


def analyze_http_target(
    url: str,
    method: str = "GET",
    payload: Optional[Union[Dict[str, Any], str]] = None,
    headers: Optional[Union[Dict[str, str], str]] = None,
    timeout: int = 10,
    verify_tls: bool = True,
) -> Dict[str, Any]:
    """Perform structured HTTP/HTTPS security analysis on a target URL."""
    target_url = normalize_url(url)
    req_headers = _normalize_headers(headers)
    method_upper = method.upper()

    try:
        response = requests.request(
            method=method_upper,
            url=target_url,
            data=payload,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=True,
            verify=verify_tls,
        )
    except requests.RequestException as exc:
        return {
            "success": False,
            "error": str(exc),
            "request": {"url": target_url, "method": method_upper},
        }

    is_https = urlparse(response.url).scheme == "https"
    missing_headers: list[str] = []
    findings: list[str] = []

    for header, description in SECURITY_HEADERS.items():
        if header not in response.headers:
            missing_headers.append(header)
            findings.append(f"{header}: {description}")

    cookies, cookie_findings = _audit_cookies(response, is_https)
    findings.extend(cookie_findings)

    acao = response.headers.get("Access-Control-Allow-Origin")
    acac = response.headers.get("Access-Control-Allow-Credentials")
    acam = response.headers.get("Access-Control-Allow-Methods")
    if acao == "*" and str(acac).lower() == "true":
        findings.append("HIGH: CORS wildcard origin with Access-Control-Allow-Credentials: true")
    elif acao and "null" in acao.lower():
        findings.append("MEDIUM: CORS permits 'null' origin")

    server_banner = response.headers.get("Server", "")
    powered_by = response.headers.get("X-Powered-By", "")
    asp_version = response.headers.get("X-AspNet-Version", "")
    generator = response.headers.get("X-Generator", "")
    if server_banner:
        findings.append(f"Server header exposed: {server_banner}")
    if powered_by:
        findings.append(f"X-Powered-By header exposed: {powered_by}")
    if asp_version:
        findings.append(f"X-AspNet-Version header exposed: {asp_version}")

    cache_control = response.headers.get("Cache-Control", "")
    etag = response.headers.get("ETag", "")
    if "no-store" not in cache_control.lower() and "private" not in cache_control.lower():
        if "public" in cache_control.lower() or not cache_control:
            findings.append("Cache-Control lacks 'no-store' or 'private'")

    if not is_https:
        findings.append("Endpoint served over unencrypted HTTP")

    content_type = response.headers.get("Content-Type", "")
    if content_type.lower().startswith("text/html"):
        if _EMAIL_RE.search(response.text):
            findings.append("Email address detected in HTML response")
        if _API_KEY_RE.search(response.text):
            findings.append("HIGH: Potential API key pattern detected in HTML response")

    return {
        "success": True,
        "request": {
            "url": response.url,
            "method": method_upper,
            "headers": req_headers,
        },
        "response": {
            "status_code": response.status_code,
            "reason": response.reason,
            "headers": dict(response.headers),
            "content_type": content_type,
            "content_length": len(response.content),
            "redirects": [
                {"status_code": r.status_code, "location": r.headers.get("Location", "")}
                for r in response.history
            ],
            "final_url": response.url,
        },
        "security": {
            "is_https": is_https,
            "missing_headers": missing_headers,
            "cookies": cookies,
            "cors": {"acao": acao, "acac": acac, "acam": acam},
            "server": {
                "server": server_banner,
                "x_powered_by": powered_by,
                "x_aspnet_version": asp_version,
                "generator": generator,
            },
            "caching": {"cache_control": cache_control, "etag": etag},
            "findings": findings,
        },
        "body_preview": response.text[:500] if response.text else "",
    }


def fetch_web_text(
    url: str,
    timeout: int = 10,
    verify_tls: bool = True,
    max_chars: int = 20000,
) -> Dict[str, Any]:
    """Fetch an HTML/text page and extract readable text without boilerplate scripts/nav."""
    target_url = normalize_url(url)
    try:
        response = requests.get(
            target_url,
            timeout=timeout,
            headers={"User-Agent": DEFAULT_USER_AGENT},
            verify=verify_tls,
        )
    except requests.RequestException as exc:
        return {"success": False, "status_code": None, "error": str(exc), "content": None}

    if response.status_code >= 400:
        return {
            "success": False,
            "status_code": response.status_code,
            "error": f"HTTP {response.status_code}",
            "content": None,
        }

    soup = BeautifulSoup(response.content, "html.parser")
    for tag in soup(["script", "style", "noscript", "header", "footer", "nav"]):
        tag.decompose()
    text = soup.get_text(separator="\n", strip=True)
    truncated = len(text) > max_chars
    return {
        "success": True,
        "status_code": response.status_code,
        "error": None,
        "content": text[:max_chars],
        "truncated": truncated,
    }


def get_raw_response(
    url: str,
    method: str = "GET",
    payload: Optional[Union[Dict[str, Any], str]] = None,
    headers: Optional[Union[Dict[str, str], str]] = None,
    timeout: int = 10,
    full_body: bool = False,
    verify_tls: bool = True,
) -> Dict[str, Any]:
    """Retrieve raw HTTP response headers, redirects, and body preview for manual inspection."""
    target_url = normalize_url(url)
    req_headers = _normalize_headers(headers)
    method_upper = method.upper()
    try:
        response = requests.request(
            method=method_upper,
            url=target_url,
            data=payload,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=True,
            verify=verify_tls,
        )
        body_text = response.text if full_body else response.text[:2000]
        return {
            "success": True,
            "request": {"method": method_upper, "url": target_url, "headers": req_headers},
            "response": {
                "status_code": response.status_code,
                "reason": response.reason,
                "headers": dict(response.headers),
                "body": body_text,
                "content_length": len(response.content),
            },
            "redirects": len(response.history),
            "final_url": response.url,
        }
    except requests.RequestException as exc:
        return {"success": False, "error": str(exc), "request": {"url": target_url, "method": method_upper}}
