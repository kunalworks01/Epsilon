---
type: Tool Playbook
title: http_audit — fast header, cookie, CORS, and leak check
description: Zero-subprocess HTTP/HTTPS security audit tool built into Epsilon (CLI and MCP).
tags: [http, https, web, headers, cookies, cors]
timestamp: 2026-12-06T00:00:00Z
---

# What works well

- Run `http_audit` (MCP tool) or `epsilon audit-url <url>` at the start of any web engagement before launching heavier scanners.
- Checks HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, cookie flags (`Secure`, `HttpOnly`, `SameSite` case-insensitively), CORS wildcards/`null` origin, server banners, `Cache-Control`, redirects, and obvious email/API-key patterns in HTML.
- Runs in milliseconds without hitting rate limits or spawning external binaries.

# Pitfalls

- Only inspects the single URL requested (plus redirects); pair with `gobuster`/`ffuf`, `nikto`, and `nuclei` for full path and template coverage.
- Self-signed lab certificates require `--insecure` in CLI (`verify_tls=False` in Python).
