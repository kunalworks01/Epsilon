#!/usr/bin/env python3
"""Hardened Flask HTTP API server for Kali security tools and HTTP auditing."""

from __future__ import annotations

import argparse
import hmac
import logging
import os
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, request

from epsilon.executor import (
    DEFAULT_MAX_OUTPUT,
    DEFAULT_TIMEOUT,
    EXTENDED_TOOLS,
    check_tools_availability,
    execute_command,
    run_metasploit_module,
    split_args,
)
from epsilon.http_audit import analyze_http_target, fetch_web_text
from epsilon.playbooks import list_playbooks, read_playbook

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


def _parse_json_body() -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[Any, int]]]:
    """Parse JSON request body safely without raising 500 on malformed payloads."""
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return None, (jsonify({"error": "Request body must be a valid JSON object", "success": False}), 400)
    return data, None


def _run_tool_argv(
    argv: List[str],
    timeout: Optional[int] = None,
    max_output: Optional[int] = None,
    cwd: Optional[str] = None,
) -> Tuple[Any, int]:
    """Run a tool argv vector and map missing binaries cleanly to HTTP 503."""
    if not shutil.which(argv[0]):
        return (
            jsonify(
                {
                    "error": f"Required tool '{argv[0]}' is not installed on PATH",
                    "missing_binary": argv[0],
                    "success": False,
                }
            ),
            503,
        )
    result = execute_command(
        argv,
        timeout=timeout,
        max_output=max_output or DEFAULT_MAX_OUTPUT,
        cwd=cwd,
    )
    return jsonify(result), 200


def create_app(
    api_key: Optional[str] = None,
    allow_raw_shell: bool = True,
    workspace: Optional[str] = None,
) -> Flask:
    """Create and configure the Flask API application."""
    app = Flask(__name__)
    configured_key = api_key if api_key is not None else os.environ.get("EPSILON_API_KEY", "").strip()
    app.config["API_KEY"] = configured_key or None
    app.config["ALLOW_RAW_SHELL"] = allow_raw_shell
    app.config["WORKSPACE"] = workspace or os.environ.get("EPSILON_WORKSPACE") or None

    @app.before_request
    def _enforce_api_key():
        expected = app.config.get("API_KEY")
        if not expected or request.path == "/health":
            return None
        auth_header = request.headers.get("Authorization", "")
        bearer_token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
        provided = bearer_token or request.headers.get("X-API-Key", "").strip()
        if not provided or not hmac.compare_digest(provided, expected):
            return jsonify({"error": "Unauthorized", "success": False}), 401
        return None

    @app.route("/health", methods=["GET"])
    def health_check():
        status = check_tools_availability(EXTENDED_TOOLS)
        return jsonify(
            {
                "status": "healthy",
                "message": "Epsilon Kali Tools API Server is running",
                **status,
            }
        )

    @app.route("/api/capabilities", methods=["GET"])
    def capabilities():
        tools = check_tools_availability(EXTENDED_TOOLS)
        return jsonify(
            {
                "server": "epsilon-kali-api",
                "allow_raw_shell": app.config["ALLOW_RAW_SHELL"],
                "endpoints": [
                    "/health",
                    "/api/capabilities",
                    "/api/command",
                    "/api/tools/nmap",
                    "/api/tools/gobuster",
                    "/api/tools/dirb",
                    "/api/tools/nikto",
                    "/api/tools/sqlmap",
                    "/api/tools/metasploit",
                    "/api/tools/hydra",
                    "/api/tools/john",
                    "/api/tools/wpscan",
                    "/api/tools/enum4linux",
                    "/api/tools/http_audit",
                    "/api/tools/fetch_web_text",
                    "/api/playbooks",
                ],
                **tools,
            }
        )

    @app.route("/api/command", methods=["POST"])
    def generic_command():
        if not app.config["ALLOW_RAW_SHELL"]:
            return jsonify({"error": "Raw shell execution is disabled on this server", "success": False}), 403
        params, err = _parse_json_body()
        if err:
            return err
        command = params.get("command", "")
        if not isinstance(command, str) or not command.strip():
            return jsonify({"error": "Non-empty 'command' string is required", "success": False}), 400
        result = execute_command(
            command,
            timeout=params.get("timeout", DEFAULT_TIMEOUT),
            max_output=params.get("max_output", DEFAULT_MAX_OUTPUT),
            cwd=app.config["WORKSPACE"],
        )
        return jsonify(result)

    @app.route("/api/tools/nmap", methods=["POST"])
    def tool_nmap():
        params, err = _parse_json_body()
        if err:
            return err
        target = str(params.get("target", "")).strip()
        if not target:
            return jsonify({"error": "Target parameter is required", "success": False}), 400
        scan_type = str(params.get("scan_type", "-sCV"))
        ports = str(params.get("ports", "")).strip()
        additional_args = str(params.get("additional_args", "-T4 -Pn"))
        try:
            command = ["nmap"] + split_args(scan_type)
            if ports:
                command += ["-p", ports]
            command += split_args(additional_args)
            command.append(target)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/gobuster", methods=["POST"])
    def tool_gobuster():
        params, err = _parse_json_body()
        if err:
            return err
        url = str(params.get("url", "")).strip()
        mode = str(params.get("mode", "dir")).strip()
        wordlist = str(params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not url:
            return jsonify({"error": "URL parameter is required", "success": False}), 400
        if mode not in ("dir", "dns", "fuzz", "vhost"):
            return jsonify({"error": f"Invalid mode '{mode}'. Must be one of: dir, dns, fuzz, vhost", "success": False}), 400
        try:
            command = ["gobuster", mode, "-u", url, "-w", wordlist] + split_args(additional_args)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/dirb", methods=["POST"])
    def tool_dirb():
        params, err = _parse_json_body()
        if err:
            return err
        url = str(params.get("url", "")).strip()
        wordlist = str(params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not url:
            return jsonify({"error": "URL parameter is required", "success": False}), 400
        try:
            command = ["dirb", url, wordlist] + split_args(additional_args)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/nikto", methods=["POST"])
    def tool_nikto():
        params, err = _parse_json_body()
        if err:
            return err
        target = str(params.get("target", "")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not target:
            return jsonify({"error": "Target parameter is required", "success": False}), 400
        try:
            command = ["nikto", "-h", target] + split_args(additional_args)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/sqlmap", methods=["POST"])
    def tool_sqlmap():
        params, err = _parse_json_body()
        if err:
            return err
        url = str(params.get("url", "")).strip()
        data = str(params.get("data", "")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not url:
            return jsonify({"error": "URL parameter is required", "success": False}), 400
        try:
            command = ["sqlmap", "-u", url, "--batch"]
            if data:
                command += ["--data", data]
            command += split_args(additional_args)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/metasploit", methods=["POST"])
    def tool_metasploit():
        params, err = _parse_json_body()
        if err:
            return err
        module = str(params.get("module", "")).strip()
        options = params.get("options") or {}
        if not module:
            return jsonify({"error": "Module parameter is required", "success": False}), 400
        if not isinstance(options, dict):
            return jsonify({"error": "Options must be a JSON object", "success": False}), 400
        if not shutil.which("msfconsole"):
            return jsonify({"error": "Required tool 'msfconsole' is not installed on PATH", "success": False}), 503
        try:
            result = run_metasploit_module(module, options=options, timeout=params.get("timeout"))
            return jsonify(result)
        except ValueError as exc:
            return jsonify({"error": str(exc), "success": False}), 400

    @app.route("/api/tools/hydra", methods=["POST"])
    def tool_hydra():
        params, err = _parse_json_body()
        if err:
            return err
        target = str(params.get("target", "")).strip()
        service = str(params.get("service", "")).strip()
        username = str(params.get("username", "")).strip()
        username_file = str(params.get("username_file", "")).strip()
        password = str(params.get("password", "")).strip()
        password_file = str(params.get("password_file", "")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not target or not service:
            return jsonify({"error": "Target and service parameters are required", "success": False}), 400
        if not (username or username_file) or not (password or password_file):
            return jsonify({"error": "Username/username_file and password/password_file are required", "success": False}), 400
        try:
            command = ["hydra", "-t", "4", "-f"]
            if username:
                command += ["-l", username]
            else:
                command += ["-L", username_file]
            if password:
                command += ["-p", password]
            else:
                command += ["-P", password_file]
            command += [target, service] + split_args(additional_args)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/john", methods=["POST"])
    def tool_john():
        params, err = _parse_json_body()
        if err:
            return err
        hash_file = str(params.get("hash_file", "")).strip()
        wordlist = str(params.get("wordlist", "/usr/share/wordlists/rockyou.txt")).strip()
        fmt = str(params.get("format", "")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not hash_file:
            return jsonify({"error": "hash_file parameter is required", "success": False}), 400
        try:
            command = ["john"]
            if fmt:
                command.append(f"--format={fmt}")
            if wordlist:
                command.append(f"--wordlist={wordlist}")
            command += split_args(additional_args)
            command.append(hash_file)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/wpscan", methods=["POST"])
    def tool_wpscan():
        params, err = _parse_json_body()
        if err:
            return err
        url = str(params.get("url", "")).strip()
        additional_args = str(params.get("additional_args", ""))
        if not url:
            return jsonify({"error": "URL parameter is required", "success": False}), 400
        try:
            command = ["wpscan", "--url", url] + split_args(additional_args)
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/enum4linux", methods=["POST"])
    def tool_enum4linux():
        params, err = _parse_json_body()
        if err:
            return err
        target = str(params.get("target", "")).strip()
        additional_args = str(params.get("additional_args", "-a"))
        if not target:
            return jsonify({"error": "Target parameter is required", "success": False}), 400
        try:
            command = ["enum4linux"] + split_args(additional_args) + [target]
        except ValueError as exc:
            return jsonify({"error": f"Invalid argument syntax: {exc}", "success": False}), 400
        return _run_tool_argv(command, params.get("timeout"), params.get("max_output"), app.config["WORKSPACE"])

    @app.route("/api/tools/http_audit", methods=["POST"])
    def tool_http_audit():
        params, err = _parse_json_body()
        if err:
            return err
        url = str(params.get("url", "")).strip()
        if not url:
            return jsonify({"error": "URL parameter is required", "success": False}), 400
        return jsonify(
            analyze_http_target(
                url=url,
                method=str(params.get("method", "GET")),
                payload=params.get("payload"),
                headers=params.get("headers"),
                timeout=int(params.get("timeout", 10)),
                verify_tls=bool(params.get("verify_tls", True)),
            )
        )

    @app.route("/api/tools/fetch_web_text", methods=["POST"])
    def tool_fetch_web_text():
        params, err = _parse_json_body()
        if err:
            return err
        url = str(params.get("url", "")).strip()
        if not url:
            return jsonify({"error": "URL parameter is required", "success": False}), 400
        return jsonify(
            fetch_web_text(
                url=url,
                timeout=int(params.get("timeout", 10)),
                verify_tls=bool(params.get("verify_tls", True)),
            )
        )

    @app.route("/api/playbooks", methods=["GET"])
    def api_list_playbooks():
        return jsonify(list_playbooks())

    @app.route("/api/playbooks/<category>/<name>", methods=["GET"])
    def api_read_playbook(category: str, name: str):
        try:
            content = read_playbook(category, name)
            return jsonify({"category": category, "name": name, "content": content})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404

    return app


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the Epsilon Kali Tools HTTP API Server")
    parser.add_argument("--ip", type=str, default="127.0.0.1", help="Bind IP address (default: 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("API_PORT", "5000")),
        help="Bind port (default: 5000)",
    )
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode")
    parser.add_argument("--api-key", type=str, default=None, help="Optional API key (or set EPSILON_API_KEY)")
    parser.add_argument(
        "--disable-raw-shell",
        action="store_true",
        help="Disable /api/command generic shell endpoint and allow only structured tool endpoints",
    )
    parser.add_argument("--workspace", type=str, default=None, help="Working directory for executed commands")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = parse_args(argv)
    if args.debug:
        logger.setLevel(logging.DEBUG)
    effective_key = args.api_key or os.environ.get("EPSILON_API_KEY", "").strip()
    if args.ip not in ("127.0.0.1", "::1", "localhost") and not effective_key:
        logger.warning(
            "Binding to non-loopback address %s without --api-key / EPSILON_API_KEY is insecure!",
            args.ip,
        )
    app = create_app(
        api_key=effective_key or None,
        allow_raw_shell=not args.disable_raw_shell,
        workspace=args.workspace,
    )
    logger.info("Starting Epsilon Kali Tools API Server on %s:%s", args.ip, args.port)
    app.run(host=args.ip, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
