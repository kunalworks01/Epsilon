#!/usr/bin/env python3
"""Unified CLI entrypoint for Epsilon."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import List, Optional

from rich.console import Console
from rich.table import Table

from epsilon import __version__
from epsilon.agent.config import ENV_KEY_MAP, load_config, save_config
from epsilon.executor import EXTENDED_TOOLS, check_tools_availability
from epsilon.http_audit import analyze_http_target
from epsilon.playbooks import list_playbooks, read_playbook


def _cmd_check(_args: argparse.Namespace) -> int:
    status = check_tools_availability(EXTENDED_TOOLS)
    playbooks = list_playbooks()
    console = Console()
    table = Table(title="Epsilon Kali Tool Inventory")
    table.add_column("Tool", style="cyan")
    table.add_column("Status")
    table.add_column("Path", style="dim")

    for name, present in status["tools_status"].items():
        path = status["tool_paths"].get(name) or "-"
        badge = "[green]available[/green]" if present else "[yellow]missing[/yellow]"
        table.add_row(name, badge, path)

    console.print(table)
    console.print(
        f"Playbooks: [cyan]{len(playbooks['protocols'])}[/cyan] protocols, "
        f"[cyan]{len(playbooks['tools'])}[/cyan] tools"
    )
    return 0


def _cmd_audit_url(args: argparse.Namespace) -> int:
    res = analyze_http_target(
        url=args.url,
        method=args.method,
        timeout=args.timeout,
        verify_tls=not args.insecure,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("success") else 1

    if not res.get("success"):
        print(f"[!] Audit failed: {res.get('error')}")
        return 1

    console = Console()
    resp = res["response"]
    sec = res["security"]
    console.print(f"[bold]URL:[/bold] {resp['final_url']}  [bold]Status:[/bold] {resp['status_code']} {resp['reason']}")
    console.print(f"[bold]HTTPS:[/bold] {sec['is_https']}  [bold]Redirects:[/bold] {len(resp['redirects'])}")
    if sec["findings"]:
        console.print("\n[bold yellow]Security Findings:[/bold yellow]")
        for item in sec["findings"]:
            console.print(f"  - {item}")
    else:
        console.print("\n[green]No header/cookie/CORS findings flagged.[/green]")
    return 0


def _cmd_playbooks(args: argparse.Namespace) -> int:
    if args.read:
        if "/" not in args.read:
            print("[!] Use <category>/<name>, e.g. protocols/http or tools/nmap")
            return 1
        cat, name = args.read.split("/", 1)
        try:
            print(read_playbook(cat, name))
            return 0
        except (ValueError, FileNotFoundError) as exc:
            print(f"[!] {exc}")
            return 1

    pb = list_playbooks()
    print("Protocols:", ", ".join(pb["protocols"]))
    print("Tools:    ", ", ".join(pb["tools"]))
    return 0


def _cmd_setup(_args: argparse.Namespace) -> int:
    cfg = load_config()
    providers = list(cfg["providers"].keys())
    print("Available providers:", ", ".join(providers))
    chosen = input(f"Default provider [{cfg['default_provider']}]: ").strip().lower() or cfg["default_provider"]
    if chosen not in cfg["providers"]:
        print(f"[!] Unknown provider: {chosen}")
        return 1

    cfg["default_provider"] = chosen
    p_cfg = cfg["providers"][chosen]
    model = input(f"Default model for {chosen} [{p_cfg.get('default_model', '')}]: ").strip()
    if model:
        p_cfg["default_model"] = model
        cfg["default_model"] = model
    else:
        cfg["default_model"] = p_cfg.get("default_model", cfg["default_model"])

    if chosen == "ollama":
        host = input(f"Ollama host [{p_cfg.get('host', 'http://localhost:11434')}]: ").strip()
        if host:
            p_cfg["host"] = host
    else:
        env_name = ENV_KEY_MAP.get(chosen, "")
        key = getpass.getpass(f"API key for {chosen} (leave blank to use ${env_name}): ").strip()
        if key:
            p_cfg["api_key"] = key

    path = save_config(cfg)
    print(f"[+] Saved configuration to {path} (mode 0600)")
    return 0


def _cmd_chat(args: argparse.Namespace) -> int:
    from epsilon.agent.runner import AgentRunner

    prompt = " ".join(args.prompt).strip() if args.prompt else None
    runner = AgentRunner(
        provider=args.provider,
        model=args.model,
        profile=args.profile,
        server_url=args.server,
        api_key=args.api_key,
    )
    if args.once and prompt:
        print(runner.ask(prompt))
        return 0
    runner.interactive(initial_prompt=prompt)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="epsilon",
        description="Epsilon — Unified Kali MCP server/bridge, HTTP security auditor, and multi-LLM pentest CLI",
    )
    parser.add_argument("-V", "--version", action="version", version=f"epsilon {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_check = sub.add_parser("check", help="Check installed Kali security binaries and playbooks")
    p_check.set_defaults(func=_cmd_check)

    p_srv = sub.add_parser("server", help="Start the hardened Kali Tools HTTP API server", add_help=False)
    p_mcp = sub.add_parser("mcp", help="Start the MCP bridge (supports --local or --server)", add_help=False)

    p_audit = sub.add_parser("audit-url", help="Run standalone HTTP/HTTPS header, cookie, and CORS audit")
    p_audit.add_argument("url", help="Target URL")
    p_audit.add_argument("--method", default="GET", help="HTTP method (default: GET)")
    p_audit.add_argument("--timeout", type=int, default=10, help="Timeout seconds")
    p_audit.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    p_audit.add_argument("--json", action="store_true", help="Output raw JSON")
    p_audit.set_defaults(func=_cmd_audit_url)

    p_pb = sub.add_parser("playbooks", help="List or display protocol and tool playbooks")
    p_pb.add_argument("--read", help="Read playbook by <category>/<name>, e.g. protocols/http")
    p_pb.set_defaults(func=_cmd_playbooks)

    p_setup = sub.add_parser("setup", help="Configure default LLM provider and API credentials (~/.config/epsilon)")
    p_setup.set_defaults(func=_cmd_setup)

    p_chat = sub.add_parser("chat", help="Launch interactive or one-shot multi-LLM security assistant")
    p_chat.add_argument("-p", "--provider", help="Provider: gemini, openai, openrouter, ollama, litellm")
    p_chat.add_argument("-m", "--model", help="Model name override")
    p_chat.add_argument("--profile", default="pentest", choices=["pentest", "web", "bounty"], help="System prompt profile")
    p_chat.add_argument("--server", help="Optional remote epsilon.server URL (defaults to local execution)")
    p_chat.add_argument("--api-key", help="Optional API key for remote epsilon.server")
    p_chat.add_argument("--once", action="store_true", help="Run a single prompt and exit")
    p_chat.add_argument("prompt", nargs="*", help="Optional initial prompt")
    p_chat.set_defaults(func=_cmd_chat)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "server":
        from epsilon.server import main as server_main

        server_main(raw_argv[1:])
        return 0
    if raw_argv and raw_argv[0] == "mcp":
        from epsilon.mcp_bridge import main as mcp_main

        mcp_main(raw_argv[1:])
        return 0

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
