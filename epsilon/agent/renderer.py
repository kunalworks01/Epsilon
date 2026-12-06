"""Rich terminal renderer for Epsilon responses."""

from __future__ import annotations

import re
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel


def _console() -> Console:
    return Console(width=min(160, Console().width))


def print_banner(provider: str, model: str, mode: str) -> None:
    """Print startup banner for interactive agent mode."""
    console = _console()
    console.print(
        Panel(
            f"[bold cyan]Epsilon Security Assistant[/bold cyan]\n"
            f"Provider: [green]{provider}[/green] | Model: [yellow]{model}[/yellow] | Backend: [magenta]{mode}[/magenta]\n"
            f"[dim]Type /help for commands, /tools to list tools, /playbooks to browse playbooks, /exit to quit.[/dim]",
            border_style="blue",
            padding=(0, 2),
        )
    )


def render_response(text: str) -> None:
    """Render Markdown response cleanly inside a Rich panel with plain fallback."""
    cleaned = re.sub(r"\n\s*\n\s*\n", "\n\n", (text or "").strip())
    if not cleaned:
        return
    console = _console()
    try:
        md = Markdown(cleaned, code_theme="github-dark", inline_code_theme="github-dark")
        console.print(Panel(md, title="Epsilon", border_style="blue", padding=(1, 2)))
    except Exception:
        print(cleaned)
