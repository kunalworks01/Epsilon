"""Knowledge base loader for protocol and tool playbooks."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

KNOWLEDGE_ROOT = Path(__file__).resolve().parent.parent / "knowledge"


def list_playbooks(root: Path = KNOWLEDGE_ROOT) -> Dict[str, List[str]]:
    """List available protocol and tool playbooks by category."""
    result: Dict[str, List[str]] = {"protocols": [], "tools": []}
    for category in ("protocols", "tools"):
        cat_dir = root / category
        if not cat_dir.is_dir():
            continue
        result[category] = sorted(
            p.stem for p in cat_dir.glob("*.md") if p.name != "index.md"
        )
    return result


def read_playbook(category: str, name: str, root: Path = KNOWLEDGE_ROOT) -> str:
    """Safely read a protocol or tool playbook markdown file (traversal-protected)."""
    if category not in ("protocols", "tools"):
        raise ValueError(f"Invalid category '{category}'; expected 'protocols' or 'tools'.")

    clean_name = name.removesuffix(".md").strip()
    if not clean_name or "/" in clean_name or "\\" in clean_name or ".." in clean_name:
        raise ValueError(f"Invalid playbook name: {name!r}")

    cat_dir = (root / category).resolve()
    target = (cat_dir / f"{clean_name}.md").resolve()
    if target.parent != cat_dir or not target.is_file():
        raise FileNotFoundError(f"Playbook not found: {category}/{clean_name}.md")

    return target.read_text(encoding="utf-8")
