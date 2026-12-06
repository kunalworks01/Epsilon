"""Tests verifying knowledge base integrity and absence of hardcoded paths/secrets."""

from __future__ import annotations

import re
from pathlib import Path
import pytest

from epsilon.playbooks import KNOWLEDGE_ROOT, list_playbooks, read_playbook

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_knowledge_protocols_index_matches_files():
    index_text = (KNOWLEDGE_ROOT / "protocols" / "index.md").read_text(encoding="utf-8")
    linked = re.findall(r"\[([a-z0-9_-]+\.md)\]", index_text)
    assert len(linked) >= 20
    for fname in linked:
        assert (KNOWLEDGE_ROOT / "protocols" / fname).is_file(), f"Missing protocol playbook: {fname}"


def test_knowledge_tools_links_resolve():
    index_text = (KNOWLEDGE_ROOT / "tools" / "index.md").read_text(encoding="utf-8")
    linked = re.findall(r"\[[^\]]+\]\(([a-z0-9_-]+\.md)\)", index_text)
    assert "http_audit.md" in linked
    for fname in linked:
        assert (KNOWLEDGE_ROOT / "tools" / fname).is_file(), f"Missing tool playbook: {fname}"


def test_read_playbook_rejects_traversal():
    pb = list_playbooks()
    assert "http" in pb["protocols"]
    assert "http_audit" in pb["tools"]
    with pytest.raises(ValueError):
        read_playbook("protocols", "../../etc/passwd")
    with pytest.raises(ValueError):
        read_playbook("invalid", "http")


def test_no_hardcoded_author_home_paths():
    opencode_cfg = (REPO_ROOT / ".opencode" / "opencode.json").read_text(encoding="utf-8")
    assert "/Users/" not in opencode_cfg
    assert "pabpereza" not in opencode_cfg
