"""Tests for epsilon.agent config, tool_adapter, and runner."""

from __future__ import annotations

import enum
from pathlib import Path
from types import SimpleNamespace
from typing import List, Literal, Optional
from unittest import mock

from epsilon.agent.config import load_config, resolve_provider_credentials, save_config
from epsilon.agent.runner import AgentRunner, trim_history
from epsilon.agent.tool_adapter import function_to_openai_tool


class ModeEnum(enum.Enum):
    FAST = "fast"
    DEEP = "deep"


def _sample_tool(target: str, ports: Optional[List[int]] = None, mode: ModeEnum = ModeEnum.FAST, fmt: Literal["json", "txt"] = "json") -> dict:
    """Scan a target host."""
    return {}


def test_tool_adapter_schema():
    import json

    schema = function_to_openai_tool(_sample_tool)
    json.dumps(schema)
    fn = schema["function"]
    assert fn["name"] == "_sample_tool"
    assert fn["description"] == "Scan a target host."
    assert fn["parameters"]["required"] == ["target"]
    props = fn["parameters"]["properties"]
    assert props["target"]["type"] == "string"
    assert props["ports"]["type"] == "array"
    assert props["ports"]["items"]["type"] == "integer"
    assert props["mode"]["enum"] == ["fast", "deep"]
    assert props["fmt"]["enum"] == ["json", "txt"]


def test_config_env_precedence_and_save(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "config.json"
    cfg = load_config(cfg_file)
    cfg["providers"]["openai"]["api_key"] = "file-key"
    save_config(cfg, cfg_file)

    assert resolve_provider_credentials("openai", load_config(cfg_file)) == "file-key"
    monkeypatch.setenv("OPENAI_API_KEY", "env-key-wins")
    assert resolve_provider_credentials("openai", load_config(cfg_file)) == "env-key-wins"


def test_trim_history_preserves_system():
    history = [{"role": "system", "content": "sys"}]
    for i in range(10):
        history.append({"role": "user", "content": f"u{i}"})
        history.append({"role": "assistant", "content": f"a{i}"})
    trimmed = trim_history(history, max_turns=2)
    assert trimmed[0] == {"role": "system", "content": "sys"}
    assert len(trimmed) == 5
    assert trimmed[-1]["content"] == "a9"


def test_agent_runner_litellm_tool_loop():
    def ping(host: str) -> str:
        """Ping host."""
        return f"pong:{host}"

    tool_call = SimpleNamespace(
        id="call_1",
        function=SimpleNamespace(name="ping", arguments='{"host": "127.0.0.1"}'),
    )
    first_resp = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[tool_call]))])
    second_resp = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="Done: pong:127.0.0.1", tool_calls=None))])

    fake_litellm = mock.MagicMock()
    fake_litellm.completion = mock.MagicMock(side_effect=[first_resp, second_resp])

    with mock.patch.dict("sys.modules", {"litellm": fake_litellm}):
        runner = AgentRunner(provider="litellm", model="openai/gpt-4o", tools=[ping])
        reply = runner.ask("ping localhost")

    assert "pong:127.0.0.1" in reply
    assert fake_litellm.completion.call_count == 2
