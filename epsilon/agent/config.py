"""Environment-first configuration and secure user-home storage (~/.config/epsilon)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "epsilon" / "config.json"

ENV_KEY_MAP = {
    "gemini": "GEMINI_API_KEY",
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "ollama": "OLLAMA_HOST",
    "litellm": "LITELLM_API_KEY",
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "default_provider": "gemini",
    "default_model": "gemini-2.5-flash",
    "providers": {
        "gemini": {
            "default_model": "gemini-2.5-flash",
            "models": ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
        },
        "openai": {
            "default_model": "gpt-4o",
            "models": ["gpt-4o", "gpt-4o-mini", "o3-mini"],
        },
        "openrouter": {
            "default_model": "qwen/qwen3-coder:free",
            "models": [
                "qwen/qwen3-coder:free",
                "meta-llama/llama-3.3-70b-instruct:free",
                "openai/gpt-4o",
                "anthropic/claude-sonnet-4",
            ],
        },
        "ollama": {
            "host": "http://localhost:11434",
            "default_model": "qwen3:8b",
            "models": ["qwen3:8b", "llama3.1", "llama3"],
        },
        "litellm": {
            "default_model": "gemini/gemini-2.5-flash",
            "models": ["gemini/gemini-2.5-flash", "openai/gpt-4o", "anthropic/claude-sonnet-4-20250514"],
        },
    },
}


def load_config(config_path: Optional[Path] = None) -> Dict[str, Any]:
    """Load user config from disk, returning defaults if missing or invalid."""
    path = config_path or DEFAULT_CONFIG_PATH
    if not path.is_file():
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return json.loads(json.dumps(DEFAULT_CONFIG))
        merged = json.loads(json.dumps(DEFAULT_CONFIG))
        merged["default_provider"] = data.get("default_provider", merged["default_provider"])
        merged["default_model"] = data.get("default_model", merged["default_model"])
        for p_name, p_cfg in data.get("providers", {}).items():
            if isinstance(p_cfg, dict):
                merged["providers"].setdefault(p_name, {}).update(p_cfg)
        return merged
    except (OSError, json.JSONDecodeError):
        return json.loads(json.dumps(DEFAULT_CONFIG))


def save_config(config: Dict[str, Any], config_path: Optional[Path] = None) -> Path:
    """Persist user config outside the repository with owner-only permissions (0600)."""
    path = config_path or DEFAULT_CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def resolve_provider_credentials(provider: str, config: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Resolve API key or Ollama host from environment first, then user config."""
    env_var = ENV_KEY_MAP.get(provider)
    if env_var:
        env_val = os.environ.get(env_var, "").strip()
        if env_val:
            return env_val

    cfg = config or load_config()
    p_cfg = cfg.get("providers", {}).get(provider, {})
    if provider == "ollama":
        return str(p_cfg.get("host") or "http://localhost:11434")
    val = str(p_cfg.get("api_key") or "").strip()
    return val or None


def resolve_model(provider: str, model: Optional[str] = None, config: Optional[Dict[str, Any]] = None) -> str:
    """Resolve the model name for a provider."""
    if model:
        return model
    cfg = config or load_config()
    p_cfg = cfg.get("providers", {}).get(provider, {})
    if p_cfg.get("default_model"):
        return str(p_cfg["default_model"])
    return str(cfg.get("default_model") or "gemini-2.5-flash")
