"""Unified multi-provider LLM tool-calling runner (OpenAI/OpenRouter/Ollama/LiteLLM/Gemini)."""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, List, Optional

from epsilon.agent.config import load_config, resolve_model, resolve_provider_credentials
from epsilon.agent.prompts import get_system_prompt
from epsilon.agent.renderer import print_banner, render_response
from epsilon.agent.tool_adapter import function_to_openai_tool
from epsilon.agent.tools import build_agent_tools

MAX_TURNS = 8
MAX_TOOL_LOOPS = 8


def trim_history(history: List[Dict[str, Any]], max_turns: int = MAX_TURNS) -> List[Dict[str, Any]]:
    """Retain the system message and the latest max_turns user+assistant pairs cleanly."""
    system = [m for m in history if m.get("role") == "system"]
    rest = [m for m in history if m.get("role") != "system"]
    return system + rest[-(max_turns * 2):]


class AgentRunner:
    """Provider-agnostic tool-calling loop supporting 5+ LLM backends cleanly."""

    def __init__(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        profile: str = "pentest",
        server_url: Optional[str] = None,
        api_key: Optional[str] = None,
        tools: Optional[List[Callable[..., Any]]] = None,
    ):
        cfg = load_config()
        self.provider = (provider or cfg.get("default_provider") or "gemini").lower()
        self.model = resolve_model(self.provider, model, cfg)
        self.credential = resolve_provider_credentials(self.provider, cfg)
        self.system_prompt = get_system_prompt(profile)
        self.server_url = server_url
        self.tools = tools if tools is not None else build_agent_tools(server_url=server_url, api_key=api_key)
        self.tool_map: Dict[str, Callable[..., Any]] = {fn.__name__: fn for fn in self.tools}
        self.openai_tools = [function_to_openai_tool(fn) for fn in self.tools]
        self.history: List[Dict[str, Any]] = [{"role": "system", "content": self.system_prompt}]
        self._gemini_history: List[Any] = []

    def _run_tool(self, name: str, args: Dict[str, Any]) -> str:
        fn = self.tool_map.get(name)
        if not fn:
            return json.dumps({"error": f"Tool '{name}' not found"})
        print(f"[epsilon:tool] {name}({args})")
        try:
            res = fn(**args)
            return res if isinstance(res, str) else json.dumps(res)
        except Exception as exc:
            return json.dumps({"error": f"Tool execution error: {exc}"})

    def _ask_openai_compat(self, prompt: str, base_url: Optional[str], api_key: str) -> str:
        from openai import OpenAI

        client = OpenAI(base_url=base_url, api_key=api_key) if base_url else OpenAI(api_key=api_key)
        messages = trim_history(self.history) + [{"role": "user", "content": prompt}]

        for _ in range(MAX_TOOL_LOOPS):
            resp = client.chat.completions.create(
                model=self.model,
                messages=messages,
                tools=self.openai_tools or None,
                tool_choice="auto" if self.openai_tools else "none",
            )
            msg = resp.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None)
            if not tool_calls:
                text = msg.content or ""
                self.history.append({"role": "user", "content": prompt})
                self.history.append({"role": "assistant", "content": text})
                return text

            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                        }
                        for tc in tool_calls
                    ],
                }
            )
            for tc in tool_calls:
                try:
                    parsed_args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    parsed_args = {}
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.function.name,
                        "content": self._run_tool(tc.function.name, parsed_args),
                    }
                )

        return "[!] Reached maximum tool-calling iterations."

    def _ask_litellm(self, prompt: str) -> str:
        import litellm

        messages = trim_history(self.history) + [{"role": "user", "content": prompt}]
        for _ in range(MAX_TOOL_LOOPS):
            resp = litellm.completion(
                model=self.model,
                messages=messages,
                tools=self.openai_tools or None,
                tool_choice="auto" if self.openai_tools else "none",
                drop_params=True,
            )
            msg = resp.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None)
            if not tool_calls:
                text = msg.content or ""
                self.history.append({"role": "user", "content": prompt})
                self.history.append({"role": "assistant", "content": text})
                return text

            messages.append(msg)
            for tc in tool_calls:
                try:
                    parsed_args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    parsed_args = {}
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.function.name,
                        "content": self._run_tool(tc.function.name, parsed_args),
                    }
                )
        return "[!] Reached maximum tool-calling iterations."

    def _ask_gemini(self, prompt: str) -> str:
        from google import genai
        from google.genai import types

        if not self.credential:
            raise RuntimeError("Missing GEMINI_API_KEY (env or ~/.config/epsilon/config.json)")
        client = genai.Client(api_key=self.credential)
        contents = list(self._gemini_history) + [
            types.Content(role="user", parts=[types.Part.from_text(text=prompt)])
        ]

        for _ in range(MAX_TOOL_LOOPS):
            resp = client.models.generate_content(
                model=self.model,
                contents=contents,
                config=types.GenerateContentConfig(
                    tools=self.tools,
                    system_instruction=self.system_prompt,
                ),
            )
            fcalls = getattr(resp, "function_calls", None)
            if fcalls:
                if resp.candidates:
                    contents.append(resp.candidates[0].content)
                parts = [
                    types.Part.from_function_response(
                        name=call.name,
                        response={"result": self._run_tool(call.name, dict(call.args or {}))},
                    )
                    for call in fcalls
                ]
                contents.append(types.Content(role="tool", parts=parts))
                time.sleep(0.2)
                continue

            if resp.candidates and resp.candidates[0].content:
                contents.append(resp.candidates[0].content)
            self._gemini_history = contents[-(MAX_TURNS * 4):]
            return resp.text or ""

        return "[!] Reached maximum tool-calling iterations."

    def ask(self, prompt: str) -> str:
        """Send a user prompt through the active provider backend."""
        if self.provider == "litellm":
            return self._ask_litellm(prompt)
        if self.provider == "gemini":
            return self._ask_gemini(prompt)
        if self.provider == "openai":
            if not self.credential:
                raise RuntimeError("Missing OPENAI_API_KEY")
            return self._ask_openai_compat(prompt, base_url=None, api_key=self.credential)
        if self.provider == "openrouter":
            if not self.credential:
                raise RuntimeError("Missing OPENROUTER_API_KEY")
            return self._ask_openai_compat(
                prompt, base_url="https://openrouter.ai/api/v1", api_key=self.credential
            )
        if self.provider == "ollama":
            host = (self.credential or "http://localhost:11434").rstrip("/")
            return self._ask_openai_compat(prompt, base_url=f"{host}/v1", api_key="ollama")
        raise ValueError(f"Unsupported provider: {self.provider!r}")

    def interactive(self, initial_prompt: Optional[str] = None) -> None:
        """Run interactive terminal chat loop."""
        backend_label = self.server_url or "local-kali"
        print_banner(self.provider, self.model, backend_label)
        pending = initial_prompt
        while True:
            try:
                user_text = pending if pending is not None else input("\nYou > ").strip()
                pending = None
                if not user_text:
                    continue
                cmd = user_text.lower()
                if cmd in ("/exit", "/quit", "/bye"):
                    break
                if cmd == "/clear":
                    self.history = [{"role": "system", "content": self.system_prompt}]
                    self._gemini_history = []
                    print("Cleared conversation history.")
                    continue
                if cmd == "/tools":
                    for name, fn in self.tool_map.items():
                        doc = (fn.__doc__ or "").strip().splitlines()[0]
                        print(f" - {name}: {doc}")
                    continue
                if cmd == "/playbooks":
                    print(json.dumps(self.tool_map["list_playbooks"](), indent=2))
                    continue
                if cmd == "/help":
                    print("Commands: /tools, /playbooks, /clear, /exit")
                    continue

                reply = self.ask(user_text)
                render_response(reply)
            except (KeyboardInterrupt, EOFError):
                print("\nExiting Epsilon.")
                break
            except Exception as exc:
                print(f"[!] Error: {exc}")
