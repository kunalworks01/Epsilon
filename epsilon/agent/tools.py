"""Agent tool bindings bridging standalone LLM CLI sessions to local or remote Kali tools."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from epsilon.mcp_bridge import LocalKaliBackend, RemoteKaliBackend


def build_agent_tools(server_url: Optional[str] = None, api_key: Optional[str] = None) -> List[Callable[..., Any]]:
    """Create the typed Python tool list exposed to standalone LLM sessions."""
    backend: Any = (
        RemoteKaliBackend(server_url, api_key=api_key)
        if server_url
        else LocalKaliBackend()
    )

    def execute_kali_command(command: str, timeout: int = 180) -> Dict[str, Any]:
        """Execute a Kali Linux command with bounded timeout and output capping."""
        return backend.execute_command(command, timeout=timeout)

    def http_security_audit(url: str, method: str = "GET", timeout: int = 10) -> Dict[str, Any]:
        """Audit HTTP/HTTPS security headers, cookies, CORS, caching, and banners."""
        return backend.call_tool("http_audit", {"url": url, "method": method, "timeout": timeout})

    def fetch_web_text(url: str, timeout: int = 10) -> Dict[str, Any]:
        """Fetch a webpage and extract readable text without script/style/nav boilerplate."""
        return backend.call_tool("fetch_web_text", {"url": url, "timeout": timeout})

    def check_kali_tools() -> Dict[str, Any]:
        """Check backend health and which Kali Linux security binaries are installed."""
        return backend.check_health()

    def list_playbooks() -> Dict[str, Any]:
        """List available protocol and tool playbooks from the knowledge base."""
        return backend.list_playbooks()

    def read_playbook(category: str, name: str) -> Any:
        """Read a specific playbook ('protocols' or 'tools') from knowledge/."""
        return backend.read_playbook(category, name)

    return [
        execute_kali_command,
        http_security_audit,
        fetch_web_text,
        check_kali_tools,
        list_playbooks,
        read_playbook,
    ]
