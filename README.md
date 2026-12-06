# Epsilon

**Epsilon** consolidates the best components of `pabpereza/kali-mcp`, `Wh0am123/MCP-Kali-Server`, and `SudoHopeX/KaliGPT` into **one unified, modular toolkit** for **authorized penetration testing, web security auditing, and defensive research**:

1. **Hardened Kali API Server & MCP Bridge** (`epsilon.server` + `epsilon.mcp_bridge`)
   - Fixes the upstream `mcp-kali-server` HTTP 500 bugs (`shutil.which` tool checks, strict JSON/400/503 responses, safe temporary Metasploit `.rc` files, process-group timeout cleanup, and bounded output truncation).
   - Works **natively on Kali Linux** (`--local`, zero Docker overhead) or **remotely/containerized** (`--server http://127.0.0.1:5000` / Streamable HTTP on `:666/mcp`).
   - Ships a **zero-dependency stdlib JSON-RPC 2.0 fallback** alongside `FastMCP`, plus prompt-injection `SAFETY_INSTRUCTIONS` and optional Bearer/`X-API-Key` authentication (`EPSILON_API_KEY`).
2. **Standalone HTTP Security Auditor** (`epsilon audit-url` / MCP `http_audit`)
   - Fast header, cookie (`Secure`/`HttpOnly`/`SameSite`), CORS, server-banner, cache-policy, redirect, and basic HTML secret/email exposure checks.
3. **Unified Multi-Provider Agentic CLI** (`epsilon chat`)
   - Single clean tool-calling runner supporting **Gemini**, **OpenAI**, **OpenRouter**, **Ollama** (offline), and **LiteLLM** (100+ providers) without duplicated per-vendor boilerplate.
   - Reads API keys from environment variables first or `~/.config/epsilon/config.json` (`0600`) — never stores credentials in the repository.
   - Connects directly to the Kali command executor, HTTP auditor, and the `knowledge/` playbook bundle.
4. **Structured Methodology & OKF Knowledge Base** (`AGENTS.md`, `knowledge/`, slash commands)
   - Two-wave **loot-before-exploit** audit workflow (`/kali-start`, `/kali-audit`, `/kali-finish`) for Claude Code, Gemini CLI, OpenCode, Cursor, Copilot, and Codex.
   - Canonical structured finding schema (`severity` + `confidence`), one-owner-per-tool deduplication, output-discipline rules, **20+ protocol playbooks** (`knowledge/protocols/`), and **tool efficiency notes** (`knowledge/tools/`).

---

## Quick Start

### Option A: Native Kali Linux (No Docker Required)

```bash
git clone https://github.com/kunalworks01/Epsilon.git
cd Epsilon

# Install dependencies in .venv and register `epsilon` CLI
bash scripts/init-native.sh
source .venv/bin/activate

# Verify installed Kali binaries & playbooks
epsilon check
```

Common native commands:

```bash
# Instant standalone HTTP security audit (no LLM required)
epsilon audit-url https://example.com

# Browse protocol and tool playbooks
epsilon playbooks
epsilon playbooks --read protocols/http

# Run local stdio MCP server (for Antigravity / Claude Desktop / Gemini CLI / Cursor)
epsilon mcp --local

# Or run the hardened HTTP API server + MCP bridge separately
epsilon server --ip 127.0.0.1 --port 5000
epsilon mcp --server http://127.0.0.1:5000

# Standalone multi-LLM CLI assistant
export GEMINI_API_KEY="..."   # or OPENAI_API_KEY / OPENROUTER_API_KEY / Ollama
epsilon chat -p gemini "Audit http://127.0.0.1:8080 following the HTTP playbook"
```

### Option B: Dockerized Kali + Streamable HTTP MCP (`:666/mcp`)

```bash
./scripts/init-docker.sh
```

`init-docker.sh` builds the Kali rolling image with 50+ pentest tools, Wordlists (`rockyou.txt` + SecLists), and Epsilon's hardened server + `supergateway`, exposing Streamable HTTP MCP at `http://localhost:666/mcp` (auto-detected by `.mcp.json`).

---

## MCP Client Configuration

| Use Case | Config Template |
|----------|-----------------|
| Docker / Streamable HTTP (`.mcp.json` default) | [`configs/mcp-http.json`](configs/mcp-http.json) |
| Native local Kali (stdio, no Docker) | [`configs/mcp-stdio-local.json`](configs/mcp-stdio-local.json) |
| Remote Kali via SSH tunnel (Claude Desktop / 5ire) | [`configs/claude-desktop.json`](configs/claude-desktop.json) |

For remote Kali access over SSH:

```bash
ssh -L 5000:127.0.0.1:5000 user@KALI_IP
python3 -m epsilon mcp --server http://127.0.0.1:5000
```

If binding `epsilon server` on a non-loopback interface, always set an API key:

```bash
export EPSILON_API_KEY="replace-with-strong-random-secret"
epsilon server --ip 0.0.0.0 --port 5000
```

---

## Agent Audit Workflow (`/kali-start`, `/kali-audit`, `/kali-finish`)

Open Claude Code, Gemini CLI, or OpenCode inside the `Epsilon/` directory (other agents follow [`AGENTS.md`](AGENTS.md)):

```text
/kali-start 10.10.10.5      # 1. Initialize session + select authorization scope
/kali-audit 10.10.10.5      # 2. Discovery + Wave A (recon/loot) + Wave B (exploitation if authorized)
/kali-finish                # 3. Verify Critical/High, compile findings.md, update knowledge/
```

Session outputs are saved under gitignored `sessions/<target>_<timestamp>/`.

---

## Repository Layout

```text
Epsilon/
├── AGENTS.md                 # Single source of truth for agent methodology & reporting schema
├── CLAUDE.md                 # Claude Code pointer to AGENTS.md
├── epsilon/                  # Core Python package
│   ├── cli.py                # Unified `epsilon` CLI entrypoint
│   ├── executor.py           # Process-group safe CommandExecutor, output capping, tool checks
│   ├── server.py             # Hardened Flask HTTP API server
│   ├── mcp_bridge.py         # FastMCP + stdlib JSON-RPC 2.0 MCP bridge (--local / --server)
│   ├── http_audit.py         # Header, cookie, CORS, cache, banner, and HTML leak auditor
│   ├── playbooks.py          # Safe knowledge/ playbook reader
│   └── agent/                # Unified multi-provider CLI (Gemini, OpenAI, OpenRouter, Ollama, LiteLLM)
├── knowledge/                # OKF knowledge base (21 protocol playbooks + tool efficiency notes)
├── .claude/commands/         # Canonical /kali-start, /kali-audit, /kali-finish runbooks
├── .gemini/commands/         # Gemini CLI slash-command adapters
├── .opencode/                # OpenCode config, agents, and synced command adapters
├── docker/                   # Kali Docker image running Epsilon's hardened server + supergateway
├── scripts/                  # Native & Docker setup helpers
├── configs/                  # Client MCP config templates
└── tests/                    # Unit test suite (`pytest`)
```

---

## Testing

```bash
pytest
```

---

## Ethical Use & Licensing

Use Epsilon **only** on systems you own, authorized lab/CTF environments, defensive research, or engagements covered by explicit written authorization. See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for license terms and upstream attributions (`kali-mcp`, `MCP-Kali-Server`, and non-commercial `KaliGPT` components).
