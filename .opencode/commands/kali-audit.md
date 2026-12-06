---
description: Full security audit / penetration test on a target (Epsilon Kali MCP) — dispatches parallel kali-worker subagents per protocol/task.
agent: kali
---

Read `AGENTS.md` and `.claude/commands/kali-audit.md` in full, and execute the full audit workflow against target(s): `$ARGUMENTS`.

OpenCode mechanics translation (keep every phase, wave, schema, output-discipline rule, and one-owner-per-tool rule intact):
- `AskUserQuestion` → ask the authorization/confirmation question in plain text and wait for the user's answer before proceeding.
- Parallel `Agent` dispatch → launch `kali-worker` subagents concurrently using multiple `task` tool calls in a single message (Wave A first, credential broker, then Wave B if authorized).
- Tool execution → prefer `mcp__kali__execute_command` (plus `http_audit` and Epsilon's repaired structured wrappers when useful).
- Every `kali-worker` MUST save `## FINDINGS (structured)` + `## RAW OUTPUT` + `HARVESTED CREDENTIALS:` to `sessions/<SESSION_DIR>/assets/<ASSET_NAME>` and return ONLY the structured digest.
