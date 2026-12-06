---
description: Finalize the current Epsilon Kali MCP session (double-check assets, compile findings, consolidate knowledge).
agent: kali
---

Read `AGENTS.md` and `.claude/commands/kali-finish.md` in full, and execute all finalization steps.

OpenCode mechanics translation:
- If any parallel `kali-worker` child sessions are still active, wait for them before inventorying `sessions/<dir>/assets/`.
- Read ONLY each asset's `## FINDINGS (structured)` block (not full `## RAW OUTPUT` dumps unless confirming a Critical/High finding or repairing a missing block).
- `AskUserQuestion` → ask in plain text and wait for the user's answer if gaps are detected.
- Deduplicate findings by `id`, separate `unverified` hits into an appendix, update `session.md`, and consolidate generalizable tool-efficiency notes into `knowledge/` if warranted.
