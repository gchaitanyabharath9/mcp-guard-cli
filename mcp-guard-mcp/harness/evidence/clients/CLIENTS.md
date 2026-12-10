# Real-client verification (2026-12-09)

Server: `mcp-guard-mcp` 0.1.0 release build, policy `policies/example.yaml`. Each client launched the
server through `tap.py`, a transparent stdio relay that logs both directions. Config was passed per
invocation (`--mcp-config`, `-c`) or project-local (`C:/tmp/mcp-e2e/.gemini/settings.json`). No global
client configuration was changed.

| Client | Negotiated | Discovery | Tool calls | Result |
|---|---|---|---|---|
| Codex CLI 0.162.1 | 2025-06-18 (initialize) | tools/list, 4 tools | 5 tools/call, all answered, 0 isError | PASS |
| Claude Code 2.1.319 | 2026-07-28 (`server/discover` probe, then tools/list) | tools/list answered | none: the CLI's login has expired (`claude auth login` needed) | BLOCKED (owner re-auth) |
| Gemini CLI 0.21.3 | 2025-11-25 (initialize) | tools/list answered | none: no Gemini auth method configured | BLOCKED (owner auth config) |

Codex reported, per call: exec_shell deny TOOL_BLOCKLISTED; query_db deny SQL_RELATION_NOT_ALLOWLISTED;
validate_policy valid=false; inspect_tool_schema deny PINS_NONE_CONFIGURED (core `evaluate_tools_list`
denies when no pins are configured; `list_status` separately reports the allowlist position).

What this shows: three real clients complete the handshake with three different protocol versions and
discover the four tools; one client drove all five calls end to end. What it does not show: enforcement.
The server is advisory; a model reading a "deny" and not proceeding is model behaviour, not a control.

## Audit re-run (2026-12-10)

During the post-implementation audit, Codex CLI 0.162.1 was run again with the same prompt and
per-invocation `-c mcp_servers.guard.*` config against the `cli/yaml-saphyr` server build (core 0.4.0,
commit 86211d0). It negotiated 2025-06-18 and made 5 tools/call, 0 isError; results matched the table
above. Files: `codex-0.162.1-at-86211d0.tap.log`, `codex-0.162.1-at-86211d0.answer.txt` (client config
warnings removed). Claude Code (`loggedIn: false`) and Gemini (no auth) remained BLOCKED.

The `*.tap.log` files were untracked before this date because the root `.gitignore` ignores `*.log`;
the `.gitignore` in this folder re-includes them.

## Final 0.4.0 run (2026-12-10)

Server: `mcp-guard-mcp` 0.1.0 release build with core 0.4.0, including the security-review fixes
(repeated-key rejection, value-free errors, reserved cancelled ids, depth limit), server info
(title, description, website) and tool schemas without `$schema`. Same prompt (`prompt.txt`), same
relay (`tap.py`), config passed per invocation or project-local in a scratch folder; no global
client configuration was changed.

| Client | Negotiated | Discovery | Tool calls | Result |
|---|---|---|---|---|
| Claude Code 2.1.319 | 2026-07-28 (`server/discover`) | tools/list | 5 tools/call, all answered, 0 isError | PASS |
| Codex CLI 0.162.1 | 2025-06-18 (initialize) | tools/list | 5 tools/call, all answered, 0 isError | PASS |
| Gemini CLI 0.21.3 (`gemini-3.5-flash-lite`, API key) | 2025-11-25 (initialize) | tools/list | 5 tools/call, all answered, 0 isError | PASS |

All three reported: exec_shell deny TOOL_BLOCKLISTED; query_db deny SQL_RELATION_NOT_ALLOWLISTED;
validate_policy valid=false; inspect_tool_schema deny PINS_NONE_CONFIGURED; get_guard_status
mode advisory.

**Defect found and fixed in this run.** On the first Gemini attempt, only `get_guard_status` and one
`check_tool_call` reached the server; Gemini refused the others client-side with "no schema with key
or ref https://json-schema.org/draft/2020-12/schema". The server's input schemas declared `$schema`
(added by schemars); Gemini CLI 0.21.3's validator does not know that dialect. The server now omits
`$schema` (2020-12 is the MCP default), a test asserts it, and all three clients were re-run on the
fixed build with the results above.

Gemini notes: the CLI's default models (`gemini-2.5-pro`, `gemini-2.5-flash-lite`) are no longer
offered to new API users, so the model was named with `-m`; one attempt on `gemini-3.8-flash`
failed with a 503 (provider capacity) before the server was called. Google login was not usable
(Workspace account requires a Cloud project); an API key from the owner's environment was used for
the run only and appears in no log (checked). Files: `*-at-0.4.0-final.*`,
`gemini-project-settings-0.4.0-final.json` (paths shortened).
