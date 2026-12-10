# Security Policy

**Maintainer:** Chaitanya Bharath Gopu (First Name: Chaitanya Bharath, Last Name: Gopu)

Please report security vulnerabilities privately via GitHub Security Advisories or `gchaitanyabharath9@gmail.com`.

## Supported versions

| Version | Supported |
|---|---|
| 0.4.x | yes |
| 0.3.x and older | no: upgrade to 0.4.0. Up to 0.3.1, a repeated JSON key can hide a blocked tool or a write query (allowed), SQL parse errors quote the SQL text, and very long SQL operator chains crash the process |

## Scope

In scope: `mcp-guard-cli` (the gate and its policy, pins and SQL checks) and the optional
`mcp-guard-mcp` server: wrong allow decisions, crashes or unbounded memory or time on hostile input,
and leaks of policy content or request data.

Out of scope: the tools being guarded, the MCP client, and deployments that do not route requests
through the gate. The server is advisory: it reports decisions and executes nothing.
