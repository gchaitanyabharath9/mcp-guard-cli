# Security Policy

**Maintainer:** Chaitanya Bharath Gopu (First Name: Chaitanya Bharath, Last Name: Gopu)

Please report security vulnerabilities privately through GitHub: open this repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/gchaitanyabharath9/mcp-guard-cli/security/advisories/new)). Please do not open a public issue for a suspected vulnerability.

## Supported versions

| Version | Supported |
|---|---|
| 0.5.x | yes |
| 0.4.x and older | no: upgrade to 0.5.0. Versions 0.2.0 to 0.4.0 have SQL rule bypasses (see `CHANGELOG.md`). Up to 0.3.1, a repeated JSON key can hide a blocked tool or a write query (allowed), SQL parse errors quote the SQL text, and very long SQL operator chains crash the process |

## Scope

In scope: `mcp-guard-cli` (the gate and its policy, pins and SQL checks) and the optional
`mcp-guard-mcp` server: wrong allow decisions, crashes or unbounded memory or time on hostile input,
and leaks of policy content or request data.

Out of scope: the tools being guarded, the MCP client, and deployments that do not route requests
through the gate. The server is advisory: it reports decisions and executes nothing.

## Security scanning

Last scan: 2026-12-29, on the default branch. A scan finds known patterns; it does not show that the code has no flaws.

Tools run:

- Gitleaks and TruffleHog (secrets, full history)
- Trivy and OSV-Scanner (dependencies and configuration)
- Semgrep `p/default` (static analysis)
- `cargo audit`, `cargo deny`, `cargo clippy` (Rust)
- Bandit (Python)
- Cisco Skill Scanner and NVIDIA SkillSpector, static only (agent and MCP code)
- GitHub Dependabot, secret scanning and code scanning

Known open items:

- Gitleaks and SkillSpector hits are test attack strings and saved gate output.
- Open code scanning alerts, where present, are OpenSSF Scorecard project-practice checks (review, maintenance age, fuzzing, SAST, badge), not code vulnerabilities.
- Semgrep reported 1 parse error(s), so some files were only partly analysed.

Not run: LLM red-team tools, SonarQube, SpotBugs, OWASP Dependency-Check, container image scans.
