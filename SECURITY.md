# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

If you discover a security bypass, sandbox escape, taint-tracking flaw, or argument-canonicalization bug in AgentWAF, please report it privately rather than opening a public GitHub issue.

- **Email:** `vivek.parikh@gmail.com`
- **Subject Line:** `[AgentWAF Security] Brief description`
- **What to Include:** Reproduction steps, MCP JSON-RPC payload or sandbox command, OS/Go version, and observed vs. expected behavior.

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Scope Notes

AgentWAF trusts the host operating system kernel, the compiled `agentwaf` binary, and local policy/state files under `~/.agentwaf/`. Covert timing channels and adversaries with existing root access on the host workstation are outside the threat model.
