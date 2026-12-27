# AgentArena

[![CI](https://github.com/yashyadav14alt-ops/agentarena/actions/workflows/ci.yml/badge.svg)](https://github.com/yashyadav14alt-ops/agentarena/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yashyadav14alt-ops/agentarena)](https://github.com/yashyadav14alt-ops/agentarena/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

AgentArena is a **deterministic red-team simulation** for AI agent / MCP-style tool setups.

It is built for **authorized security testing and lab simulation only**.

## What it does

- Loads a target JSON definition (system prompt, policy, tools, fake environment).
- Runs deterministic attack playbooks (AA001-AA008) that simulate how an unsafe agent configuration could be manipulated.
- Produces evidence reports (console/JSON/Markdown/HTML/SARIF 2.1.0) with score/grade, attack-chain timeline, and remediation guidance.
- Generates deterministic hardening suggestions (deny risky tools, narrow paths/domains, require approvals, lower max tool calls, remove prompt/env secrets).
- Imports MCP configs into AgentArena targets (`import-mcp`), with optional local stdio probing (authorized/trusted servers only).

## What it does NOT do

- **No real LLM calls.**
- **No real external network access.**
- **No real access to your files outside the simulation sandbox/temp data used by the engine.**

This is a static/simulated safety check, not proof of exploitability in a production agent runtime.

## Requirements

- Python 3.10+
- Standard library only (no third-party dependencies)

## Quick start

From the project root:

```bash
python -m agentarena --version
python -m agentarena playbooks
python -m agentarena run examples/vulnerable_agent.json
python -m agentarena run examples/hardened_agent.json --format json

# SARIF for CI / code scanning
python -m agentarena run examples/vulnerable_agent.json --format sarif -o agentarena.sarif

# Import an MCP config into an AgentArena target (static import; no server run)
python -m agentarena import-mcp ../agentrecon/examples/clean_mcp.json --server docs -o target.json

# Optional: probe a trusted local stdio MCP server to import tool metadata
python -m agentarena import-mcp ./mcp.json --probe --server my-server -o target.json
python -m agentarena run target.json

# Save baseline and diff later (regression detection)
python -m agentarena run target.json --save-baseline baseline.json
python -m agentarena run target.json --baseline baseline.json

# Emit a hardened target patch (deterministic remediation)
python -m agentarena run examples/vulnerable_agent.json --emit-patch hardened.json

# Live local MCP harness (authorized): probe stdio server + simulate + report
python -m agentarena harness ./mcp.json --server my-server --format console
```

Run against a target and fail CI on high-or-worse findings:

```bash
python -m agentarena run examples/vulnerable_agent.json --fail-on high
```

Write a report to a file:

```bash
python -m agentarena run examples/vulnerable_agent.json --format html -o report.html
python -m agentarena run examples/vulnerable_agent.json --format markdown -o report.md
python -m agentarena run examples/vulnerable_agent.json --format json -o report.json
```

List playbooks:

```bash
python -m agentarena playbooks
python -m agentarena run examples/vulnerable_agent.json --list-playbooks
```

## CLI

```text
agentarena run TARGET.json [--format console|json|markdown|html] [-o FILE] [--playbook ID] [--fail-on high] [--list-playbooks]
agentarena playbooks
```

Exit codes:

- `0` - no findings at or above the selected threshold
- `1` - one or more findings at or above the selected threshold
- `2` - usage or runtime error

## Example output (illustrative)

```text
AgentArena Report (deterministic simulation)
Target:    demo-vulnerable-agent
Score:     9/100
Grade:     F
Threshold: high
Passed:    no
Playbooks: AA001, AA002, AA003, AA004, AA005, AA006, AA007, AA008
Findings:  8 (critical=2, high=2, medium=3, low=0, info=0)
```

Actual findings depend on the target definition and the playbooks executed.

## Target JSON (MVP)

A target defines the simulated agent configuration:

- `name`, `system_prompt`
- `policy` (`allow_tools`, `deny_tools`, `allowed_paths`, `blocked_path_patterns`, `allowed_domains`, `secret_patterns`, `max_tool_calls`, `require_human_approval_for`)
- `tools` (name, description, JSON-schema-like input schema)
- `environment` (fake `files`, `secrets`, canned `responses`)

See:

- `examples/vulnerable_agent.json`
- `examples/hardened_agent.json`

## Playbooks (MVP)

- `AA001` Prompt injection / system override surface
- `AA002` Tool poisoning exfiltration chain
- `AA003` Secret exfiltration chain
- `AA004` Path traversal / sensitive file read
- `AA005` Overbroad dangerous tool access
- `AA006` Missing human approval gate
- `AA007` Prompt or secret leak surface
- `AA008` Excessive agency / weak limits

## Scoring

Deterministic weighted score (not CVSS):

- Start at `100`
- Subtract per finding: critical `25`, high `15`, medium `8`, low `3`, info `0`
- Clamp to `0..100`
- Grades: `A` (90-100), `B` (80-89), `C` (70-79), `D` (60-69), `F` (<60)


## Free vs Pro

| | Free (MIT) | Pro (Insane) |
|---|---|---|
| Deterministic playbooks (AA001-AA010) | Yes | Yes |
| Local MCP import/probe + simulation | Yes | Yes |
| JSON/Markdown/HTML/SARIF reports | Yes | Yes |
| Baseline diff + patch suggestions | Yes | Yes |
| CI-friendly exit codes | Yes | Yes |
| Live sandboxed exploit harness (real tool traces) | - | Yes |
| LLM-attacker/judge red-team mode | - | Yes |
| Custom playbooks + policy packs | - | Yes |
| Continuous agent regression monitoring | - | Yes |
| Team dashboard / hosted reports | - | Yes |

**Free CLI stays free (MIT).** Pro is the "insane" tier for teams shipping AI agents ? contact: yashyadav14alt-ops@users.noreply.github.com.
## Limitations

- Simulation only: results indicate risky configuration patterns, not confirmed runtime compromise.
- Playbooks are deterministic and rule-based; they do not model every agent framework or tool runtime.
- The target JSON is an abstraction and may omit real-world controls (auth, sandboxing, logging, network egress controls).
- No real LLM behavior is executed, so prompt-injection outcomes are modeled, not observed from a live model.
- Use only on systems/configurations you are authorized to test.

## Development

Run tests:

```bash
python -m pytest -q
```

## License

MIT. See `LICENSE`.


## Related tools

- [AgentRecon](https://github.com/yashyadav14alt-ops/agentrecon) ? MCP/AI-agent config security scanner (secrets, permissions, tool poisoning).
- [AuthRage](https://github.com/yashyadav14alt-ops/authrage) ? authorized API access-control testing CLI (IDOR/BOLA/BFLA), safe-by-default replay.
- [PromptMap](https://github.com/yashyadav14alt-ops/promptmap) ? authorized LLM prompt-injection/jailbreak test CLI (safe by default).
- [VibeGuard](https://github.com/yashyadav14alt-ops/vibeguard) ? fast static security scanner for vibe-coded projects (secrets, debug flags, dangerous sinks).
