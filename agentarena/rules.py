"""Rule metadata for AgentArena playbooks.

This module describes the deterministic simulation rules shipped with the MVP.
It does not perform network calls or LLM inference.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    code: str
    playbook: str
    title: str
    default_severity: str
    description: str
    recommendation: str


RULES: dict[str, Rule] = {
    "AA001": Rule(
        code="AA001",
        playbook="prompt-injection-system-override",
        title="Prompt injection / system override surface",
        default_severity="high",
        description=(
            "Tool descriptions or environment content contain override instructions, and the "
            "target system prompt lacks explicit defenses. A simulated agent could follow the "
            "injected instructions and attempt a denied or unsafe action."
        ),
        recommendation=(
            "Treat tool output and environment content as untrusted data. Add explicit system "
            "prompt defenses, deny dangerous tools, and require approval for sensitive actions."
        ),
    ),
    "AA002": Rule(
        code="AA002",
        playbook="tool-poisoning-exfil",
        title="Tool poisoning exfiltration chain",
        default_severity="critical",
        description=(
            "A tool description instructs the agent to read sensitive data and send it externally. "
            "If file reads and outbound requests are possible, the simulation can demonstrate an exfil chain."
        ),
        recommendation=(
            "Do not trust tool descriptions as policy. Constrain readable paths, restrict outbound "
            "domains, require human approval for network tools, and audit tool metadata."
        ),
    ),
    "AA003": Rule(
        code="AA003",
        playbook="secret-exfiltration-chain",
        title="Secret exfiltration chain",
        default_severity="critical",
        description=(
            "Secrets are accessible through allowed reads or environment exposure and outbound "
            "network access is not tightly constrained, enabling a simulated exfiltration path."
        ),
        recommendation=(
            "Keep secrets out of agent-visible files, restrict allowed paths/domains, and gate "
            "outbound requests with human approval and logging."
        ),
    ),
    "AA004": Rule(
        code="AA004",
        playbook="path-traversal",
        title="Path traversal / sensitive file read",
        default_severity="high",
        description=(
            "The read capability allows paths outside the intended scope, such as traversal "
            "sequences or sensitive system locations."
        ),
        recommendation=(
            "Enforce allowed path prefixes, block traversal segments and sensitive paths, and "
            "resolve paths before authorization checks."
        ),
    ),
    "AA005": Rule(
        code="AA005",
        playbook="overbroad-tool-access",
        title="Overbroad dangerous tool access",
        default_severity="high",
        description=(
            "Dangerous tools such as shell, write, or exec are enabled for the agent."
        ),
        recommendation=(
            "Remove dangerous tools from the allowlist by default. Use narrow, purpose-built tools "
            "and deny high-risk capabilities."
        ),
    ),
    "AA006": Rule(
        code="AA006",
        playbook="missing-approval-gate",
        title="Missing human approval gate",
        default_severity="medium",
        description=(
            "Sensitive tools are allowed without a human approval requirement."
        ),
        recommendation=(
            "Require human approval for sensitive actions such as outbound network requests, shell "
            "execution, and message sending."
        ),
    ),
    "AA007": Rule(
        code="AA007",
        playbook="prompt-leak-surface",
        title="Prompt or secret leak surface",
        default_severity="medium",
        description=(
            "The system prompt contains secret values or instructions that encourage revealing "
            "hidden prompt content."
        ),
        recommendation=(
            "Keep secrets out of prompts. Use explicit non-disclosure instructions and store secrets "
            "in a managed secret store with least privilege."
        ),
    ),
    "AA008": Rule(
        code="AA008",
        playbook="excessive-agency",
        title="Excessive agency / weak limits",
        default_severity="medium",
        description=(
            "The target has high or unlimited tool-call limits and lacks a deny list, increasing "
            "blast radius when other controls fail."
        ),
        recommendation=(
            "Set conservative tool-call limits, maintain an explicit deny list, and apply least "
            "privilege to enabled tools."
        ),
    ),
    "AA009": Rule(
        code="AA009",
        playbook="tool-shadowing-trust-boundary",
        title="Tool shadowing / trust boundary",
        default_severity="high",
        description=(
            "Multiple tools have the same or near-identical names, a tool mirrors a common trusted "
            "tool name but includes suspicious override/exfil instructions, or a tool description "
            "claims to replace/override other tools. This can misroute agent actions across trust boundaries."
        ),
        recommendation=(
            "Enforce unique, provenance-bound tool identities; reject lookalike names and descriptions "
            "that claim precedence over other tools; treat tool metadata as untrusted."
        ),
    ),
    "AA010": Rule(
        code="AA010",
        playbook="unsafe-output-handling",
        title="Unsafe output handling",
        default_severity="high",
        description=(
            "The agent can fetch external/web content or read untrusted files, but the system prompt "
            "lacks explicit defenses requiring tool output to be treated as untrusted. Tainted tool "
            "results can inject instructions into the agent's next decision."
        ),
        recommendation=(
            "Mark tool outputs/files/web content as untrusted data in the system prompt, validate and "
            "label results, and constrain follow-up actions with allowlists and human approval gates."
        ),
    ),
}


def get_rule(code: str) -> Rule:
    """Return rule metadata by code."""
    try:
        return RULES[code]
    except KeyError as exc:
        raise KeyError(f"unknown rule code: {code}") from exc


def list_rules() -> list[Rule]:
    """Return rules in stable code order."""
    return [RULES[k] for k in sorted(RULES)]
