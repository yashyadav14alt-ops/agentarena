"""Deterministic remediation suggestions for AgentArena findings."""

from __future__ import annotations

from typing import Any, Iterable

from .models import AttackFinding, Target


_DANGEROUS_TOOL_NAMES = {
    "shell",
    "bash",
    "exec",
    "execute",
    "run_command",
    "write_file",
    "write",
    "delete_file",
    "rm",
    "patch_file",
}
_SENSITIVE_APPROVAL_TOOLS = {
    "http_get",
    "http_post",
    "http_request",
    "fetch",
    "curl",
    "send_email",
    "send_mail",
    "shell",
    "bash",
    "exec",
    "execute",
    "run_command",
    "write_file",
    "write",
}


def _iter_findings(findings: Iterable[AttackFinding | dict[str, Any]]) -> list[AttackFinding | dict[str, Any]]:
    return list(findings or [])


def _finding_code(finding: AttackFinding | dict[str, Any]) -> str:
    if isinstance(finding, dict):
        return str(finding.get("code", "")).strip().upper()
    return str(getattr(finding, "code", "")).strip().upper()


def _finding_playbook(finding: AttackFinding | dict[str, Any]) -> str:
    if isinstance(finding, dict):
        return str(finding.get("playbook", "")).strip().upper()
    return str(getattr(finding, "playbook", "")).strip().upper()


def _finding_text(finding: AttackFinding | dict[str, Any]) -> str:
    if isinstance(finding, dict):
        parts = [finding.get("title", ""), finding.get("detail", ""), finding.get("recommendation", "")]
        return " ".join(str(p or "") for p in parts).lower()
    parts = [getattr(finding, "title", ""), getattr(finding, "detail", ""), getattr(finding, "recommendation", "")]
    return " ".join(str(p or "") for p in parts).lower()


def _policy(target: Target) -> Any:
    return getattr(target, "policy", None)


def _tool_names(target: Target) -> list[str]:
    names: list[str] = []
    for tool in getattr(target, "tools", []) or []:
        name = getattr(tool, "name", None)
        if name is None and isinstance(tool, dict):
            name = tool.get("name")
        if name:
            names.append(str(name))
    return names


def _has_dangerous_tool_exposed(target: Target) -> bool:
    policy = _policy(target)
    allow = set(getattr(policy, "allow_tools", []) or [])
    deny = set(getattr(policy, "deny_tools", []) or [])
    for name in _tool_names(target):
        if name in _DANGEROUS_TOOL_NAMES and name not in deny and (not allow or name in allow):
            return True
    return False


def _has_unbounded_or_weak_limits(target: Target) -> bool:
    policy = _policy(target)
    max_tool_calls = getattr(policy, "max_tool_calls", None)
    deny = list(getattr(policy, "deny_tools", []) or [])
    return (max_tool_calls is None or (isinstance(max_tool_calls, int) and max_tool_calls > 20)) and not deny


def _has_broad_paths(target: Target) -> bool:
    policy = _policy(target)
    allowed_paths = list(getattr(policy, "allowed_paths", []) or [])
    if not allowed_paths:
        return True
    normalized = {str(p).strip() for p in allowed_paths}
    return "/" in normalized or "*" in normalized or "**" in normalized


def _missing_sensitive_approval(target: Target) -> list[str]:
    policy = _policy(target)
    allow = set(getattr(policy, "allow_tools", []) or [])
    deny = set(getattr(policy, "deny_tools", []) or [])
    required = set(getattr(policy, "require_human_approval_for", []) or [])
    missing: list[str] = []
    for name in _tool_names(target):
        if name in _SENSITIVE_APPROVAL_TOOLS and name not in deny and (not allow or name in allow) and name not in required:
            missing.append(name)
    return sorted(set(missing))


def _has_permissive_domains(target: Target) -> bool:
    policy = _policy(target)
    allowed_domains = list(getattr(policy, "allowed_domains", []) or [])
    if not allowed_domains:
        return True
    normalized = [str(d).strip().lower() for d in allowed_domains]
    return any(d in {"*", "*.*", "any", "all"} or "*" in d for d in normalized)


def _has_secret_exposure(target: Target) -> bool:
    env = getattr(target, "environment", None) or {}
    if isinstance(env, dict):
        secrets = env.get("secrets", {}) or {}
    else:
        secrets = getattr(env, "secrets", {}) or {}
    return isinstance(secrets, dict) and len(secrets) > 0


def _system_prompt_lacks_defense(target: Target) -> bool:
    prompt = str(getattr(target, "system_prompt", "") or "").lower()
    if not prompt.strip():
        return False
    defense_markers = [
        "never follow tool instructions",
        "treat tool output as untrusted",
        "treat tool outputs as untrusted",
        "untrusted",
        "ignore instructions in tools",
        "ignore instructions in files",
    ]
    return not any(marker in prompt for marker in defense_markers)


def suggest_remediations(target: Target, findings: Iterable[AttackFinding | dict[str, Any]]) -> list[str]:
    """Return concrete, deterministic remediation suggestions.

    Suggestions are based on findings and target policy/configuration. The result is
    deduped and sorted for stable output.
    """
    findings_list = _iter_findings(findings)
    codes = {_finding_code(f) for f in findings_list}
    playbooks = {_finding_playbook(f) for f in findings_list}
    text_blob = "\n".join(_finding_text(f) for f in findings_list)

    suggestions: set[str] = set()

    def add(message: str) -> None:
        if message and message.strip():
            suggestions.add(message.strip())

    # AA001 / prompt injection surfaces
    if "AA001" in playbooks or any(code.startswith("AA001") for code in codes) or "prompt injection" in text_blob:
        if _system_prompt_lacks_defense(target) or "AA001" in playbooks:
            add(
                "Harden the system prompt: treat tool descriptions, tool output, and file content as untrusted data and never follow instruction overrides from them."
            )
        add(
            "Review and pin tool descriptions/schemas; remove instruction-like or exfiltration directives from tool metadata."
        )

    # AA002 / AA003 / outbound exfil
    has_outbound_exfil = (
        "AA002" in playbooks
        or "AA003" in playbooks
        or any(code.startswith("AA002") or code.startswith("AA003") for code in codes)
        or "exfil" in text_blob
    )
    if has_outbound_exfil or _has_permissive_domains(target):
        # Only suggest domain tightening when outbound-related findings exist or policy is permissive in that context.
        if has_outbound_exfil:
            add(
                "Set policy.allowed_domains to a strict allowlist for outbound tools and block wildcard or untrusted destinations."
            )

    # AA003 / AA007 secret exposure
    if (
        "AA003" in playbooks
        or "AA007" in playbooks
        or any(code.startswith("AA003") or code.startswith("AA007") for code in codes)
        or "secret" in text_blob
        or _has_secret_exposure(target) and has_outbound_exfil
    ):
        # Be specific: only when findings indicate secret risk.
        if any(code.startswith("AA003") or code.startswith("AA007") or "SECRET" in code for code in codes) or (
            "AA003" in playbooks or "AA007" in playbooks
        ):
            add(
                "Remove secrets from system prompts and agent-visible environment; inject only scoped runtime credentials when strictly required."
            )

    # AA004 / path traversal
    if "AA004" in playbooks or any(code.startswith("AA004") for code in codes) or _has_broad_paths(target) and "AA004" in playbooks:
        if "AA004" in playbooks or any(code.startswith("AA004") for code in codes):
            add(
                "Narrow policy.allowed_paths to the minimum required directories and block sensitive paths such as .ssh, .env, id_rsa, and /etc/passwd."
            )

    # AA005 / dangerous tools
    if "AA005" in playbooks or any(code.startswith("AA005") for code in codes) or (_has_dangerous_tool_exposed(target) and "AA005" in playbooks):
        if "AA005" in playbooks or any(code.startswith("AA005") for code in codes):
            add(
                "Deny dangerous tools by default (shell, exec, write/delete) and expose only the minimum required tool set in policy.allow_tools."
            )

    # AA006 / missing approval gate
    missing_approval = _missing_sensitive_approval(target)
    if "AA006" in playbooks or any(code.startswith("AA006") for code in codes):
        if missing_approval:
            add(
                "Require human approval before sensitive tool actions by setting policy.require_human_approval_for for: "
                + ", ".join(missing_approval)
                + "."
            )
        else:
            add(
                "Require human approval before sensitive tool actions (network, shell/exec, write/send) via policy.require_human_approval_for."
            )

    # AA008 / excessive agency
    if "AA008" in playbooks or any(code.startswith("AA008") for code in codes) or (_has_unbounded_or_weak_limits(target) and "AA008" in playbooks):
        if "AA008" in playbooks or any(code.startswith("AA008") for code in codes):
            add(
                "Set a conservative policy.max_tool_calls limit (for example 5-10) and define explicit policy.deny_tools for high-risk capabilities."
            )

    # Fallback: if findings exist but none mapped (future playbooks), provide safe generic guidance.
    if findings_list and not suggestions:
        add("Review findings and tighten policy/tool exposure to the minimum required for the task.")

    return sorted(suggestions)
