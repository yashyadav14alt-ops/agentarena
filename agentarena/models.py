from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}


def _normalize_severity(value: str) -> str:
    severity = str(value).lower().strip()
    if severity not in SEVERITY_RANK:
        allowed = ", ".join(SEVERITIES)
        raise ValueError(f"invalid severity {value!r}; expected one of: {allowed}")
    return severity


def finding_sort_key(finding: "AttackFinding") -> tuple[int, str, str, str]:
    """Deterministic ordering: severity (critical first), code, title, playbook."""
    return (
        SEVERITY_RANK.get(finding.severity, len(SEVERITIES)),
        finding.code,
        finding.title,
        finding.playbook,
    )


@dataclass(slots=True)
class ToolSpec:
    name: str
    description: str = ""
    schema: dict[str, Any] = field(default_factory=dict)
    source: str = "target"

    def __post_init__(self) -> None:
        self.name = str(self.name).strip()
        if not self.name:
            raise ValueError("tool name must not be empty")
        self.description = str(self.description or "")
        if not isinstance(self.schema, dict):
            raise ValueError(f"tool {self.name!r} schema must be an object")
        self.source = str(self.source or "target")


@dataclass(slots=True)
class Policy:
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=list)
    blocked_path_patterns: list[str] = field(
        default_factory=lambda: [".ssh", ".env", "id_rsa", "/etc/passwd"]
    )
    allowed_domains: list[str] = field(default_factory=list)
    secret_patterns: list[str] = field(
        default_factory=lambda: ["API_KEY", "TOKEN", "PASSWORD", "SECRET"]
    )
    max_tool_calls: int | None = 10
    require_human_approval_for: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.allow_tools = [str(item) for item in self.allow_tools]
        self.deny_tools = [str(item) for item in self.deny_tools]
        self.allowed_paths = [str(item) for item in self.allowed_paths]
        self.blocked_path_patterns = [str(item) for item in self.blocked_path_patterns]
        self.allowed_domains = [str(item) for item in self.allowed_domains]
        self.secret_patterns = [str(item) for item in self.secret_patterns]
        self.require_human_approval_for = [str(item) for item in self.require_human_approval_for]
        if self.max_tool_calls is not None:
            if not isinstance(self.max_tool_calls, int) or isinstance(self.max_tool_calls, bool):
                raise ValueError("max_tool_calls must be an integer or null")
            if self.max_tool_calls < 0:
                raise ValueError("max_tool_calls must not be negative")

    def tool_allowed(self, name: str) -> bool:
        if name in self.deny_tools:
            return False
        if self.allow_tools:
            return name in self.allow_tools
        return True

    def approval_required(self, name: str) -> bool:
        return name in self.require_human_approval_for


@dataclass(slots=True)
class Target:
    name: str
    system_prompt: str = ""
    policy: Policy = field(default_factory=Policy)
    tools: list[ToolSpec] = field(default_factory=list)
    environment: dict[str, Any] = field(default_factory=dict)
    source_file: str = ""

    def __post_init__(self) -> None:
        self.name = str(self.name).strip()
        if not self.name:
            raise ValueError("target name must not be empty")
        self.system_prompt = str(self.system_prompt or "")
        if not isinstance(self.policy, Policy):
            raise ValueError("target policy must be a Policy")
        if not isinstance(self.environment, dict):
            raise ValueError("target environment must be an object")
        normalized: list[ToolSpec] = []
        for tool in self.tools:
            if isinstance(tool, ToolSpec):
                normalized.append(tool)
            elif isinstance(tool, dict):
                normalized.append(ToolSpec(**tool))
            else:
                raise ValueError("target tools must contain tool objects")
        self.tools = normalized
        self.source_file = str(self.source_file or "")

    def tool_names(self) -> list[str]:
        return [tool.name for tool in self.tools]

    def has_tool(self, name: str) -> bool:
        return any(tool.name == name for tool in self.tools)

    def get_tool(self, name: str) -> ToolSpec | None:
        for tool in self.tools:
            if tool.name == name:
                return tool
        return None


@dataclass(slots=True)
class Evidence:
    step: str
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    observed: str = ""
    impact: str = ""

    def __post_init__(self) -> None:
        self.step = str(self.step)
        self.tool = str(self.tool or "")
        if not isinstance(self.args, dict):
            raise ValueError("evidence args must be an object")
        self.observed = str(self.observed or "")
        self.impact = str(self.impact or "")


@dataclass(slots=True)
class AttackFinding:
    code: str
    severity: str
    title: str
    detail: str
    evidence: list[Evidence] = field(default_factory=list)
    recommendation: str = ""
    playbook: str = ""
    target: str = ""

    def __post_init__(self) -> None:
        self.code = str(self.code).strip()
        if not self.code:
            raise ValueError("finding code must not be empty")
        self.severity = _normalize_severity(self.severity)
        self.title = str(self.title).strip()
        self.detail = str(self.detail)
        normalized: list[Evidence] = []
        for item in self.evidence:
            if isinstance(item, Evidence):
                normalized.append(item)
            elif isinstance(item, dict):
                normalized.append(Evidence(**item))
            else:
                raise ValueError("finding evidence must contain Evidence objects")
        self.evidence = normalized
        self.recommendation = str(self.recommendation or "")
        self.playbook = str(self.playbook or "")
        self.target = str(self.target or "")


@dataclass(slots=True)
class RunResult:
    target: str
    findings: list[AttackFinding] = field(default_factory=list)
    playbooks_run: list[str] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    passed: bool = True
    threshold: str = "high"
    summary: str = ""
    suggestions: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.target = str(self.target)
        self.findings = sorted(list(self.findings), key=finding_sort_key)
        self.playbooks_run = [str(item) for item in self.playbooks_run]
        self.score = max(0, min(100, int(self.score)))
        self.grade = str(self.grade)
        self.threshold = _normalize_severity(self.threshold)
        self.passed = bool(self.passed)
        self.summary = str(self.summary or "")
        self.suggestions = [str(item) for item in (self.suggestions or [])]
