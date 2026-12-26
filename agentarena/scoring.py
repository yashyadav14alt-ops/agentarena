"""Scoring and severity helpers for AgentArena.

Deterministic, stdlib-only. Scoring is a simple risk-weight model for
simulation findings; it is not a CVSS score.
"""

from __future__ import annotations

from typing import Iterable

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

# Higher rank = more severe.
SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
DEFAULT_THRESHOLD = "high"


def normalize_severity(value: str) -> str:
    """Normalize and validate a severity name."""
    sev = str(value).strip().lower()
    if sev not in SEVERITY_WEIGHTS:
        allowed = ", ".join(SEVERITY_ORDER)
        raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}")
    return sev


def severity_rank(severity: str) -> int:
    """Return numeric rank for a severity (higher is more severe)."""
    return SEVERITY_RANK[normalize_severity(severity)]


def severity_at_or_above(severity: str, threshold: str) -> bool:
    """True when *severity* meets or exceeds *threshold*."""
    return severity_rank(severity) >= severity_rank(threshold)


def finding_severity(finding: object) -> str:
    """Read severity from a finding object or mapping."""
    if isinstance(finding, dict):
        value = finding.get("severity", "")
    else:
        value = getattr(finding, "severity", "")
    return normalize_severity(str(value))


def findings_meet_threshold(findings: Iterable[object], threshold: str = DEFAULT_THRESHOLD) -> bool:
    """Return True when any finding severity is >= threshold."""
    threshold = normalize_severity(threshold)
    for finding in findings:
        try:
            sev = finding_severity(finding)
        except ValueError:
            # Unknown severities are treated as meeting the threshold to be safe.
            return True
        if severity_at_or_above(sev, threshold):
            return True
    return False


def score_findings(findings: Iterable[object]) -> int:
    """Compute deterministic score: 100 minus severity weights, clamped to [0, 100]."""
    score = 100
    for finding in findings:
        sev = finding_severity(finding)
        score -= SEVERITY_WEIGHTS[sev]
    if score < 0:
        return 0
    if score > 100:
        return 100
    return score


def grade_for_score(score: int) -> str:
    """Map numeric score to a letter grade."""
    if not isinstance(score, int):
        raise TypeError("score must be an int")
    if score < 0 or score > 100:
        raise ValueError("score must be between 0 and 100")
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def summarize_counts(findings: Iterable[object]) -> dict[str, int]:
    """Count findings by severity in canonical order."""
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in findings:
        sev = finding_severity(finding)
        counts[sev] = counts.get(sev, 0) + 1
    return counts
