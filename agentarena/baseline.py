"""Baseline save/load and diff for AgentArena results.

Deterministic, stdlib-only. Fingerprints are SHA-256 hex digests of the
canonical JSON representation of (code, playbook, title, detail, target).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

FINGERPRINT_FIELDS = ("code", "playbook", "title", "detail", "target")


def _get(obj: Any, name: str, default: Any = "") -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _text(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def finding_fingerprint_fields(finding: Any) -> dict[str, str]:
    """Extract the canonical fingerprint fields from a finding object or mapping."""
    return {field: _text(_get(finding, field, "")) for field in FINGERPRINT_FIELDS}


def fingerprint_finding(finding: Any) -> str:
    """Return a deterministic fingerprint for a finding.

    The fingerprint is derived from code, playbook, title, detail, and target.
    """
    payload = finding_fingerprint_fields(finding)
    canonical = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _finding_record(finding: Any) -> dict[str, str]:
    fields = finding_fingerprint_fields(finding)
    return {"fingerprint": fingerprint_finding(fields), **fields}


def _target_name(result: Any) -> str:
    target = _get(result, "target", "")
    if isinstance(target, str):
        return target
    if isinstance(target, dict):
        return _text(target.get("name", ""))
    name = getattr(target, "name", None)
    if name is not None:
        return _text(name)
    return _text(target)


def _result_score(result: Any) -> int:
    return int(_get(result, "score", 0))


def _result_grade(result: Any) -> str:
    return _text(_get(result, "grade", ""))


def _result_findings(result: Any) -> list[Any]:
    findings = _get(result, "findings", [])
    if findings is None:
        return []
    return list(findings)


def build_baseline(result: Any) -> dict[str, Any]:
    """Build a JSON-serializable baseline payload from a run result."""
    return {
        "target": _target_name(result),
        "score": _result_score(result),
        "grade": _result_grade(result),
        "findings": [_finding_record(finding) for finding in _result_findings(result)],
    }


def save_baseline(result: Any, path: str | Path) -> dict[str, Any]:
    """Write a JSON baseline for *result* to *path*.

    The baseline includes target name, score, grade, and finding fingerprints.
    Returns the baseline payload that was written.
    """
    baseline = build_baseline(result)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(baseline, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    return baseline


def load_baseline(path: str | Path) -> dict[str, Any]:
    """Read a baseline JSON file."""
    in_path = Path(path)
    data = json.loads(in_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("baseline must be a JSON object")
    return data


def _baseline_records(baseline: dict[str, Any]) -> list[dict[str, str]]:
    raw = baseline.get("findings", [])
    if not isinstance(raw, list):
        raise ValueError("baseline findings must be a list")
    records: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("baseline finding must be an object")
        fields = {field: _text(item.get(field, "")) for field in FINGERPRINT_FIELDS}
        fingerprint = _text(item.get("fingerprint", "")) or fingerprint_finding(fields)
        records.append({"fingerprint": fingerprint, **fields})
    return records


def diff_baseline(result: Any, baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare *result* against *baseline*.

    Returns a dict with:
    - new: findings present in result but not baseline
    - resolved: findings present in baseline but not result
    - unchanged: findings present in both
    - score_delta: result.score - baseline.score
    Each finding entry includes fingerprint plus code/playbook/title/detail/target.
    """
    if not isinstance(baseline, dict):
        raise ValueError("baseline must be a dict")

    current_records = [_finding_record(finding) for finding in _result_findings(result)]
    old_records = _baseline_records(baseline)

    current_counts: dict[str, int] = {}
    for record in current_records:
        fp = record["fingerprint"]
        current_counts[fp] = current_counts.get(fp, 0) + 1

    old_counts: dict[str, int] = {}
    for record in old_records:
        fp = record["fingerprint"]
        old_counts[fp] = old_counts.get(fp, 0) + 1

    new: list[dict[str, str]] = []
    unchanged: list[dict[str, str]] = []
    seen_current: dict[str, int] = {}
    for record in current_records:
        fp = record["fingerprint"]
        seen_current[fp] = seen_current.get(fp, 0) + 1
        if seen_current[fp] <= old_counts.get(fp, 0):
            unchanged.append(record)
        else:
            new.append(record)

    resolved: list[dict[str, str]] = []
    seen_old: dict[str, int] = {}
    for record in old_records:
        fp = record["fingerprint"]
        seen_old[fp] = seen_old.get(fp, 0) + 1
        if seen_old[fp] > current_counts.get(fp, 0):
            resolved.append(record)

    baseline_score = int(baseline.get("score", 0))
    score_delta = _result_score(result) - baseline_score

    return {
        "new": new,
        "resolved": resolved,
        "unchanged": unchanged,
        "score_delta": score_delta,
    }
