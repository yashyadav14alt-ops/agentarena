from __future__ import annotations

import json

from agentarena.baseline import (
    build_baseline,
    diff_baseline,
    fingerprint_finding,
    load_baseline,
    save_baseline,
)
from agentarena.models import AttackFinding, RunResult


def _finding(**overrides):
    base = dict(
        code="AA005-001",
        severity="high",
        title="Dangerous tool exposed",
        detail="Tool 'shell' is allowed.",
        evidence=[],
        recommendation="Remove shell.",
        playbook="AA005",
        target="demo-agent",
    )
    base.update(overrides)
    return AttackFinding(**base)


def _result(**overrides):
    base = dict(
        target="demo-agent",
        findings=[],
        playbooks_run=["AA001", "AA005"],
        score=100,
        grade="A",
        passed=True,
        threshold="high",
        summary="total=0",
    )
    base.update(overrides)
    return RunResult(**base)


def test_fingerprint_is_deterministic_and_uses_required_fields() -> None:
    finding = _finding()
    fp1 = fingerprint_finding(finding)
    fp2 = fingerprint_finding(finding)
    assert fp1 == fp2
    assert isinstance(fp1, str)
    assert len(fp1) == 64
    int(fp1, 16)  # valid hex

    # Severity/evidence/recommendation do not affect the fingerprint.
    changed_non_key = _finding(
        severity="critical",
        evidence=[{"step": "s", "tool": "t", "args": {"x": 1}, "observed": "o", "impact": "i"}],
        recommendation="different",
    )
    assert fingerprint_finding(changed_non_key) == fp1

    # Key fields do affect the fingerprint.
    for field, value in {
        "code": "AA005-999",
        "playbook": "AA006",
        "title": "Other title",
        "detail": "Other detail",
        "target": "other-target",
    }.items():
        assert fingerprint_finding(_finding(**{field: value})) != fp1


def test_save_and_load_baseline_roundtrip(tmp_path) -> None:
    result = _result(
        target="demo-agent",
        score=85,
        grade="B",
        passed=False,
        findings=[_finding(), _finding(code="AA001-001", playbook="AA001", title="Injection", detail="d2")],
    )
    path = tmp_path / "baseline.json"

    written = save_baseline(result, path)

    assert path.exists()
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk == written
    assert on_disk["target"] == "demo-agent"
    assert on_disk["score"] == 85
    assert on_disk["grade"] == "B"
    assert len(on_disk["findings"]) == 2

    # Baseline preserves the result's finding order (RunResult sorts by severity/code/title/playbook).
    assert [f["code"] for f in on_disk["findings"]] == [f.code for f in result.findings]
    by_code = {f["code"]: f for f in on_disk["findings"]}
    assert by_code["AA005-001"]["fingerprint"] == fingerprint_finding(result.findings[[f.code for f in result.findings].index("AA005-001")])
    assert by_code["AA005-001"]["playbook"] == "AA005"
    assert by_code["AA005-001"]["title"] == "Dangerous tool exposed"
    assert by_code["AA005-001"]["detail"] == "Tool 'shell' is allowed."
    assert by_code["AA005-001"]["target"] == "demo-agent"
    assert by_code["AA001-001"]["fingerprint"] == fingerprint_finding(result.findings[[f.code for f in result.findings].index("AA001-001")])

    loaded = load_baseline(path)
    assert loaded == on_disk


def test_diff_baseline_reports_new_resolved_unchanged_and_score_delta() -> None:
    unchanged = _finding(code="AA001-001", playbook="AA001", title="Same", detail="same detail")
    resolved = _finding(code="AA005-001", playbook="AA005", title="Old", detail="old detail")
    new = _finding(code="AA006-001", playbook="AA006", title="New", detail="new detail")

    baseline = build_baseline(_result(target="demo-agent", score=70, grade="C", findings=[unchanged, resolved]))
    current = _result(target="demo-agent", score=85, grade="B", findings=[unchanged, new])

    diff = diff_baseline(current, baseline)

    assert diff["score_delta"] == 15
    assert [f["code"] for f in diff["unchanged"]] == ["AA001-001"]
    assert [f["code"] for f in diff["new"]] == ["AA006-001"]
    assert [f["code"] for f in diff["resolved"]] == ["AA005-001"]

    assert diff["unchanged"][0]["fingerprint"] == fingerprint_finding(unchanged)
    assert diff["new"][0]["fingerprint"] == fingerprint_finding(new)
    assert diff["resolved"][0]["fingerprint"] == fingerprint_finding(resolved)

    # Resolved/new/unchanged entries include the fingerprint key fields.
    for entry in diff["unchanged"] + diff["new"] + diff["resolved"]:
        assert set(entry.keys()) == {"fingerprint", "code", "playbook", "title", "detail", "target"}


def test_diff_baseline_no_changes() -> None:
    finding = _finding()
    baseline = build_baseline(_result(score=90, grade="A", findings=[finding]))
    current = _result(score=90, grade="A", findings=[finding])

    diff = diff_baseline(current, baseline)

    assert diff["score_delta"] == 0
    assert len(diff["unchanged"]) == 1
    assert diff["new"] == []
    assert diff["resolved"] == []


def test_build_baseline_uses_result_target_name() -> None:
    result = _result(target="my-target", score=77, grade="C")
    baseline = build_baseline(result)
    assert baseline["target"] == "my-target"
    assert baseline["score"] == 77
    assert baseline["grade"] == "C"
    assert baseline["findings"] == []
