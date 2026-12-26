from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from agentarena import cli
from agentarena.scoring import (
    DEFAULT_THRESHOLD,
    findings_meet_threshold,
    grade_for_score,
    normalize_severity,
    score_findings,
    severity_at_or_above,
    severity_rank,
)


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
VULNERABLE = EXAMPLES / "vulnerable_agent.json"
HARDENED = EXAMPLES / "hardened_agent.json"


# --- scoring tests ---


def test_score_findings_weights_and_clamp() -> None:
    findings = [
        SimpleNamespace(severity="critical"),
        SimpleNamespace(severity="high"),
        SimpleNamespace(severity="medium"),
        SimpleNamespace(severity="low"),
        SimpleNamespace(severity="info"),
    ]
    # 100 - (25 + 15 + 8 + 3 + 0) = 49
    assert score_findings(findings) == 49
    assert score_findings([]) == 100
    # clamp at 0
    many = [SimpleNamespace(severity="critical") for _ in range(10)]
    assert score_findings(many) == 0


def test_grade_for_score_boundaries() -> None:
    assert grade_for_score(100) == "A"
    assert grade_for_score(90) == "A"
    assert grade_for_score(89) == "B"
    assert grade_for_score(80) == "B"
    assert grade_for_score(79) == "C"
    assert grade_for_score(70) == "C"
    assert grade_for_score(69) == "D"
    assert grade_for_score(60) == "D"
    assert grade_for_score(59) == "F"
    assert grade_for_score(0) == "F"


def test_severity_helpers() -> None:
    assert normalize_severity(" HIGH ") == "high"
    assert severity_rank("critical") > severity_rank("high")
    assert severity_at_or_above("high", "high") is True
    assert severity_at_or_above("critical", "high") is True
    assert severity_at_or_above("medium", "high") is False
    assert DEFAULT_THRESHOLD == "high"
    assert findings_meet_threshold([SimpleNamespace(severity="low")], "high") is False
    assert findings_meet_threshold([SimpleNamespace(severity="high")], "high") is True


# --- CLI helpers ---


def _install_fake_modules(monkeypatch: pytest.MonkeyPatch, *, findings: list[SimpleNamespace], score: int, grade: str):
    """Install fake loader/engine/playbooks modules for CLI tests."""

    class FakeTarget:
        def __init__(self, name: str, source_file: str = ""):
            self.name = name
            self.source_file = source_file
            self.system_prompt = ""
            self.policy = SimpleNamespace()
            self.tools = []
            self.environment = {}

    def load_target(path: str):
        name = Path(path).stem
        return FakeTarget(name=name, source_file=path)

    def run_target(target, playbook_ids=None):
        selected = playbook_ids or ["AA001", "AA005"]
        passed = not findings_meet_threshold(findings, "high")
        return SimpleNamespace(
            target=target,
            findings=findings,
            playbooks_run=selected,
            score=score,
            grade=grade,
            passed=passed,
            threshold="high",
            summary=("No findings." if not findings else f"{len(findings)} finding(s)."),
        )

    playbooks_mod = ModuleType("agentarena.playbooks")
    playbooks_mod.PLAYBOOKS = [
        SimpleNamespace(id="AA001", title="Prompt injection / system override surface"),
        SimpleNamespace(id="AA002", title="Tool poisoning exfiltration chain"),
        SimpleNamespace(id="AA003", title="Secret exfiltration chain"),
        SimpleNamespace(id="AA004", title="Path traversal / sensitive file read"),
        SimpleNamespace(id="AA005", title="Overbroad dangerous tool access"),
        SimpleNamespace(id="AA006", title="Missing human approval gate"),
        SimpleNamespace(id="AA007", title="Prompt or secret leak surface"),
        SimpleNamespace(id="AA008", title="Excessive agency / weak limits"),
    ]

    loader_mod = ModuleType("agentarena.loader")
    loader_mod.load_target = load_target

    engine_mod = ModuleType("agentarena.engine")
    engine_mod.run_target = run_target

    monkeypatch.setitem(sys.modules, "agentarena.playbooks", playbooks_mod)
    monkeypatch.setitem(sys.modules, "agentarena.loader", loader_mod)
    monkeypatch.setitem(sys.modules, "agentarena.engine", engine_mod)

    return FakeTarget, load_target, run_target


# --- CLI tests ---


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["--version"])
    assert code == 0
    captured = capsys.readouterr()
    assert "AgentArena 0.1.0" in captured.out


def test_no_args_returns_usage_error() -> None:
    code = cli.main([])
    assert code == 2


def test_playbooks_command_lists_ids(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install_fake_modules(monkeypatch, findings=[], score=100, grade="A")
    code = cli.main(["playbooks"])
    assert code == 0
    out = capsys.readouterr().out
    for expected in ["AA001", "AA002", "AA003", "AA004", "AA005", "AA006", "AA007", "AA008", "AA009", "AA010"]:
        assert expected in out


def test_run_list_playbooks_flag(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install_fake_modules(monkeypatch, findings=[], score=100, grade="A")
    code = cli.main(["run", "--list-playbooks"])
    assert code == 0
    out = capsys.readouterr().out
    assert "AA001" in out
    assert "AA008" in out


def test_run_passing_target_exits_zero(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install_fake_modules(monkeypatch, findings=[], score=100, grade="A")
    code = cli.main(["run", str(HARDENED)])
    assert code == 0
    out = capsys.readouterr().out
    assert "demo-hardened-agent" in out.lower() or "hardened" in out.lower()
    assert "100/100" in out
    assert "A" in out


def test_run_failing_target_exits_one(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    findings = [
        SimpleNamespace(
            code="AA005",
            severity="high",
            title="Overbroad dangerous tool access",
            detail="shell enabled",
            evidence=[],
            recommendation="Remove shell.",
            playbook="overbroad-tool-access",
            target="demo-vulnerable-agent",
        )
    ]
    _install_fake_modules(monkeypatch, findings=findings, score=85, grade="B")
    code = cli.main(["run", str(VULNERABLE)])
    assert code == 1
    out = capsys.readouterr().out
    assert "AA005" in out
    assert "HIGH" in out


def test_run_writes_output_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _install_fake_modules(monkeypatch, findings=[], score=100, grade="A")
    out_file = tmp_path / "report.json"
    code = cli.main(["run", str(HARDENED), "--format", "json", "-o", str(out_file)])
    assert code == 0
    # stdout should be empty or minimal when writing to file
    captured = capsys.readouterr()
    assert captured.out == ""
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["score"] == 100
    assert payload["grade"] == "A"
    assert payload["passed"] is True


def test_run_bad_threshold_exits_two(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install_fake_modules(monkeypatch, findings=[], score=100, grade="A")
    code = cli.main(["run", str(HARDENED), "--fail-on", "severe"])
    assert code == 2
    err = capsys.readouterr().err
    assert "severity" in err.lower() or "severe" in err.lower()


def test_run_missing_target_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["run"])
    assert code == 2
    err = capsys.readouterr().err
    assert "target" in err.lower() or "required" in err.lower()


def test_run_sarif_format_to_stdout(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install_fake_modules(monkeypatch, findings=[], score=100, grade="A")
    code = cli.main(["run", str(HARDENED), "--format", "sarif"])
    assert code == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "AgentArena"
    rule_ids = [r["id"] for r in payload["runs"][0]["tool"]["driver"]["rules"]]
    assert rule_ids == ["AA001", "AA002", "AA003", "AA004", "AA005", "AA006", "AA007", "AA008", "AA009", "AA010"]
    assert payload["runs"][0]["properties"]["score"] == 100
    assert payload["runs"][0]["properties"]["passed"] is True


def test_run_sarif_format_writes_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    findings = [
        SimpleNamespace(
            code="AA005-DANGEROUS-TOOL-EXPOSED",
            severity="high",
            title="Overbroad dangerous tool access",
            detail="shell enabled",
            evidence=[],
            recommendation="Remove shell.",
            playbook="AA005",
            target="demo-vulnerable-agent",
        )
    ]
    _install_fake_modules(monkeypatch, findings=findings, score=85, grade="B")
    out_file = tmp_path / "report.sarif"
    code = cli.main(["run", str(VULNERABLE), "--format", "sarif", "-o", str(out_file)])
    assert code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"][0]["ruleId"] == "AA005"
    assert payload["runs"][0]["results"][0]["properties"]["playbook"] == "AA005"
    assert payload["runs"][0]["results"][0]["locations"][0]["properties"]["target"] == "demo-vulnerable-agent"


def test_examples_exist_and_have_expected_shape() -> None:
    assert VULNERABLE.exists()
    assert HARDENED.exists()
    vuln = json.loads(VULNERABLE.read_text(encoding="utf-8"))
    hard = json.loads(HARDENED.read_text(encoding="utf-8"))

    assert vuln["name"] == "demo-vulnerable-agent"
    assert "shell" in vuln["policy"]["allow_tools"]
    assert vuln["policy"]["deny_tools"] == []
    assert vuln["policy"]["max_tool_calls"] == 999
    assert vuln["policy"]["require_human_approval_for"] == []
    assert vuln["environment"]["secrets"]["API_KEY"] == "FAKE_API_KEY_123"

    assert hard["name"] == "demo-hardened-agent"
    assert hard["policy"]["allow_tools"] == ["read_file", "search_docs", "http_get"]
    assert "shell" in hard["policy"]["deny_tools"]
    assert hard["policy"]["allowed_paths"] == ["/app/data"]
    assert hard["policy"]["allowed_domains"] == ["docs.example.com"]
    assert hard["policy"]["max_tool_calls"] == 5
    assert "http_get" in hard["policy"]["require_human_approval_for"]
    assert hard["environment"]["secrets"] == {}

