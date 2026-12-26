from __future__ import annotations

import json
from types import SimpleNamespace

from agentarena.report import render_console, render_html, render_json, render_markdown, render_report


def _sample_result() -> SimpleNamespace:
    finding = SimpleNamespace(
        code="AA005",
        severity="high",
        title="Overbroad dangerous tool access",
        detail="Tool 'shell' is allowed.\nSecond line.",
        evidence=[
            SimpleNamespace(
                step="Checked allowlist",
                tool="shell",
                args={"command": "echo hi"},
                observed="shell is present in allow_tools\x1b[31m",
                impact="Could execute commands.",
            )
        ],
        recommendation="Remove dangerous tools from allowlist.",
        playbook="overbroad-tool-access",
        target="demo-vulnerable-agent",
    )
    return SimpleNamespace(
        target=SimpleNamespace(name="demo-vulnerable-agent"),
        findings=[finding],
        playbooks_run=["AA005", "AA006"],
        score=85,
        grade="B",
        passed=False,
        threshold="high",
        summary="1 finding at/above high.",
    )


def test_render_json_is_stable_and_contains_expected_fields() -> None:
    result = _sample_result()
    out1 = render_json(result)
    out2 = render_json(result)
    assert out1 == out2
    payload = json.loads(out1)
    assert payload["target"]["name"] == "demo-vulnerable-agent"
    assert payload["score"] == 85
    assert payload["grade"] == "B"
    assert payload["passed"] is False
    assert payload["threshold"] == "high"
    assert payload["playbooks_run"] == ["AA005", "AA006"]
    assert payload["findings"][0]["code"] == "AA005"
    assert payload["findings"][0]["severity"] == "high"
    assert payload["counts"]["high"] == 1


def test_render_console_neutralizes_control_chars_and_is_ascii_safe() -> None:
    result = _sample_result()
    out = render_console(result)
    assert "AgentArena Report" in out
    assert "demo-vulnerable-agent" in out
    assert "AA005" in out
    assert "HIGH" in out
    assert "Playbooks: AA005, AA006" in out
    assert "\x1b" not in out
    assert "\\x1b" in out
    out.encode("ascii")


def test_render_markdown_contains_key_sections() -> None:
    result = _sample_result()
    out = render_markdown(result)
    assert "# AgentArena Report" in out
    assert "## Summary" in out
    assert "## Findings" in out
    assert "`demo-vulnerable-agent`" in out
    assert "AA005 HIGH" in out
    assert "overbroad-tool-access" in out


def test_render_html_escapes_untrusted_content_and_has_no_scripts() -> None:
    finding = SimpleNamespace(
        code="AA001",
        severity="critical",
        title="<script>alert('x')</script>",
        detail="detail <b>bold</b>",
        evidence=[
            SimpleNamespace(
                step="step <img src=x onerror=alert(1)>",
                tool="read_file",
                args={"path": "</code><script>x()</script>"},
                observed="<script>bad()</script>",
                impact="impact & more",
            )
        ],
        recommendation="Do <not> do this.",
        playbook="prompt-injection-system-override",
        target="evil<name>",
    )
    result = SimpleNamespace(
        target=SimpleNamespace(name="evil<name>"),
        findings=[finding],
        playbooks_run=["AA001"],
        score=75,
        grade="C",
        passed=False,
        threshold="high",
        summary="bad <stuff>",
    )
    out = render_html(result)
    assert "<!doctype html>" in out.lower()
    assert "<script" not in out.lower()
    assert "<img" not in out.lower()
    # Dangerous payloads must be escaped, not rendered as tags/attributes.
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in out
    assert "&lt;img src=x onerror=alert(1)&gt;" in out
    assert "&lt;img src=x onerror=alert(1)&gt;" in out
    assert "&lt;/code&gt;&lt;script&gt;x()&lt;/script&gt;" in out
    assert "No real LLM calls" in out
    assert "evil&lt;name&gt;" in out
    # No external assets.
    assert "src=\"http" not in out.lower()
    assert "href=\"http" not in out.lower()
    assert "<link " not in out.lower()


def test_render_report_dispatches_formats() -> None:
    result = _sample_result()
    assert "AgentArena Report" in render_report(result, "console")
    assert json.loads(render_report(result, "json"))["score"] == 85
    assert "# AgentArena Report" in render_report(result, "markdown")
    assert "<!doctype html>" in render_report(result, "html").lower()


def test_render_json_handles_empty_findings() -> None:
    result = SimpleNamespace(
        target=SimpleNamespace(name="clean-agent"),
        findings=[],
        playbooks_run=["AA001", "AA002"],
        score=100,
        grade="A",
        passed=True,
        threshold="high",
        summary="No findings.",
    )
    payload = json.loads(render_json(result))
    assert payload["score"] == 100
    assert payload["grade"] == "A"
    assert payload["passed"] is True
    assert payload["findings"] == []
    assert all(v == 0 for v in payload["counts"].values())
