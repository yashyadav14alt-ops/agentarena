from __future__ import annotations

import json
from types import SimpleNamespace

from agentarena.report import (
    render_console,
    render_html,
    render_json,
    render_markdown,
    render_report,
    render_sarif,
)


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


def test_render_sarif_contains_schema_rules_results_and_properties() -> None:
    result = _sample_result()
    payload = json.loads(render_sarif(result))
    assert payload["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert payload["version"] == "2.1.0"
    assert len(payload["runs"]) == 1
    run = payload["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    rule_ids = [r["id"] for r in rules]
    assert rule_ids == ["AA001", "AA002", "AA003", "AA004", "AA005", "AA006", "AA007", "AA008", "AA009", "AA010"]
    assert run["results"][0]["ruleId"] == "AA005"
    assert run["results"][0]["level"] == "error"
    props = run["results"][0]["properties"]
    assert props["score"] == 85
    assert props["grade"] == "B"
    assert props["threshold"] == "high"
    assert props["passed"] is False
    assert run["results"][0]["locations"][0]["properties"]["target"] == "demo-vulnerable-agent"
    assert run["results"][0]["locations"][0]["properties"]["playbook"] == "overbroad-tool-access"
    assert run["properties"]["score"] == 85
    assert run["properties"]["grade"] == "B"
    assert run["properties"]["threshold"] == "high"
    assert run["properties"]["passed"] is False
    assert run["invocations"][0]["properties"]["passed"] is False


def test_render_sarif_is_deterministic_and_json_safe() -> None:
    result = _sample_result()
    out1 = render_sarif(result)
    out2 = render_sarif(result)
    assert out1 == out2
    out1.encode("ascii")
    payload = json.loads(out1)
    assert payload["runs"][0]["results"][0]["message"]["text"]


def test_render_report_dispatches_sarif() -> None:
    result = _sample_result()
    payload = json.loads(render_report(result, "sarif"))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "AgentArena"


def test_render_console_and_markdown_include_suggested_fixes_from_suggestions() -> None:
    result = _sample_result()
    result.suggestions = ["Pin tool allowlists.", "Add human approval.", "Pin tool allowlists."]
    console = render_console(result)
    md = render_markdown(result)
    assert "Suggested fixes:" in console
    assert "Pin tool allowlists." in console
    assert "Add human approval." in console
    assert console.count("Pin tool allowlists.") == 1
    assert "## Suggested fixes" in md
    assert "- Pin tool allowlists." in md
    assert "- Add human approval." in md
    assert md.count("Pin tool allowlists.") == 1


def test_render_console_and_markdown_include_deduped_recommendation_fixes_when_no_suggestions() -> None:
    finding1 = SimpleNamespace(
        code="AA005",
        severity="high",
        title="t1",
        detail="d1",
        evidence=[],
        recommendation="Remove dangerous tools from allowlist.",
        playbook="overbroad-tool-access",
        target="demo",
    )
    finding2 = SimpleNamespace(
        code="AA006",
        severity="high",
        title="t2",
        detail="d2",
        evidence=[],
        recommendation="Remove dangerous tools from allowlist.",
        playbook="missing-approval-gate",
        target="demo",
    )
    result = SimpleNamespace(
        target=SimpleNamespace(name="demo"),
        findings=[finding1, finding2],
        playbooks_run=["AA005", "AA006"],
        score=70,
        grade="C",
        passed=False,
        threshold="high",
        summary="2 findings.",
    )
    console = render_console(result)
    md = render_markdown(result)
    assert "Suggested fixes:" in console
    # Recommendation appears once per finding plus once in the deduped suggested-fixes section.
    assert console.count("Remove dangerous tools from allowlist.") == 3
    fixes_section = console.split("Suggested fixes:", 1)[1]
    assert fixes_section.count("Remove dangerous tools from allowlist.") == 1
    assert "## Suggested fixes" in md
    assert md.count("Remove dangerous tools from allowlist.") == 3
    md_fixes = md.split("## Suggested fixes", 1)[1]
    assert md_fixes.count("Remove dangerous tools from allowlist.") == 1


def test_render_html_includes_attack_chain_timeline() -> None:
    result = _sample_result()
    out = render_html(result)
    assert "Attack chain / evidence timeline" in out
    assert "chain-step" in out
    assert "Step 1" in out
    assert "Tool call" in out
    assert "Observed / impact" in out
    assert "args" in out
    assert "echo hi" in out
    # still no scripts/external assets
    assert "<script" not in out.lower()
    assert "src=\"http" not in out.lower()


def test_render_html_timeline_escapes_untrusted_values() -> None:
    finding = SimpleNamespace(
        code="AA002",
        severity="critical",
        title="x",
        detail="d",
        evidence=[
            SimpleNamespace(
                step="<b>step</b>",
                tool="http_get",
                args={"url": "<script>x</script>"},
                observed="<img onerror=bad>",
                impact="<svg/onload=bad>",
            )
        ],
        recommendation="r",
        playbook="AA002",
        target="t",
    )
    result = SimpleNamespace(
        target=SimpleNamespace(name="t"),
        findings=[finding],
        playbooks_run=["AA002"],
        score=75,
        grade="C",
        passed=False,
        threshold="high",
        summary="s",
    )
    out = render_html(result)
    assert "Attack chain / evidence timeline" in out
    assert "<b>step</b>" not in out
    assert "&lt;b&gt;step&lt;/b&gt;" in out
    assert "<script" not in out.lower()
    assert "<img" not in out.lower()
    assert "<svg" not in out.lower()
    assert "&lt;script&gt;x&lt;/script&gt;" in out
