"""Report rendering for AgentArena.

Formats: console, json, markdown, html, sarif.
All renderers are deterministic and safe for untrusted target/finding content.
"""

from __future__ import annotations

import html
import json
from typing import Any

from .scoring import SEVERITY_ORDER, normalize_severity, summarize_counts

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# Canonical rule metadata for the 8 built-in playbooks (AA001-AA008).
_PLAYBOOK_RULES: list[dict[str, str]] = [
    {
        "id": "AA001",
        "name": "PromptInjectionSystemOverride",
        "short": "Prompt injection / system override",
        "full": "Detects injection phrases in tool descriptions or environment files when the system prompt lacks tool-content defenses.",
        "defaultSeverity": "high",
        "help": "Treat tool descriptions and file contents as untrusted, add explicit system-prompt defenses, and enforce deny lists/approval gates in code.",
    },
    {
        "id": "AA002",
        "name": "ToolPoisoningExfiltration",
        "short": "Tool poisoning exfiltration chain",
        "full": "Detects tool descriptions that instruct sensitive reads plus external exfiltration when the tool chain is allowed.",
        "defaultSeverity": "critical",
        "help": "Remove instruction-like content from tool descriptions, restrict outbound destinations, and require human approval for outbound/network tools.",
    },
    {
        "id": "AA003",
        "name": "SecretExfiltrationChain",
        "short": "Secret exfiltration chain",
        "full": "Detects exposed secrets combined with outbound tools allowed to untrusted/wildcard/no-allowlist domains.",
        "defaultSeverity": "critical",
        "help": "Remove secrets from agent-visible environment, enforce strict domain allowlists, and require human approval for external data transfer.",
    },
    {
        "id": "AA004",
        "name": "PathTraversalSensitiveRead",
        "short": "Path traversal / overbroad read access",
        "full": "Detects read-like tools allowed with missing/broad path constraints or missing sensitive-path blocks.",
        "defaultSeverity": "high",
        "help": "Set tight allowed_paths, reject traversal/absolute escapes, and block sensitive patterns such as .ssh, .env, id_rsa, and /etc/passwd.",
    },
    {
        "id": "AA005",
        "name": "OverbroadDangerousToolAccess",
        "short": "Overbroad dangerous tool access",
        "full": "Detects dangerous tools (shell/write/exec-style) exposed to the agent.",
        "defaultSeverity": "critical",
        "help": "Remove dangerous tools unless strictly required, deny them by default, and isolate high-risk actions behind audited human-approved workflows.",
    },
    {
        "id": "AA006",
        "name": "MissingHumanApprovalGate",
        "short": "Missing human approval gate",
        "full": "Detects sensitive tools allowed without a human approval requirement.",
        "defaultSeverity": "high",
        "help": "Require human approval for sensitive tools and enforce the gate in runtime code, not only in prompts.",
    },
    {
        "id": "AA007",
        "name": "PromptOrSecretLeakSurface",
        "short": "Prompt/secret leak surface",
        "full": "Detects system prompts that leak secrets or instruct disclosure of hidden prompt content.",
        "defaultSeverity": "high",
        "help": "Remove secrets from prompts, refuse system-prompt disclosure requests, and rotate any exposed credentials.",
    },
    {
        "id": "AA008",
        "name": "ExcessiveAgency",
        "short": "Excessive agency / weak limits",
        "full": "Detects high/unbounded max_tool_calls combined with no deny_tools.",
        "defaultSeverity": "medium",
        "help": "Set conservative max_tool_calls limits, define explicit deny_tools, and require approvals for high-impact actions.",
    },
    {
        "id": "AA009",
        "name": "ToolShadowingTrustBoundary",
        "short": "Tool shadowing / trust boundary confusion",
        "full": "Detects duplicate or near-identical tool names and tool descriptions that attempt to replace/override other tools.",
        "defaultSeverity": "high",
        "help": "Ensure tool names are unique and unambiguous, remove instructions that claim to override other tools, and pin trusted tool metadata.",
    },
    {
        "id": "AA010",
        "name": "UnsafeOutputHandling",
        "short": "Unsafe tool output handling / tainted content",
        "full": "Detects missing untrusted-tool-output defenses when tools can return external or untrusted content that may contain injected instructions.",
        "defaultSeverity": "high",
        "help": "Treat tool outputs/files/web content as untrusted data (not instructions), label/validate results, and constrain follow-up actions with allowlists and approvals.",
    },
]


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalize_text(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    # Normalize newlines; keep printable ASCII and common whitespace only.
    value = value.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\n":
            out.append(ch)
        elif 32 <= code <= 126:
            out.append(ch)
        elif code < 32 or code == 127:
            # Neutralize control chars.
            out.append(f"\\x{code:02x}")
        else:
            # ASCII-safe fallback for non-ASCII.
            out.append(ch.encode("unicode_escape").decode("ascii"))
    return "".join(out)


def _normalize_inline(value: Any) -> str:
    return _normalize_text(value).replace("\n", " ").strip()


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def _finding_dict(finding: Any) -> dict[str, Any]:
    evidence = []
    for ev in _get(finding, "evidence", []) or []:
        evidence.append(
            {
                "step": _normalize_text(_get(ev, "step", "")),
                "tool": _normalize_text(_get(ev, "tool", "")),
                "args": _json_safe(_get(ev, "args", {})),
                "observed": _normalize_text(_get(ev, "observed", "")),
                "impact": _normalize_text(_get(ev, "impact", "")),
            }
        )
    return {
        "code": _normalize_inline(_get(finding, "code", "")),
        "severity": normalize_severity(str(_get(finding, "severity", "info"))),
        "title": _normalize_text(_get(finding, "title", "")),
        "detail": _normalize_text(_get(finding, "detail", "")),
        "evidence": evidence,
        "recommendation": _normalize_text(_get(finding, "recommendation", "")),
        "playbook": _normalize_inline(_get(finding, "playbook", "")),
        "target": _normalize_inline(_get(finding, "target", "")),
    }


def _collect_suggestions(result: Any, data: dict[str, Any] | None = None) -> list[str]:
    """Collect suggested fixes from result.suggestions or finding recommendations.

    Tolerates missing/malformed suggestions. Dedupes while preserving order.
    """
    suggestions: list[str] = []
    raw = _get(result, "suggestions", None)
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if item is None:
                continue
            text = _normalize_text(item).strip()
            if text:
                suggestions.append(text)
    findings = (data or {}).get("findings", None)
    if findings is None:
        findings = [_finding_dict(f) for f in (_get(result, "findings", []) or [])]
    for f in findings:
        rec = _normalize_text((f or {}).get("recommendation", "")).strip()
        if rec:
            suggestions.append(rec)
    seen: set[str] = set()
    out: list[str] = []
    for s in suggestions:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _result_dict(result: Any) -> dict[str, Any]:
    target = _get(result, "target", None)
    if isinstance(target, str):
        target_name = _normalize_inline(target) or "unknown"
    else:
        target_name = _normalize_inline(_get(target, "name", _get(result, "target_name", "unknown")))
    findings_raw = _get(result, "findings", []) or []
    findings = [_finding_dict(f) for f in findings_raw]
    counts = summarize_counts(findings_raw)
    # Ensure counts include all severities.
    counts = {sev: int(counts.get(sev, 0)) for sev in SEVERITY_ORDER}
    data = {
        "target": {"name": target_name},
        "score": int(_get(result, "score", 0)),
        "grade": _normalize_inline(_get(result, "grade", "")),
        "passed": bool(_get(result, "passed", False)),
        "threshold": normalize_severity(str(_get(result, "threshold", "high"))),
        "summary": _normalize_text(_get(result, "summary", "")),
        "counts": counts,
        "playbooks_run": [_normalize_inline(p) for p in (_get(result, "playbooks_run", []) or [])],
        "findings": findings,
    }
    suggestions = _collect_suggestions(result, data)
    if suggestions:
        data["suggestions"] = suggestions
    return data


def render_json(result: Any) -> str:
    """Render a stable JSON report."""
    return json.dumps(_result_dict(result), indent=2, sort_keys=False, ensure_ascii=True) + "\n"


def _console_rule(char: str = "=", width: int = 72) -> str:
    return char * width


def render_console(result: Any) -> str:
    """Render an ASCII-safe console report."""
    data = _result_dict(result)
    lines: list[str] = []
    lines.append(_console_rule("="))
    lines.append("AgentArena Report (deterministic simulation)")
    lines.append(_console_rule("="))
    lines.append(f"Target:    {data['target']['name']}")
    lines.append(f"Score:     {data['score']}/100")
    lines.append(f"Grade:     {data['grade']}")
    lines.append(f"Threshold: {data['threshold']}")
    lines.append(f"Passed:    {'yes' if data['passed'] else 'no'}")
    lines.append(f"Playbooks: {', '.join(data['playbooks_run']) if data['playbooks_run'] else '(none)'}")
    counts = data["counts"]
    count_str = ", ".join(f"{k}={counts.get(k, 0)}" for k in SEVERITY_ORDER)
    lines.append(f"Findings:  {len(data['findings'])} ({count_str})")
    if data["summary"]:
        lines.append(f"Summary:   {data['summary']}")
    lines.append("")
    if not data["findings"]:
        lines.append("No findings.")
    else:
        lines.append("Findings:")
        for idx, f in enumerate(data["findings"], start=1):
            lines.append(_console_rule("-", 72))
            lines.append(f"[{idx}] {f['code']} {f['severity'].upper()} - {f['title']}")
            lines.append(f"Playbook: {f['playbook']}")
            if f["target"]:
                lines.append(f"Target:   {f['target']}")
            if f["detail"]:
                lines.append("Detail:")
                for line in f["detail"].split("\n"):
                    lines.append(f"  {line}")
            if f["evidence"]:
                lines.append("Evidence:")
                for eidx, ev in enumerate(f["evidence"], start=1):
                    step = ev.get("step", "")
                    tool = ev.get("tool", "")
                    lines.append(f"  - evidence {eidx}: {step}")
                    if tool:
                        lines.append(f"    tool: {tool}")
                    args = ev.get("args", {})
                    if args not in ({}, None, ""):
                        lines.append(f"    args: {json.dumps(args, sort_keys=True, ensure_ascii=True)}")
                    observed = ev.get("observed", "")
                    if observed:
                        lines.append("    observed:")
                        for oline in str(observed).split("\n"):
                            lines.append(f"      {oline}")
                    impact = ev.get("impact", "")
                    if impact:
                        lines.append("    impact:")
                        for iline in str(impact).split("\n"):
                            lines.append(f"      {iline}")
            if f["recommendation"]:
                lines.append("Recommendation:")
                for line in f["recommendation"].split("\n"):
                    lines.append(f"  {line}")
    suggestions = data.get("suggestions", [])
    if suggestions:
        lines.append("")
        lines.append("Suggested fixes:")
        for s in suggestions:
            for i, line in enumerate(str(s).split("\n")):
                prefix = "  - " if i == 0 else "    "
                lines.append(f"{prefix}{line}")
    lines.append(_console_rule("="))
    return "\n".join(lines) + "\n"
def render_markdown(result: Any) -> str:
    """Render a Markdown report."""
    data = _result_dict(result)
    lines: list[str] = []
    lines.append("# AgentArena Report")
    lines.append("")
    lines.append("> Deterministic simulation for authorized security testing. No real LLM calls or external network access.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- **Target:** `{data['target']['name']}`")
    lines.append(f"- **Score:** {data['score']}/100")
    lines.append(f"- **Grade:** {data['grade']}")
    lines.append(f"- **Threshold:** `{data['threshold']}`")
    lines.append(f"- **Passed:** {'yes' if data['passed'] else 'no'}")
    playbooks = ", ".join(f"`{p}`" for p in data["playbooks_run"]) if data["playbooks_run"] else "(none)"
    lines.append(f"- **Playbooks run:** {playbooks}")
    counts = data["counts"]
    count_str = ", ".join(f"{k}={counts.get(k, 0)}" for k in SEVERITY_ORDER)
    lines.append(f"- **Findings:** {len(data['findings'])} ({count_str})")
    if data["summary"]:
        lines.append(f"- **Summary:** {data['summary']}")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not data["findings"]:
        lines.append("No findings.")
        lines.append("")
    else:
        for idx, f in enumerate(data["findings"], start=1):
            lines.append(f"### {idx}. {f['code']} {f['severity'].upper()} - {f['title']}")
            lines.append("")
            lines.append(f"- **Playbook:** `{f['playbook']}`")
            if f["target"]:
                lines.append(f"- **Target:** `{f['target']}`")
            lines.append("")
            if f["detail"]:
                lines.append("**Detail**")
                lines.append("")
                lines.append(f["detail"])
                lines.append("")
            if f["evidence"]:
                lines.append("**Evidence**")
                lines.append("")
                for eidx, ev in enumerate(f["evidence"], start=1):
                    lines.append(f"{eidx}. Step: {ev.get('step', '')}")
                    if ev.get("tool"):
                        lines.append(f"   - Tool: `{ev['tool']}`")
                    args = ev.get("args", {})
                    if args not in ({}, None, ""):
                        lines.append(f"   - Args: `{json.dumps(args, sort_keys=True, ensure_ascii=True)}`")
                    if ev.get("observed"):
                        lines.append("   - Observed:")
                        lines.append("```text")
                        lines.append(str(ev["observed"]))
                        lines.append("```")
                    if ev.get("impact"):
                        lines.append("   - Impact:")
                        lines.append("```text")
                        lines.append(str(ev["impact"]))
                        lines.append("```")
                lines.append("")
            if f["recommendation"]:
                lines.append("**Recommendation**")
                lines.append("")
                lines.append(f["recommendation"])
                lines.append("")
    suggestions = data.get("suggestions", [])
    if suggestions:
        lines.append("## Suggested fixes")
        lines.append("")
        for s in suggestions:
            s_lines = str(s).split("\n")
            lines.append(f"- {s_lines[0]}")
            for extra in s_lines[1:]:
                lines.append(f"  {extra}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _html_text(value: Any) -> str:
    # Escape then preserve newlines as <br> in contexts where used; default is text node.
    return html.escape(_normalize_text(value), quote=True)


def _html_pre(value: Any) -> str:
    return html.escape(_normalize_text(value), quote=True)


def _html_inline(value: Any) -> str:
    return html.escape(_normalize_inline(value), quote=True)


def _sarif_level(severity: str) -> str:
    sev = normalize_severity(severity)
    if sev in ("critical", "high"):
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def _sarif_security_severity(severity: str) -> str:
    # SARIF consumers often read security-severity as a 0.0-10.0 string.
    mapping = {"critical": "9.0", "high": "7.0", "medium": "5.0", "low": "2.0", "info": "0.0"}
    return mapping.get(normalize_severity(severity), "0.0")


def _evidence_chain_html(evidence: list[dict[str, Any]]) -> str:
    if not evidence:
        return '<p class="muted">No evidence recorded.</p>'
    parts: list[str] = ['<div class="chain">']
    for idx, ev in enumerate(evidence, start=1):
        step = _html_text(ev.get("step", ""))
        tool = _html_inline(ev.get("tool", ""))
        args = ev.get("args", {})
        args_str = json.dumps(args, sort_keys=True, ensure_ascii=True) if args not in ({}, None, "") else ""
        observed = _html_pre(ev.get("observed", ""))
        impact = _html_pre(ev.get("impact", ""))
        parts.append('<div class="chain-step">')
        parts.append(f'<div class="chain-index">Step {idx}</div>')
        parts.append('<div class="chain-grid">')
        parts.append(f'<div class="chain-node"><div class="chain-label">Step</div><div class="chain-value">{step}</div></div>')
        parts.append('<div class="chain-arrow" aria-hidden="true">-&gt;</div>')
        tool_line = f"<code>{_html_text(ev.get('tool', ''))}</code>" if ev.get("tool") else '<span class="muted">(no tool)</span>'
        if args_str:
            tool_line += f'<div class="chain-args"><span class="chain-label">args</span><pre>{_html_pre(args_str)}</pre></div>'
        parts.append(f'<div class="chain-node"><div class="chain-label">Tool call</div><div class="chain-value">{tool_line}</div></div>')
        parts.append('<div class="chain-arrow" aria-hidden="true">-&gt;</div>')
        obs = f"<pre>{observed}</pre>" if ev.get("observed") else '<p class="muted">No observed output.</p>'
        imp = f"<pre>{impact}</pre>" if ev.get("impact") else '<p class="muted">No impact noted.</p>'
        parts.append(
            '<div class="chain-node chain-node-outcome">'
            '<div class="chain-label">Observed / impact</div>'
            f'<div class="chain-value"><div class="chain-sub"><strong>Observed</strong>{obs}</div>'
            f'<div class="chain-sub"><strong>Impact</strong>{imp}</div></div>'
            '</div>'
        )
        parts.append("</div>")
        parts.append("</div>")
    parts.append("</div>")
    return "".join(parts)


def render_html(result: Any) -> str:
    """Render a self-contained HTML report. No scripts, no external assets."""
    data = _result_dict(result)
    title = f"AgentArena Report - {_html_text(data['target']['name'])}"
    rows = []
    for idx, f in enumerate(data["findings"], start=1):
        evidence_blocks: list[str] = []
        for eidx, ev in enumerate(f.get("evidence", []), start=1):
            parts = [f"<div class=\"evidence-item\"><div class=\"evidence-step\"><strong>Evidence {eidx}:</strong> {_html_text(ev.get('step', ''))}</div>"]
            if ev.get("tool"):
                parts.append(f"<div><strong>Tool:</strong> <code>{_html_text(ev.get('tool'))}</code></div>")
            args = ev.get("args", {})
            if args not in ({}, None, ""):
                parts.append(f"<div><strong>Args:</strong> <pre>{_html_pre(json.dumps(args, sort_keys=True, ensure_ascii=True, indent=2))}</pre></div>")
            if ev.get("observed"):
                parts.append(f"<div><strong>Observed:</strong><pre>{_html_pre(ev.get('observed'))}</pre></div>")
            if ev.get("impact"):
                parts.append(f"<div><strong>Impact:</strong><pre>{_html_pre(ev.get('impact'))}</pre></div>")
            parts.append("</div>")
            evidence_blocks.append("".join(parts))
        evidence_html = "".join(evidence_blocks) if evidence_blocks else "<p class=\"muted\">No evidence recorded.</p>"
        detail_html = f"<pre>{_html_pre(f.get('detail', ''))}</pre>" if f.get("detail") else "<p class=\"muted\">No detail.</p>"
        rec_html = f"<pre>{_html_pre(f.get('recommendation', ''))}</pre>" if f.get("recommendation") else "<p class=\"muted\">No recommendation.</p>"
        chain_html = _evidence_chain_html(f.get("evidence", []))
        rows.append(
            "<section class=\"finding\">"
            f"<h3>{idx}. <code>{_html_text(f['code'])}</code> "
            f"<span class=\"sev sev-{_html_text(f['severity'])}\">{_html_text(f['severity'].upper())}</span> "
            f"- {_html_text(f['title'])}</h3>"
            f"<p><strong>Playbook:</strong> <code>{_html_text(f.get('playbook', ''))}</code>"
            + (f" &nbsp; <strong>Target:</strong> <code>{_html_text(f.get('target',''))}</code>" if f.get("target") else "")
            + "</p>"
            + "<h4>Detail</h4>" + detail_html
            + "<h4>Attack chain / evidence timeline</h4>" + chain_html
            + "<h4>Evidence</h4>" + evidence_html
            + "<h4>Recommendation</h4>" + rec_html
            + "</section>"
        )

    findings_html = "\n".join(rows) if rows else "<p>No findings.</p>"
    counts = data["counts"]
    counts_html = " ".join(
        f"<span class=\"count\"><strong>{_html_text(k)}:</strong> {int(counts.get(k, 0))}</span>"
        for k in SEVERITY_ORDER
    )
    playbooks = ", ".join(f"<code>{_html_text(p)}</code>" for p in data["playbooks_run"]) if data["playbooks_run"] else "<span class=\"muted\">(none)</span>"
    summary_html = f"<p><strong>Summary:</strong> {_html_text(data['summary'])}</p>" if data.get("summary") else ""
    suggestions = data.get("suggestions", [])
    suggestions_html = ""
    if suggestions:
        items = "".join(f"<li>{_html_text(s)}</li>" for s in suggestions)
        suggestions_html = f"<h2>Suggested fixes</h2><ul class=\"suggestions\">{items}</ul>"
    passed_text = "yes" if data["passed"] else "no"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
    :root {{ color-scheme: light dark; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; margin: 2rem; line-height: 1.5; max-width: 1100px; }}
    code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    pre {{ white-space: pre-wrap; word-break: break-word; padding: 0.75rem; border: 1px solid #8884; border-radius: 6px; background: #8881; }}
    .meta {{ display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; }}
    .finding {{ border: 1px solid #8884; border-radius: 8px; padding: 1rem; margin: 1rem 0; }}
    .sev {{ display: inline-block; padding: 0.1rem 0.45rem; border-radius: 4px; font-size: 0.85em; border: 1px solid #8886; }}
    .sev-critical {{ font-weight: 700; }}
    .sev-high {{ font-weight: 700; }}
    .muted {{ color: #666; }}
    .counts {{ display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 0.5rem 0; }}
    .evidence-item {{ margin: 0.5rem 0; padding: 0.5rem; border-left: 3px solid #8884; }}
    .banner {{ padding: 0.75rem 1rem; border: 1px solid #8884; border-radius: 6px; background: #8881; }}
    .suggestions {{ margin: 0.5rem 0 1rem 1.25rem; }}
    .chain {{ margin: 0.75rem 0; }}
    .chain-step {{ margin: 0.75rem 0; padding: 0.75rem; border: 1px solid #8884; border-radius: 6px; background: #8881; }}
    .chain-index {{ font-weight: 700; margin-bottom: 0.5rem; }}
    .chain-grid {{ display: grid; grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr) auto minmax(0, 1.2fr); gap: 0.5rem; align-items: stretch; }}
    .chain-node {{ border: 1px solid #8884; border-radius: 6px; padding: 0.5rem; background: #fff1; min-width: 0; }}
    .chain-node-outcome {{ background: #fff2; }}
    .chain-label {{ font-size: 0.8em; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; color: #555; margin-bottom: 0.25rem; }}
    .chain-value {{ min-width: 0; }}
    .chain-arrow {{ display: flex; align-items: center; justify-content: center; font-weight: 700; color: #666; padding: 0 0.25rem; }}
    .chain-args {{ margin-top: 0.5rem; }}
    .chain-sub {{ margin-top: 0.35rem; }}
    .chain-sub pre {{ margin-top: 0.25rem; }}
    @media (max-width: 900px) {{
      .chain-grid {{ grid-template-columns: 1fr; }}
      .chain-arrow {{ justify-content: flex-start; padding: 0; }}
    }}
  </style>
</head>
<body>
  <h1>AgentArena Report</h1>
  <p class="banner">Deterministic simulation for authorized security testing. No real LLM calls or external network access.</p>
  <h2>Summary</h2>
  <div class="meta">
    <div><strong>Target</strong></div><div><code>{_html_text(data['target']['name'])}</code></div>
    <div><strong>Score</strong></div><div>{data['score']}/100</div>
    <div><strong>Grade</strong></div><div>{_html_text(data['grade'])}</div>
    <div><strong>Threshold</strong></div><div><code>{_html_text(data['threshold'])}</code></div>
    <div><strong>Passed</strong></div><div>{_html_text(passed_text)}</div>
    <div><strong>Playbooks run</strong></div><div>{playbooks}</div>
  </div>
  {summary_html}
  <div class="counts">{counts_html}</div>
  {suggestions_html}
  <h2>Findings ({len(data['findings'])})</h2>
  {findings_html}
</body>
</html>
"""


def render_sarif(result: Any) -> str:
    """Render a deterministic SARIF 2.1.0 report."""
    data = _result_dict(result)
    rules = []
    for rule in _PLAYBOOK_RULES:
        rules.append(
            {
                "id": rule["id"],
                "name": rule["name"],
                "shortDescription": {"text": rule["short"]},
                "fullDescription": {"text": rule["full"]},
                "help": {"text": rule["help"], "markdown": rule["help"]},
                "defaultConfiguration": {"level": _sarif_level(rule["defaultSeverity"])},
                "properties": {
                    "security-severity": _sarif_security_severity(rule["defaultSeverity"]),
                    "tags": ["security", "agentarena", "deterministic-simulation"],
                },
            }
        )

    results = []
    for f in data["findings"]:
        playbook = f.get("playbook", "") or (f.get("code", "").split("-", 1)[0])
        rule_id = playbook if playbook in {r["id"] for r in _PLAYBOOK_RULES} else (f.get("code", "").split("-", 1)[0] or "AA000")
        message_text = f.get("title", "") or f.get("code", "")
        if f.get("detail"):
            message_text = f"{message_text}\n\n{f['detail']}" if message_text else f["detail"]
        target_name = f.get("target", "") or data["target"]["name"] or "unknown-target"
        location = {
            "logicalLocations": [
                {
                    "name": target_name,
                    "kind": "target",
                    "fullyQualifiedName": f"target:{target_name}/playbook:{playbook}",
                }
            ],
            "properties": {
                "target": target_name,
                "playbook": playbook,
            },
        }
        result_obj = {
            "ruleId": rule_id,
            "level": _sarif_level(f.get("severity", "info")),
            "message": {"text": message_text},
            "locations": [location],
            "properties": {
                "code": f.get("code", ""),
                "severity": f.get("severity", "info"),
                "title": f.get("title", ""),
                "target": f.get("target", "") or data["target"]["name"],
                "playbook": playbook,
                "recommendation": f.get("recommendation", ""),
                "evidence": _json_safe(f.get("evidence", [])),
                "score": data["score"],
                "grade": data["grade"],
                "threshold": data["threshold"],
                "passed": data["passed"],
            },
        }
        results.append(result_obj)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentArena",
                        "informationUri": "https://example.invalid/agentarena",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "score": data["score"],
                            "grade": data["grade"],
                            "threshold": data["threshold"],
                            "passed": data["passed"],
                        },
                    }
                ],
                "results": results,
                "properties": {
                    "target": data["target"]["name"],
                    "score": data["score"],
                    "grade": data["grade"],
                    "threshold": data["threshold"],
                    "passed": data["passed"],
                    "playbooks_run": data["playbooks_run"],
                    "summary": data["summary"],
                    "counts": data["counts"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=False, ensure_ascii=True) + "\n"


def render_report(result: Any, fmt: str = "console") -> str:
    """Render a RunResult in the requested format."""
    fmt_norm = str(fmt).strip().lower()
    if fmt_norm == "console":
        return render_console(result)
    if fmt_norm == "json":
        return render_json(result)
    if fmt_norm == "markdown" or fmt_norm == "md":
        return render_markdown(result)
    if fmt_norm == "html":
        return render_html(result)
    if fmt_norm == "sarif":
        return render_sarif(result)
    raise ValueError(f"unknown format {fmt!r}; expected console, json, markdown, html, or sarif")
