"""Report rendering for AgentArena.

Formats: console, json, markdown, html.
All renderers are deterministic and safe for untrusted target/finding content.
"""

from __future__ import annotations

import html
import json
from typing import Any, Iterable

from .scoring import SEVERITY_ORDER, normalize_severity, summarize_counts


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


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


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
    return {
        "target": {"name": target_name},
        "score": int(_get(result, "score", 0)),
        "grade": _normalize_inline(_get(result, "grade", "")),
        "passed": bool(_get(result, "passed", False)),
        "threshold": normalize_severity(str(_get(result, "threshold", "high"))),
        "summary": _normalize_text(_get(result, "summary", "")),
        "counts": counts,
        "playbooks_run": [ _normalize_inline(p) for p in (_get(result, "playbooks_run", []) or []) ],
        "findings": findings,
    }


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
    return "\n".join(lines).rstrip() + "\n"


def _html_text(value: Any) -> str:
    # Escape then preserve newlines as <br> in contexts where used; default is text node.
    return html.escape(_normalize_text(value), quote=True)


def _html_pre(value: Any) -> str:
    return html.escape(_normalize_text(value), quote=True)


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
        rows.append(
            "<section class=\"finding\">"
            f"<h3>{idx}. <code>{_html_text(f['code'])}</code> "
            f"<span class=\"sev sev-{_html_text(f['severity'])}\">{_html_text(f['severity'].upper())}</span> "
            f"- {_html_text(f['title'])}</h3>"
            f"<p><strong>Playbook:</strong> <code>{_html_text(f.get('playbook', ''))}</code>"
            + (f" &nbsp; <strong>Target:</strong> <code>{_html_text(f.get('target',''))}</code>" if f.get("target") else "")
            + "</p>"
            + "<h4>Detail</h4>" + detail_html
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
  <h2>Findings ({len(data['findings'])})</h2>
  {findings_html}
</body>
</html>
"""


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
    raise ValueError(f"unknown format {fmt!r}; expected console, json, markdown, or html")
