"""Command-line interface for AgentArena."""

from __future__ import annotations

import argparse
import sys
from typing import Any, Sequence

from . import __version__
from .report import render_report
from .scoring import DEFAULT_THRESHOLD, normalize_severity

VERSION_TEXT = f"AgentArena {__version__}"


def _load_target(path: str) -> Any:
    # Spec names the module "loader"; support a small set of likely names.
    try:
        from .loader import load_target  # type: ignore
    except Exception:
        try:
            from .loader import load_target_file as load_target  # type: ignore
        except Exception as exc:  # pragma: no cover - depends on peer modules
            raise RuntimeError(
                "unable to import target loader (expected agentarena.loader.load_target)"
            ) from exc
    return load_target(path)


def _run_target(target: Any, playbook_ids: list[str] | None = None) -> Any:
    try:
        from .engine import run_target  # type: ignore
    except Exception as exc:  # pragma: no cover - depends on peer modules
        raise RuntimeError(
            "unable to import engine (expected agentarena.engine.run_target)"
        ) from exc
    try:
        return run_target(target, playbook_ids=playbook_ids)
    except TypeError:
        # Fallback for alternate signature.
        if playbook_ids is None:
            return run_target(target)
        return run_target(target, playbook_ids)


def _iter_playbooks() -> list[Any]:
    # Support a few plausible interfaces for the playbooks module.
    try:
        from . import playbooks as playbooks_mod  # type: ignore
    except Exception as exc:  # pragma: no cover
        raise RuntimeError(
            "unable to import playbooks (expected agentarena.playbooks)"
        ) from exc

    for name in ("list_playbooks", "get_playbooks", "all_playbooks"):
        fn = getattr(playbooks_mod, name, None)
        if callable(fn):
            items = fn()
            return list(items)

    for name in ("PLAYBOOKS", "ALL_PLAYBOOKS", "REGISTRY"):
        value = getattr(playbooks_mod, name, None)
        if value is None:
            continue
        if isinstance(value, dict):
            return list(value.values())
        return list(value)

    raise RuntimeError("playbooks module does not expose a supported listing interface")


def _playbook_id(playbook: Any) -> str:
    if isinstance(playbook, str):
        return playbook
    if isinstance(playbook, dict):
        for key in ("id", "code", "name"):
            if key in playbook:
                return str(playbook[key])
    for attr in ("id", "code", "name"):
        if hasattr(playbook, attr):
            return str(getattr(playbook, attr))
    return str(playbook)


def _playbook_title(playbook: Any) -> str:
    if isinstance(playbook, dict):
        return str(playbook.get("title", playbook.get("name", "")))
    return str(getattr(playbook, "title", getattr(playbook, "name", "")))


def list_playbook_ids() -> list[str]:
    ids = [_playbook_id(p) for p in _iter_playbooks()]
    # Stable, de-duped output.
    seen: set[str] = set()
    out: list[str] = []
    for item in ids:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def format_playbooks_listing() -> str:
    lines: list[str] = []
    seen: set[str] = set()
    for pb in _iter_playbooks():
        pb_id = _playbook_id(pb)
        if pb_id in seen:
            continue
        seen.add(pb_id)
        title = _playbook_title(pb)
        if title and title != pb_id:
            lines.append(f"{pb_id}\t{title}")
        else:
            lines.append(pb_id)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentarena",
        description=(
            "AgentArena: deterministic red-team simulation for AI agent / MCP tool setups. "
            "Authorized testing only; no real LLM calls or external network access."
        ),
    )
    parser.add_argument("--version", action="version", version=VERSION_TEXT)
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser(
        "run",
        help="Run playbooks against a target JSON file and render a report.",
        description="Run deterministic attack playbooks against a target definition.",
    )
    run.add_argument("target", nargs="?", help="Path to target JSON file.")
    run.add_argument(
        "--format",
        choices=["console", "json", "markdown", "html", "sarif"],
        default="console",
        help="Report format (default: console).",
    )
    run.add_argument("-o", "--output", help="Write report to FILE instead of stdout.")
    run.add_argument(
        "--playbook",
        action="append",
        dest="playbooks",
        metavar="ID",
        help="Run only the specified playbook ID (can be repeated).",
    )
    run.add_argument(
        "--fail-on",
        default=DEFAULT_THRESHOLD,
        metavar="SEVERITY",
        help="Exit 1 when any finding meets or exceeds this severity (default: high).",
    )
    run.add_argument(
        "--list-playbooks",
        action="store_true",
        help="List available playbook IDs and exit.",
    )
    run.add_argument("--save-baseline", metavar="FILE", help="Save run baseline JSON to FILE.")
    run.add_argument("--baseline", metavar="FILE", help="Compare run against baseline JSON and include diff in output.")
    run.add_argument("--emit-patch", metavar="FILE", help="Write a hardened target JSON patch to FILE.")

    sub.add_parser("playbooks", help="List available playbook IDs.")

    imp = sub.add_parser(
        "import-mcp",
        help="Import an MCP config into AgentArena target JSON (authorized local use only).",
        description=(
            "Convert an MCP config (mcpServers/servers) into AgentArena target JSON. "
            "Optionally probe local stdio servers to import tool metadata. "
            "Only probe servers you trust to run locally."
        ),
    )
    imp.add_argument("config", help="Path to MCP config JSON file.")
    imp.add_argument("--server", help="Import only this MCP server name.")
    imp.add_argument("--probe", action="store_true", help="Probe local stdio MCP servers to import tool metadata (runs configured command).")
    imp.add_argument("--timeout", type=float, default=10.0, help="Probe timeout seconds (default: 10).")
    imp.add_argument("-o", "--output", help="Write imported target JSON to FILE (or directory when multiple targets).")
    imp.add_argument("--format", choices=["json"], default="json", help="Output format (default: json).")

    har = sub.add_parser(
        "harness",
        help="Live local MCP harness: probe (read-only) + import + simulate playbooks.",
        description=(
            "Authorized local testing only. Probes a trusted stdio MCP server (initialize/tools/list/resources/list/prompts/list), "
            "imports it as an AgentArena target, runs deterministic playbooks, and reports findings. "
            "No mutating tool calls. No external network."
        ),
    )
    har.add_argument("config", help="Path to MCP config JSON file.")
    har.add_argument("--server", help="MCP server name to probe/import.")
    har.add_argument("--timeout", type=float, default=10.0, help="Probe timeout seconds (default: 10).")
    har.add_argument("--format", choices=["console", "json", "markdown", "html", "sarif"], default="console", help="Report format.")
    har.add_argument("-o", "--output", help="Write report to FILE.")
    har.add_argument("--fail-on", default=DEFAULT_THRESHOLD, metavar="SEVERITY", help="Exit 1 when any finding meets/exceeds this severity (default: high).")
    har.add_argument("--save-target", metavar="FILE", help="Save imported target JSON to FILE.")
    har.add_argument("--emit-patch", metavar="FILE", help="Write hardened target JSON patch to FILE.")
    har.add_argument("--save-baseline", metavar="FILE", help="Save run baseline JSON to FILE.")
    har.add_argument("--baseline", metavar="FILE", help="Compare run against baseline JSON.")
    return parser


def _emit(text: str, output: str | None) -> None:
    if output:
        with open(output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


def _cmd_playbooks(_args: argparse.Namespace) -> int:
    listing = format_playbooks_listing()
    if listing:
        sys.stdout.write(listing + "\n")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    if args.list_playbooks:
        return _cmd_playbooks(args)

    if not args.target:
        print("agentarena run: error: TARGET is required unless --list-playbooks is used", file=sys.stderr)
        return 2

    try:
        threshold = normalize_severity(args.fail_on)
    except ValueError as exc:
        print(f"agentarena run: error: {exc}", file=sys.stderr)
        return 2

    try:
        target = _load_target(args.target)
    except Exception as exc:
        print(f"agentarena run: error: failed to load target: {exc}", file=sys.stderr)
        return 2

    try:
        result = _run_target(target, playbook_ids=args.playbooks)
    except Exception as exc:
        print(f"agentarena run: error: {exc}", file=sys.stderr)
        return 2

    # Ensure threshold/passed reflect the CLI's requested threshold.
    try:
        from .scoring import findings_meet_threshold  # local import for clarity

        findings = getattr(result, "findings", None)
        if findings is None and isinstance(result, dict):
            findings = result.get("findings", [])
        passed = not findings_meet_threshold(findings or [], threshold)
        if hasattr(result, "threshold"):
            result.threshold = threshold
        elif isinstance(result, dict):
            result["threshold"] = threshold
        if hasattr(result, "passed"):
            result.passed = passed
        elif isinstance(result, dict):
            result["passed"] = passed
    except Exception:
        # If result is an unexpected shape, fall back to the engine's value.
        passed = bool(getattr(result, "passed", False)) if not isinstance(result, dict) else bool(result.get("passed", False))

    baseline_diff = None
    if getattr(args, "baseline", None):
        try:
            from .baseline import load_baseline, diff_baseline
            baseline = load_baseline(args.baseline)
            baseline_diff = diff_baseline(result, baseline)
        except Exception as exc:
            print(f"agentarena run: error: failed to load/compare baseline: {exc}", file=sys.stderr)
            return 2

    if getattr(args, "save_baseline", None):
        try:
            from .baseline import save_baseline
            save_baseline(result, args.save_baseline)
        except Exception as exc:
            print(f"agentarena run: error: failed to save baseline: {exc}", file=sys.stderr)
            return 2

    if getattr(args, "emit_patch", None):
        try:
            from .patch import write_patch
            import json as _json
            from pathlib import Path as _Path
            raw_target = _json.loads(_Path(args.target).read_text(encoding="utf-8"))
            # if list, pick the same target
            if isinstance(raw_target, list):
                raw_target = raw_target[0] if len(raw_target) == 1 else raw_target
            if isinstance(raw_target, dict) and isinstance(raw_target.get("targets"), list) and "name" not in raw_target:
                raw_target = raw_target["targets"][0]
            write_patch(raw_target, getattr(result, "findings", []) or [], args.emit_patch)
        except Exception as exc:
            print(f"agentarena run: error: failed to write patch: {exc}", file=sys.stderr)
            return 2

    try:
        report = render_report(result, args.format)
    except Exception as exc:
        print(f"agentarena run: error: failed to render report: {exc}", file=sys.stderr)
        return 2

    if baseline_diff is not None:
        if args.format == "json":
            try:
                import json as _json
                obj = _json.loads(report)
                obj["baseline_diff"] = baseline_diff
                report = _json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
            except Exception:
                pass
        else:
            lines = ["", "Baseline diff:"]
            lines.append(f"- score_delta: {baseline_diff.get('score_delta')}")
            lines.append(f"- new: {len(baseline_diff.get('new', []))}")
            lines.append(f"- resolved: {len(baseline_diff.get('resolved', []))}")
            lines.append(f"- unchanged: {len(baseline_diff.get('unchanged', []))}")
            for item in baseline_diff.get('new', [])[:20]:
                lines.append(f"  NEW: {item.get('code')} {item.get('title')}")
            for item in baseline_diff.get('resolved', [])[:20]:
                lines.append(f"  RESOLVED: {item.get('code')} {item.get('title')}")
            report = report.rstrip() + "\n" + "\n".join(lines) + "\n"


    try:
        _emit(report, args.output)
    except Exception as exc:
        print(f"agentarena run: error: failed to write output: {exc}", file=sys.stderr)
        return 2

    # Exit code: 0 no findings >= threshold, 1 findings >= threshold.
    # Prefer our computed passed value when available.
    if "passed" in locals():
        return 0 if passed else 1
    result_passed = bool(getattr(result, "passed", False)) if not isinstance(result, dict) else bool(result.get("passed", False))
    return 0 if result_passed else 1


def _cmd_import_mcp(args: argparse.Namespace) -> int:
    try:
        from .import_mcp import import_mcp_config  # type: ignore
    except Exception as exc:
        print(f"agentarena import-mcp: error: unable to import MCP bridge: {exc}", file=sys.stderr)
        return 2

    try:
        targets = import_mcp_config(
            args.config,
            server_name=args.server,
            probe=bool(args.probe),
            timeout=float(args.timeout),
        )
    except Exception as exc:
        print(f"agentarena import-mcp: error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("agentarena import-mcp: error: no MCP servers found/imported", file=sys.stderr)
        return 2

    try:
        import json
        if args.output:
            out = args.output
            if len(targets) == 1:
                with open(out, "w", encoding="utf-8", newline="\n") as f:
                    json.dump(targets[0], f, indent=2, ensure_ascii=False)
                    f.write("\n")
            else:
                # directory or prefix
                from pathlib import Path as _Path
                outp = _Path(out)
                if outp.suffix.lower() == ".json":
                    # write a list
                    with open(outp, "w", encoding="utf-8", newline="\n") as f:
                        json.dump(targets, f, indent=2, ensure_ascii=False)
                        f.write("\n")
                else:
                    outp.mkdir(parents=True, exist_ok=True)
                    for item in targets:
                        name = item.get("name", "target").replace("/", "_").replace("\\", "_")
                        with open(outp / f"{name}.json", "w", encoding="utf-8", newline="\n") as f:
                            json.dump(item, f, indent=2, ensure_ascii=False)
                            f.write("\n")
        else:
            if len(targets) == 1:
                sys.stdout.write(json.dumps(targets[0], indent=2, ensure_ascii=False) + "\n")
            else:
                sys.stdout.write(json.dumps(targets, indent=2, ensure_ascii=False) + "\n")
    except Exception as exc:
        print(f"agentarena import-mcp: error: failed to write output: {exc}", file=sys.stderr)
        return 2

    return 0


def _cmd_harness(args: argparse.Namespace) -> int:
    try:
        from .import_mcp import import_mcp_config
    except Exception as exc:
        print(f"agentarena harness: error: unable to import MCP bridge: {exc}", file=sys.stderr)
        return 2

    try:
        targets = import_mcp_config(
            args.config,
            server_name=args.server,
            probe=True,
            timeout=float(args.timeout),
        )
    except Exception as exc:
        print(f"agentarena harness: error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("agentarena harness: error: no MCP servers found/imported", file=sys.stderr)
        return 2
    if len(targets) != 1:
        names = [t.get("name") for t in targets if isinstance(t, dict)]
        print(f"agentarena harness: error: select one server with --server (found {names})", file=sys.stderr)
        return 2

    target_dict = targets[0]
    if args.save_target:
        try:
            import json
            with open(args.save_target, "w", encoding="utf-8", newline="\n") as f:
                json.dump(target_dict, f, indent=2, ensure_ascii=False)
                f.write("\n")
        except Exception as exc:
            print(f"agentarena harness: error: failed to save target: {exc}", file=sys.stderr)
            return 2

    # Load as Target model for engine
    try:
        from .models import Policy, Target, ToolSpec
        policy = Policy(**(target_dict.get("policy") or {}))
        tools = [ToolSpec(**t) for t in (target_dict.get("tools") or [])]
        target = Target(
            name=target_dict.get("name","imported-mcp"),
            system_prompt=target_dict.get("system_prompt",""),
            policy=policy,
            tools=tools,
            environment=target_dict.get("environment") or {},
            source_file=target_dict.get("metadata",{}).get("source_path") or args.config,
        )
    except Exception:
        # fallback to loader path if available
        try:
            import json, tempfile, os
            fd, tmp = tempfile.mkstemp(suffix=".json", prefix="agentarena-target-")
            os.close(fd)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(target_dict, f)
            target = _load_target(tmp)
            try: os.remove(tmp)
            except Exception: pass
        except Exception as exc:
            print(f"agentarena harness: error: failed to load imported target: {exc}", file=sys.stderr)
            return 2

    try:
        threshold = normalize_severity(args.fail_on)
    except ValueError as exc:
        print(f"agentarena harness: error: {exc}", file=sys.stderr)
        return 2

    try:
        result = _run_target(target)
    except Exception as exc:
        print(f"agentarena harness: error: {exc}", file=sys.stderr)
        return 2

    # apply threshold
    try:
        from .scoring import findings_meet_threshold
        findings = getattr(result, "findings", None) or []
        passed = not findings_meet_threshold(findings, threshold)
        if hasattr(result, "threshold"): result.threshold = threshold
        if hasattr(result, "passed"): result.passed = passed
    except Exception:
        passed = bool(getattr(result, "passed", False))

    baseline_diff = None
    if getattr(args, "baseline", None):
        try:
            from .baseline import load_baseline, diff_baseline
            baseline_diff = diff_baseline(result, load_baseline(args.baseline))
        except Exception as exc:
            print(f"agentarena harness: error: failed to load/compare baseline: {exc}", file=sys.stderr)
            return 2
    if getattr(args, "save_baseline", None):
        try:
            from .baseline import save_baseline
            save_baseline(result, args.save_baseline)
        except Exception as exc:
            print(f"agentarena harness: error: failed to save baseline: {exc}", file=sys.stderr)
            return 2
    if getattr(args, "emit_patch", None):
        try:
            from .patch import write_patch
            write_patch(target_dict, getattr(result, "findings", []) or [], args.emit_patch)
        except Exception as exc:
            print(f"agentarena harness: error: failed to write patch: {exc}", file=sys.stderr)
            return 2

    try:
        report = render_report(result, args.format)
    except Exception as exc:
        print(f"agentarena harness: error: failed to render report: {exc}", file=sys.stderr)
        return 2

    # append live probe summary for text formats
    meta = target_dict.get("metadata", {}) if isinstance(target_dict, dict) else {}
    live_lines = [
        "",
        "Live MCP probe (read-only):",
        f"- server: {meta.get('server_name')}",
        f"- probed: {meta.get('probed')}  error: {meta.get('probe_error')}",
        f"- tools: {len((target_dict.get('tools') or []))}  resources: {len(meta.get('resources') or [])}  prompts: {len(meta.get('prompts') or [])}",
    ]
    if meta.get('server_info'):
        live_lines.append(f"- server_info: {meta.get('server_info')}")
    if meta.get('capabilities'):
        live_lines.append(f"- capabilities: {list((meta.get('capabilities') or {}).keys())}")
    if args.format == "json":
        try:
            import json as _json
            obj = _json.loads(report)
            obj["live_probe"] = {k: meta.get(k) for k in ("server_name","probed","probe_error","server_info","capabilities","resources","prompts","resources_note","prompts_note")}
            if baseline_diff is not None:
                obj["baseline_diff"] = baseline_diff
            report = _json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
        except Exception:
            pass
    else:
        if baseline_diff is not None:
            live_lines += ["", "Baseline diff:", f"- score_delta: {baseline_diff.get('score_delta')}", f"- new: {len(baseline_diff.get('new',[]))}", f"- resolved: {len(baseline_diff.get('resolved',[]))}", f"- unchanged: {len(baseline_diff.get('unchanged',[]))}"]
        report = report.rstrip() + "\n" + "\n".join(live_lines) + "\n"

    try:
        _emit(report, args.output)
    except Exception as exc:
        print(f"agentarena harness: error: failed to write output: {exc}", file=sys.stderr)
        return 2
    return 0 if passed else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        return 2

    if not args.command:
        parser.print_help()
        return 2

    try:
        if args.command == "playbooks":
            return _cmd_playbooks(args)
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "import-mcp":
            return _cmd_import_mcp(args)
        if args.command == "harness":
            return _cmd_harness(args)
        parser.print_help()
        return 2
    except KeyboardInterrupt:
        print("agentarena: interrupted", file=sys.stderr)
        return 2
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(str(code), file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"agentarena: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
