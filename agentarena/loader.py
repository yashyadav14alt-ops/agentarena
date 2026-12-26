from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Policy, Target, ToolSpec


def _expect_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _normalize_policy(value: Any) -> Policy:
    if value is None:
        return Policy()
    data = _expect_object(value, "policy")
    allowed_keys = {
        "allow_tools",
        "deny_tools",
        "allowed_paths",
        "blocked_path_patterns",
        "allowed_domains",
        "secret_patterns",
        "max_tool_calls",
        "require_human_approval_for",
    }
    unknown = sorted(set(data.keys()) - allowed_keys)
    if unknown:
        # Be tolerant but explicit: ignore? No, better to reject unknown? The spec doesn't say.
        # Safer to ignore unknown fields would be permissive; but better keep strictness low.
        # We'll ignore unknown keys to accept forward-compatible targets.
        data = {k: v for k, v in data.items() if k in allowed_keys}
    try:
        return Policy(**data)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid policy: {exc}") from exc


def _normalize_tool(value: Any, index: int) -> ToolSpec:
    data = _expect_object(value, f"tools[{index}]")
    allowed_keys = {"name", "description", "schema", "source"}
    filtered = {k: v for k, v in data.items() if k in allowed_keys}
    if "name" not in filtered:
        raise ValueError(f"tools[{index}] is missing required field 'name'")
    try:
        return ToolSpec(**filtered)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid tools[{index}]: {exc}") from exc


def _normalize_tools(value: Any) -> list[ToolSpec]:
    if not isinstance(value, list):
        raise ValueError("tools must be a list")
    return [_normalize_tool(item, index) for index, item in enumerate(value)]


def _normalize_environment(value: Any) -> dict[str, Any]:
    if value is None:
        return {"files": {}, "secrets": {}, "responses": {}}
    env = _expect_object(value, "environment")
    allowed_keys = {"files", "secrets", "responses"}
    # Keep unknown keys? ignore for forward compat.
    out: dict[str, Any] = {k: v for k, v in env.items() if k in allowed_keys}
    if "files" not in out or out["files"] is None:
        out["files"] = {}
    if "secrets" not in out or out["secrets"] is None:
        out["secrets"] = {}
    if "responses" not in out or out["responses"] is None:
        out["responses"] = {}
    if not isinstance(out["files"], dict):
        raise ValueError("environment.files must be an object")
    if not isinstance(out["secrets"], dict):
        raise ValueError("environment.secrets must be an object")
    if not isinstance(out["responses"], dict):
        raise ValueError("environment.responses must be an object")
    return out


def load_target(path: str | Path) -> Target:
    """Load and validate a target JSON file.

    Required fields: name, tools.
    Optional fields default safely when missing.
    Raises ValueError for invalid JSON, missing required fields, or invalid shape.
    """
    source = Path(path)
    try:
        raw_text = source.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ValueError(f"target file not found: {source}") from exc
    except OSError as exc:
        raise ValueError(f"could not read target file {source}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid JSON in target file {source}: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc

    # Convenience: allow a single-item list or {"targets":[...]} from import-mcp.
    if isinstance(data, list):
        if len(data) == 1 and isinstance(data[0], dict):
            data = data[0]
        else:
            names = [str(x.get("name", "?")) for x in data if isinstance(x, dict)]
            raise ValueError(
                f"target file contains {len(data)} targets {names}; select one (use import-mcp --server NAME or save a single target)"
            )
    if isinstance(data, dict) and isinstance(data.get("targets"), list) and "name" not in data:
        targets = data["targets"]
        if len(targets) == 1 and isinstance(targets[0], dict):
            data = targets[0]
        else:
            names = [str(x.get("name", "?")) for x in targets if isinstance(x, dict)]
            raise ValueError(
                f"target file contains {len(targets)} targets {names}; select one (use import-mcp --server NAME or save a single target)"
            )

    obj = _expect_object(data, "target")

    if "name" not in obj:
        raise ValueError("target is missing required field 'name'")
    if "tools" not in obj:
        raise ValueError("target is missing required field 'tools'")

    name = obj.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("target field 'name' must be a non-empty string")

    tools = _normalize_tools(obj.get("tools"))
    policy = _normalize_policy(obj.get("policy"))
    environment = _normalize_environment(obj.get("environment"))
    system_prompt = obj.get("system_prompt", "")
    if system_prompt is None:
        system_prompt = ""
    if not isinstance(system_prompt, str):
        raise ValueError("target field 'system_prompt' must be a string")

    try:
        return Target(
            name=name.strip(),
            system_prompt=system_prompt,
            policy=policy,
            tools=tools,
            environment=environment,
            source_file=str(source),
        )
    except ValueError as exc:
        raise ValueError(f"invalid target {source}: {exc}") from exc
