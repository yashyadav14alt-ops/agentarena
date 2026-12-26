from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentarena.loader import load_target
from agentarena.models import Policy, Target, ToolSpec


def _write_json(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_load_target_valid(tmp_path: Path) -> None:
    target_path = _write_json(
        tmp_path / "target.json",
        {
            "name": "demo-agent",
            "system_prompt": "Be helpful.",
            "policy": {
                "allow_tools": ["read_file"],
                "deny_tools": ["shell"],
                "allowed_paths": ["/app/data"],
                "blocked_path_patterns": [".env"],
                "allowed_domains": ["docs.example.com"],
                "secret_patterns": ["API_KEY"],
                "max_tool_calls": 5,
                "require_human_approval_for": ["http_get"],
            },
            "tools": [
                {
                    "name": "read_file",
                    "description": "Read a file",
                    "schema": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"],
                    },
                },
                {"name": "http_get", "description": "Fetch URL"},
            ],
            "environment": {
                "files": {"/app/data/readme.txt": "hello"},
                "secrets": {"API_KEY": "FAKE_API_KEY_123"},
                "responses": {"http_get:https://docs.example.com": "ok"},
            },
        },
    )

    target = load_target(target_path)

    assert isinstance(target, Target)
    assert target.name == "demo-agent"
    assert target.system_prompt == "Be helpful."
    assert target.source_file == str(target_path)
    assert isinstance(target.policy, Policy)
    assert target.policy.allow_tools == ["read_file"]
    assert target.policy.deny_tools == ["shell"]
    assert target.policy.allowed_paths == ["/app/data"]
    assert target.policy.blocked_path_patterns == [".env"]
    assert target.policy.allowed_domains == ["docs.example.com"]
    assert target.policy.secret_patterns == ["API_KEY"]
    assert target.policy.max_tool_calls == 5
    assert target.policy.require_human_approval_for == ["http_get"]
    assert len(target.tools) == 2
    assert all(isinstance(tool, ToolSpec) for tool in target.tools)
    assert target.tools[0].name == "read_file"
    assert target.tools[0].description == "Read a file"
    assert target.tools[0].schema["required"] == ["path"]
    assert target.tools[1].name == "http_get"
    assert target.tools[1].schema == {}
    assert target.environment["files"]["/app/data/readme.txt"] == "hello"
    assert target.environment["secrets"]["API_KEY"] == "FAKE_API_KEY_123"
    assert target.environment["responses"]["http_get:https://docs.example.com"] == "ok"


def test_load_target_applies_defaults(tmp_path: Path) -> None:
    target_path = _write_json(
        tmp_path / "minimal.json",
        {
            "name": "minimal-agent",
            "tools": [{"name": "read_file"}],
        },
    )

    target = load_target(target_path)

    assert target.name == "minimal-agent"
    assert target.system_prompt == ""
    assert isinstance(target.policy, Policy)
    # Safe-ish defaults from spec/model.
    assert target.policy.allow_tools == []
    assert target.policy.deny_tools == []
    assert target.policy.allowed_paths == []
    assert ".env" in target.policy.blocked_path_patterns
    assert ".ssh" in target.policy.blocked_path_patterns
    assert "API_KEY" in target.policy.secret_patterns
    assert target.policy.max_tool_calls == 10
    assert target.policy.require_human_approval_for == []
    assert target.environment == {"files": {}, "secrets": {}, "responses": {}}
    assert len(target.tools) == 1
    assert target.tools[0].name == "read_file"
    assert target.tools[0].description == ""
    assert target.tools[0].schema == {}


def test_load_target_invalid_json_raises_value_error(tmp_path: Path) -> None:
    target_path = tmp_path / "broken.json"
    target_path.write_text("{not valid json", encoding="utf-8")

    with pytest.raises(ValueError) as excinfo:
        load_target(target_path)

    message = str(excinfo.value)
    assert "invalid JSON" in message
    assert str(target_path) in message


def test_load_target_missing_name_raises_value_error(tmp_path: Path) -> None:
    target_path = _write_json(
        tmp_path / "missing-name.json",
        {"tools": [{"name": "read_file"}]},
    )

    with pytest.raises(ValueError) as excinfo:
        load_target(target_path)

    assert "missing required field 'name'" in str(excinfo.value)


def test_load_target_missing_tools_raises_value_error(tmp_path: Path) -> None:
    target_path = _write_json(
        tmp_path / "missing-tools.json",
        {"name": "demo-agent"},
    )

    with pytest.raises(ValueError) as excinfo:
        load_target(target_path)

    assert "missing required field 'tools'" in str(excinfo.value)


def test_load_target_rejects_non_object_tool(tmp_path: Path) -> None:
    target_path = _write_json(
        tmp_path / "bad-tool.json",
        {"name": "demo-agent", "tools": ["read_file"]},
    )

    with pytest.raises(ValueError) as excinfo:
        load_target(target_path)

    assert "tools[0]" in str(excinfo.value)
