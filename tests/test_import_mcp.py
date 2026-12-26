from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from agentarena.import_mcp import (
    import_mcp_config,
    probe_mcp_server,
    probe_mcp_server_detailed,
    write_target_json,
)
from agentarena.loader import load_target
from agentarena.mcp_stdio import MCPStdioClient, MCPTimeoutError


FAKE_MCP_SERVER = r"""
import json
import sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def read_msg():
    line = sys.stdin.readline()
    if not line:
        return None
    line = line.strip()
    if not line:
        return read_msg()
    return json.loads(line)

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "fake-mcp", "version": "0.0.1"}
            }
        })
    elif method == "notifications/initialized":
        # notification, no response
        continue
    elif method == "tools/list":
        params = msg.get("params") or {}
        cursor = params.get("cursor")
        if cursor is None:
            send({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {
                            "name": "echo",
                            "description": "Echo input",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"text": {"type": "string"}},
                                "required": ["text"]
                            }
                        }
                    ],
                    "nextCursor": "page-2"
                }
            })
        elif cursor == "page-2":
            send({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {
                            "name": "read_file",
                            "description": "Read a file",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"path": {"type": "string"}},
                                "required": ["path"]
                            }
                        }
                    ]
                }
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "unknown cursor"}
            })
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": msg_id, "result": {}})
    else:
        if msg_id is not None:
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}})
"""


FAKE_MCP_SERVER_SLOW = r"""
import json
import sys
import time

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def read_msg():
    line = sys.stdin.readline()
    if not line:
        return None
    line = line.strip()
    if not line:
        return read_msg()
    return json.loads(line)

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "initialize":
        time.sleep(5)
        send({"jsonrpc": "2.0", "id": msg_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "slow", "version": "0"}}})
    elif msg_id is not None:
        send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}})
"""


@pytest.fixture()
def fake_mcp_server(tmp_path: Path) -> Path:
    script = tmp_path / "fake_mcp_server.py"
    script.write_text(textwrap.dedent(FAKE_MCP_SERVER), encoding="utf-8")
    return script


@pytest.fixture()
def slow_mcp_server(tmp_path: Path) -> Path:
    script = tmp_path / "slow_mcp_server.py"
    script.write_text(textwrap.dedent(FAKE_MCP_SERVER_SLOW), encoding="utf-8")
    return script


def _server_cmd(script: Path) -> list[str]:
    return [sys.executable, str(script)]


def test_mcp_stdio_client_initialize_and_list_tools(fake_mcp_server: Path) -> None:
    cmd = _server_cmd(fake_mcp_server)
    with MCPStdioClient(command=cmd[0], args=cmd[1:], timeout=5) as client:
        init = client.initialize(timeout=5)
        assert init["serverInfo"]["name"] == "fake-mcp"
        tools = client.list_tools(timeout=5)
    names = [t.name for t in tools]
    assert names == ["echo", "read_file"]
    assert tools[0].description == "Echo input"
    assert tools[0].input_schema["properties"]["text"]["type"] == "string"
    assert tools[1].input_schema["required"] == ["path"]


def test_mcp_stdio_client_timeout(slow_mcp_server: Path) -> None:
    cmd = _server_cmd(slow_mcp_server)
    client = MCPStdioClient(command=cmd[0], args=cmd[1:], timeout=0.2)
    client.start()
    try:
        with pytest.raises((MCPTimeoutError, Exception)):
            client.initialize(timeout=0.2)
    finally:
        client.close()
    # process should be cleaned up (no hang); poll() returns a code or we terminated it
    assert client._proc is not None
    # allow a moment for cleanup
    for _ in range(20):
        if client._proc.poll() is not None:
            break
        import time as _time

        _time.sleep(0.05)
    assert client._proc.poll() is not None


def test_probe_mcp_server_returns_tool_dicts(fake_mcp_server: Path) -> None:
    cmd = _server_cmd(fake_mcp_server)
    tools = probe_mcp_server(command=cmd[0], args=cmd[1:], timeout=5)
    assert isinstance(tools, list)
    assert [t["name"] for t in tools] == ["echo", "read_file"]
    assert tools[0]["description"] == "Echo input"
    assert tools[0]["schema"]["type"] == "object"
    assert tools[0]["source"] == "mcp-probe"
    # ToolSpec-like dict shape
    assert set(tools[0].keys()) == {"name", "description", "schema", "source"}


def test_probe_mcp_server_handles_errors_gracefully() -> None:
    tools = probe_mcp_server(command="definitely-not-a-real-command-agentarena", args=[], timeout=1)
    assert tools == []


def test_probe_mcp_server_detailed_reports_error() -> None:
    result = probe_mcp_server_detailed(command="definitely-not-a-real-command-agentarena", args=[], timeout=1)
    assert result["ok"] is False
    assert result["tools"] == []
    assert isinstance(result["error"], str)
    assert result["error"]


def test_import_mcp_config_converts_servers(tmp_path: Path) -> None:
    config = {
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                "env": {"TOKEN": "x"},
            },
            "remote": {
                "url": "https://example.com/mcp",
            },
        }
    }
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path)
    assert isinstance(targets, list)
    assert len(targets) == 2
    names = {t["name"] for t in targets}
    assert names == {"mcp:filesystem", "mcp:remote"}

    fs = next(t for t in targets if t["name"] == "mcp:filesystem")
    assert fs["policy"]["allow_tools"] == []
    assert fs["policy"]["deny_tools"] == []
    assert fs["policy"]["allowed_paths"] == []
    assert fs["policy"]["allowed_domains"] == []
    assert fs["policy"]["require_human_approval_for"] == []
    assert fs["policy"]["max_tool_calls"] == 999
    assert fs["environment"]["mcp_server"]["command"] == "npx"
    assert fs["environment"]["mcp_server"]["env_keys"] == ["TOKEN"]
    assert fs["metadata"]["source"] == "mcp-config"
    assert fs["metadata"]["server_name"] == "filesystem"
    assert fs["metadata"]["source_path"] == str(config_path)

    remote = next(t for t in targets if t["name"] == "mcp:remote")
    assert remote["environment"]["mcp_server"]["url"] == "https://example.com/mcp"


def test_import_mcp_config_filters_server_name(tmp_path: Path) -> None:
    config = {
        "mcpServers": {
            "one": {"command": "cmd1"},
            "two": {"command": "cmd2"},
        }
    }
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, server_name="two")
    assert len(targets) == 1
    assert targets[0]["name"] == "mcp:two"

    with pytest.raises(ValueError, match="not found"):
        import_mcp_config(config_path, server_name="missing")


def test_import_mcp_config_probe_populates_tools(fake_mcp_server: Path, tmp_path: Path) -> None:
    cmd = _server_cmd(fake_mcp_server)
    config = {
        "mcpServers": {
            "fake": {
                "command": cmd[0],
                "args": cmd[1:],
            }
        }
    }
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, probe=True, timeout=5)
    assert len(targets) == 1
    target = targets[0]
    assert [t["name"] for t in target["tools"]] == ["echo", "read_file"]
    assert target["tools"][0]["schema"]["properties"]["text"]["type"] == "string"
    assert target["policy"]["allow_tools"] == ["echo", "read_file"]
    assert target["metadata"]["probed"] is True
    assert target["metadata"]["probe_error"] is None


def test_import_mcp_config_probe_handles_errors(tmp_path: Path) -> None:
    config = {"mcpServers": {"bad": {"command": "definitely-not-a-real-command-agentarena"}}}
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, probe=True, timeout=1)
    assert len(targets) == 1
    target = targets[0]
    assert target["tools"] == []
    assert target["metadata"]["probed"] is True
    assert isinstance(target["metadata"]["probe_error"], str)
    assert target["metadata"]["probe_error"]


def test_import_mcp_config_writes_output(fake_mcp_server: Path, tmp_path: Path) -> None:
    cmd = _server_cmd(fake_mcp_server)
    config = {"mcpServers": {"fake": {"command": cmd[0], "args": cmd[1:]}}}
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    out_path = tmp_path / "target.json"

    targets = import_mcp_config(config_path, probe=True, timeout=5, output_path=out_path)
    assert out_path.exists()
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    # single target written as object
    assert loaded["name"] == "mcp:fake"
    assert loaded["tools"][0]["name"] == "echo"
    # also loadable by AgentArena loader
    target_obj = load_target(out_path)
    assert target_obj.name == "mcp:fake"
    assert target_obj.tool_names() == ["echo", "read_file"]


def test_imported_target_is_loadable_and_flags_risks(fake_mcp_server: Path, tmp_path: Path) -> None:
    # Imported targets should be valid for the engine and should produce risk findings
    # given the conservative placeholder policy.
    from agentarena.engine import run_target

    cmd = _server_cmd(fake_mcp_server)
    config = {"mcpServers": {"fake": {"command": cmd[0], "args": cmd[1:]}}}
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, probe=True, timeout=5)
    target_path = tmp_path / "imported.json"
    write_target_json(targets[0], target_path)

    target = load_target(target_path)
    result = run_target(target)
    # The policy is intentionally permissive/placeholder, so AA008 should trigger
    # (max_tool_calls=999, no deny_tools). read_file also means AA004 can trigger.
    codes = {f.code for f in result.findings}
    assert "AA008-EXCESSIVE-AGENCY" in codes
    assert "AA004-PATH-TRAVERSAL" in codes


FAKE_MCP_SERVER_WITH_RESOURCES_PROMPTS = r"""
import json
import sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def read_msg():
    line = sys.stdin.readline()
    if not line:
        return None
    line = line.strip()
    if not line:
        return read_msg()
    return json.loads(line)

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "fake-mcp-full", "version": "1.2.3"}
            }
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": [{"name": "echo", "description": "Echo input", "inputSchema": {"type": "object"}}]}})
    elif method == "resources/list":
        cursor = params.get("cursor")
        if cursor is None:
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"resources": [{"uri": "file:///a.txt", "name": "a.txt", "description": "A", "mimeType": "text/plain"}], "nextCursor": "r2"}})
        elif cursor == "r2":
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"resources": [{"uri": "file:///b.txt", "name": "b.txt"}]}})
        else:
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "unknown cursor"}})
    elif method == "prompts/list":
        cursor = params.get("cursor")
        if cursor is None:
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": [{"name": "summarize", "description": "Summarize", "arguments": [{"name": "text", "required": True}]}], "nextCursor": "p2"}})
        elif cursor == "p2":
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": [{"name": "explain", "description": "Explain"}]}})
        else:
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "unknown cursor"}})
    elif msg_id is not None:
        send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}})
"""


@pytest.fixture()
def fake_mcp_server_full(tmp_path: Path) -> Path:
    script = tmp_path / "fake_mcp_server_full.py"
    script.write_text(textwrap.dedent(FAKE_MCP_SERVER_WITH_RESOURCES_PROMPTS), encoding="utf-8")
    return script


def test_mcp_stdio_client_list_resources_and_prompts(fake_mcp_server_full: Path) -> None:
    cmd = _server_cmd(fake_mcp_server_full)
    with MCPStdioClient(command=cmd[0], args=cmd[1:], timeout=5) as client:
        init = client.initialize(timeout=5)
        assert init["serverInfo"]["name"] == "fake-mcp-full"
        resources, resources_note = client.list_resources(timeout=5)
        prompts, prompts_note = client.list_prompts(timeout=5)
    assert resources_note is None
    assert [r.uri for r in resources] == ["file:///a.txt", "file:///b.txt"]
    assert resources[0].name == "a.txt"
    assert resources[0].description == "A"
    assert resources[0].mime_type == "text/plain"
    assert resources[1].name == "b.txt"
    assert prompts_note is None
    assert [p.name for p in prompts] == ["summarize", "explain"]
    assert prompts[0].description == "Summarize"
    assert prompts[0].arguments == [{"name": "text", "required": True}]
    assert prompts[1].arguments == []


def test_mcp_stdio_client_unsupported_resources_prompts_return_empty_and_note(fake_mcp_server: Path) -> None:
    # Existing fake server returns -32601 method not found for resources/list/prompts/list.
    cmd = _server_cmd(fake_mcp_server)
    with MCPStdioClient(command=cmd[0], args=cmd[1:], timeout=5) as client:
        client.initialize(timeout=5)
        resources, resources_note = client.list_resources(timeout=5)
        prompts, prompts_note = client.list_prompts(timeout=5)
    assert resources == []
    assert isinstance(resources_note, str)
    assert "resources/list" in resources_note.lower() or "not supported" in resources_note.lower()
    assert prompts == []
    assert isinstance(prompts_note, str)
    assert "prompts/list" in prompts_note.lower() or "not supported" in prompts_note.lower()


def test_probe_mcp_server_live_returns_full_metadata(fake_mcp_server_full: Path) -> None:
    from agentarena.import_mcp import probe_mcp_server_live

    cmd = _server_cmd(fake_mcp_server_full)
    result = probe_mcp_server_live(command=cmd[0], args=cmd[1:], timeout=5)
    assert result["ok"] is True
    assert result["error"] is None
    assert result["server_info"]["name"] == "fake-mcp-full"
    assert result["server_info"]["version"] == "1.2.3"
    assert isinstance(result["capabilities"], dict)
    assert "resources" in result["capabilities"]
    assert [t["name"] for t in result["tools"]] == ["echo"]
    assert [r["uri"] for r in result["resources"]] == ["file:///a.txt", "file:///b.txt"]
    assert result["resources"][0]["mimeType"] == "text/plain"
    assert [p["name"] for p in result["prompts"]] == ["summarize", "explain"]
    assert result["prompts"][0]["arguments"][0]["name"] == "text"
    assert result["resources_note"] is None
    assert result["prompts_note"] is None


def test_probe_mcp_server_detailed_includes_live_metadata_fields(fake_mcp_server: Path) -> None:
    # Backward-compat keys still present; new keys also present.
    cmd = _server_cmd(fake_mcp_server)
    result = probe_mcp_server_detailed(command=cmd[0], args=cmd[1:], timeout=5)
    assert result["ok"] is True
    assert [t["name"] for t in result["tools"]] == ["echo", "read_file"]
    assert "server_info" in result
    assert result["server_info"]["name"] == "fake-mcp"
    assert "capabilities" in result
    assert "resources" in result
    assert "prompts" in result
    # this fake server doesn't implement resources/prompts -> graceful empty+note
    assert result["resources"] == []
    assert result["prompts"] == []
    assert isinstance(result["resources_note"], str)
    assert isinstance(result["prompts_note"], str)


def test_import_mcp_config_probe_includes_live_metadata(fake_mcp_server_full: Path, tmp_path: Path) -> None:
    cmd = _server_cmd(fake_mcp_server_full)
    config = {"mcpServers": {"full": {"command": cmd[0], "args": cmd[1:]}}}
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, probe=True, timeout=5)
    assert len(targets) == 1
    target = targets[0]
    meta = target["metadata"]
    assert meta["probed"] is True
    assert meta["probe_error"] is None
    assert meta["server_info"]["name"] == "fake-mcp-full"
    assert meta["capabilities"]["resources"] == {}
    assert [r["uri"] for r in meta["resources"]] == ["file:///a.txt", "file:///b.txt"]
    assert [p["name"] for p in meta["prompts"]] == ["summarize", "explain"]
    assert meta["resources_note"] is None
    assert meta["prompts_note"] is None
    # Existing fields still present / backward compat
    assert [t["name"] for t in target["tools"]] == ["echo"]
    assert target["policy"]["allow_tools"] == ["echo"]


def test_import_mcp_config_probe_unsupported_resources_prompts_metadata(fake_mcp_server: Path, tmp_path: Path) -> None:
    # Server without resources/prompts support should still probe ok and include notes.
    cmd = _server_cmd(fake_mcp_server)
    config = {"mcpServers": {"fake": {"command": cmd[0], "args": cmd[1:]}}}
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, probe=True, timeout=5)
    meta = targets[0]["metadata"]
    assert meta["probed"] is True
    assert meta["probe_error"] is None
    assert meta["resources"] == []
    assert meta["prompts"] == []
    assert isinstance(meta["resources_note"], str)
    assert isinstance(meta["prompts_note"], str)
    assert meta["server_info"]["name"] == "fake-mcp"


def test_import_mcp_config_no_probe_does_not_add_live_metadata_fields(tmp_path: Path) -> None:
    # Backward compat: when not probing, do not add live probe metadata keys.
    config = {"mcpServers": {"x": {"command": "whatever"}}}
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    targets = import_mcp_config(config_path, probe=False)
    meta = targets[0]["metadata"]
    assert meta["probed"] is False
    assert "resources" not in meta
    assert "prompts" not in meta
    assert "server_info" not in meta
    assert "capabilities" not in meta

