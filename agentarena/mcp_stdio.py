from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, IO

JSONRPC_VERSION = "2.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"


class MCPError(RuntimeError):
    """Base error for MCP stdio client failures."""


class MCPTimeoutError(MCPError):
    """Raised when the server does not respond in time."""


class MCPProtocolError(MCPError):
    """Raised when the server sends malformed or unexpected data."""


@dataclass(slots=True)
class MCPTool:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class MCPResource:
    uri: str
    name: str = ""
    description: str = ""
    mime_type: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class MCPPrompt:
    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def _is_unsupported_method_error(exc: Exception) -> bool:
    # JSON-RPC "Method not found" is -32601; some servers use other messages/codes.
    if not isinstance(exc, MCPError):
        return False
    msg = str(exc).lower()
    return (
        "(-32601)" in msg
        or "method not found" in msg
        or "not implemented" in msg
        or "unsupported" in msg and "method" in msg
    )


def _json_dumps(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _normalize_headers(raw: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers


class MCPStdioClient:
    """Minimal stdio JSON-RPC MCP client.

    Supports newline-delimited JSON messages (preferred) and also tolerates
    Content-Length framed messages. Intended for local, authorized probing only.
    """

    def __init__(
        self,
        command: str,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.command = command
        self.args = list(args or [])
        self.cwd = cwd
        self.timeout = float(timeout)
        self._env = os.environ.copy()
        if env:
            # Allow overriding/adding env vars; values must be strings.
            for k, v in env.items():
                self._env[str(k)] = str(v)
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._messages: "queue.Queue[dict[str, Any] | Exception]" = queue.Queue()
        self._next_id = 1
        self._closed = False

    def __enter__(self) -> "MCPStdioClient":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @property
    def proc(self) -> subprocess.Popen[bytes]:
        if self._proc is None:
            raise MCPError("MCP process is not started")
        return self._proc

    def start(self) -> None:
        if self._proc is not None:
            return
        try:
            self._proc = subprocess.Popen(
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.cwd,
                env=self._env,
            )
        except OSError as exc:
            raise MCPError(f"failed to start MCP server {self.command!r}: {exc}") from exc

        self._reader_thread = threading.Thread(target=self._read_stdout_loop, name="mcp-stdout", daemon=True)
        self._reader_thread.start()
        self._stderr_thread = threading.Thread(target=self._drain_stderr_loop, name="mcp-stderr", daemon=True)
        self._stderr_thread.start()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        if proc is None:
            return
        # Close stdin first to encourage clean exit.
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except Exception:
            pass
        # Give it a moment to exit.
        try:
            proc.wait(timeout=1.0)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        # Close remaining pipes.
        for stream_name in ("stdout", "stderr"):
            stream = getattr(proc, stream_name, None)
            try:
                if stream and not stream.closed:
                    stream.close()
            except Exception:
                pass

    def _drain_stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            while True:
                chunk = proc.stderr.readline()
                if not chunk:
                    break
        except Exception:
            # Stderr is best-effort; never fail the client because of it.
            return

    def _read_stdout_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            while True:
                message = self._read_message(proc.stdout)
                if message is None:
                    break
                self._messages.put(message)
        except Exception as exc:
            self._messages.put(exc)
        finally:
            # Sentinel via process end is handled by callers checking queue + process state.
            pass

    def _read_message(self, stream: IO[bytes]) -> dict[str, Any] | None:
        # Supports newline-delimited JSON and Content-Length framed JSON.
        first = stream.readline()
        if not first:
            return None
        # Skip empty lines.
        while first in (b"\n", b"\r\n", b"\r"):
            first = stream.readline()
            if not first:
                return None

        # Content-Length framing?
        lower = first.lower()
        if lower.startswith(b"content-length:"):
            # Read headers until blank line.
            header_bytes = first
            while True:
                line = stream.readline()
                if not line:
                    raise MCPProtocolError("unexpected EOF while reading MCP headers")
                header_bytes += line
                if line in (b"\n", b"\r\n", b"\r"):
                    break
            headers = _normalize_headers(header_bytes.decode("utf-8", errors="replace"))
            length_raw = headers.get("content-length")
            if length_raw is None:
                raise MCPProtocolError("missing Content-Length header")
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise MCPProtocolError(f"invalid Content-Length: {length_raw!r}") from exc
            body = stream.read(length)
            if body is None or len(body) < length:
                raise MCPProtocolError("unexpected EOF while reading MCP message body")
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception as exc:
                raise MCPProtocolError(f"invalid JSON message body: {exc}") from exc
        else:
            line = first.strip()
            try:
                data = json.loads(line.decode("utf-8"))
            except Exception as exc:
                # Some servers may pretty-print JSON; try to accumulate until valid.
                # Bounded accumulation to avoid unbounded memory.
                buf = line
                for _ in range(200):
                    nxt = stream.readline()
                    if not nxt:
                        break
                    buf += b"\n" + nxt.rstrip(b"\r\n")
                    try:
                        data = json.loads(buf.decode("utf-8"))
                        break
                    except Exception:
                        continue
                else:
                    raise MCPProtocolError(f"invalid JSON-RPC message: {exc}") from exc

        if not isinstance(data, dict):
            raise MCPProtocolError("JSON-RPC message must be an object")
        return data

    def _send(self, payload: dict[str, Any]) -> None:
        proc = self.proc
        if proc.stdin is None or proc.stdin.closed:
            raise MCPError("MCP stdin is not available")
        try:
            proc.stdin.write(_json_dumps(payload))
            proc.stdin.flush()
        except OSError as exc:
            raise MCPError(f"failed to send MCP message: {exc}") from exc

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        return self._wait_for_response(req_id, timeout=self.timeout if timeout is None else float(timeout), method=method)

    def _wait_for_response(self, req_id: int, timeout: float, method: str) -> Any:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPTimeoutError(f"timed out waiting for MCP response to {method!r} (id={req_id})")
            try:
                item = self._messages.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                # Check process liveness.
                proc = self._proc
                if proc is not None and proc.poll() is not None:
                    raise MCPError(
                        f"MCP server exited with code {proc.returncode} while waiting for {method!r} response"
                    )
                continue

            if isinstance(item, Exception):
                raise MCPError(f"MCP reader error: {item}") from item
            if not isinstance(item, dict):
                continue
            # Ignore notifications and responses for other ids.
            if "id" not in item:
                continue
            if item.get("id") != req_id:
                continue
            if "error" in item and item["error"] is not None:
                err = item["error"]
                if isinstance(err, dict):
                    msg = err.get("message", str(err))
                    code = err.get("code")
                    raise MCPError(f"MCP {method} error ({code}): {msg}")
                raise MCPError(f"MCP {method} error: {err}")
            return item.get("result")

    def initialize(
        self,
        protocol_version: str = DEFAULT_PROTOCOL_VERSION,
        client_name: str = "agentarena",
        client_version: str = "0.1.0",
        capabilities: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        params = {
            "protocolVersion": protocol_version,
            "capabilities": capabilities or {},
            "clientInfo": {"name": client_name, "version": client_version},
        }
        result = self.request("initialize", params=params, timeout=timeout)
        if not isinstance(result, dict):
            raise MCPProtocolError("initialize result must be an object")
        # MCP spec: client sends notifications/initialized after initialize result.
        try:
            self.notify("notifications/initialized", params={})
        except Exception:
            # Some servers may not require/expect it; do not hard-fail.
            pass
        return result

    def list_tools(self, timeout: float | None = None, page_limit: int | None = None) -> list[MCPTool]:
        tools: list[MCPTool] = []
        cursor: str | None = None
        pages = 0
        while True:
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            result = self.request("tools/list", params=params, timeout=timeout)
            if not isinstance(result, dict):
                raise MCPProtocolError("tools/list result must be an object")
            raw_tools = result.get("tools", [])
            if not isinstance(raw_tools, list):
                raise MCPProtocolError("tools/list result.tools must be a list")
            for item in raw_tools:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                desc = item.get("description", "")
                if not isinstance(desc, str):
                    desc = str(desc)
                schema = item.get("inputSchema", {})
                if not isinstance(schema, dict):
                    schema = {}
                tools.append(
                    MCPTool(
                        name=name.strip(),
                        description=desc,
                        input_schema=schema,
                        raw=item,
                    )
                )
            pages += 1
            next_cursor = result.get("nextCursor")
            if page_limit is not None and pages >= page_limit:
                break
            if next_cursor is None or next_cursor == "":
                break
            if not isinstance(next_cursor, str):
                raise MCPProtocolError("tools/list nextCursor must be a string when present")
            cursor = next_cursor
        return tools

    def list_resources(
        self, timeout: float | None = None, page_limit: int | None = None
    ) -> tuple[list[MCPResource], str | None]:
        resources: list[MCPResource] = []
        cursor: str | None = None
        pages = 0
        while True:
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            try:
                result = self.request("resources/list", params=params, timeout=timeout)
            except Exception as exc:
                if _is_unsupported_method_error(exc):
                    return [], f"resources/list not supported: {exc}"
                raise
            if not isinstance(result, dict):
                raise MCPProtocolError("resources/list result must be an object")
            raw_items = result.get("resources", [])
            if not isinstance(raw_items, list):
                raise MCPProtocolError("resources/list result.resources must be a list")
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                uri = item.get("uri")
                if not isinstance(uri, str) or not uri.strip():
                    continue
                name = item.get("name", "")
                if not isinstance(name, str):
                    name = str(name)
                desc = item.get("description", "")
                if not isinstance(desc, str):
                    desc = str(desc)
                mime_type = item.get("mimeType", "")
                if not isinstance(mime_type, str):
                    mime_type = str(mime_type)
                resources.append(
                    MCPResource(
                        uri=uri.strip(),
                        name=name,
                        description=desc,
                        mime_type=mime_type,
                        raw=item,
                    )
                )
            pages += 1
            next_cursor = result.get("nextCursor")
            if page_limit is not None and pages >= page_limit:
                break
            if next_cursor is None or next_cursor == "":
                break
            if not isinstance(next_cursor, str):
                raise MCPProtocolError("resources/list nextCursor must be a string when present")
            cursor = next_cursor
        return resources, None

    def list_prompts(
        self, timeout: float | None = None, page_limit: int | None = None
    ) -> tuple[list[MCPPrompt], str | None]:
        prompts: list[MCPPrompt] = []
        cursor: str | None = None
        pages = 0
        while True:
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            try:
                result = self.request("prompts/list", params=params, timeout=timeout)
            except Exception as exc:
                if _is_unsupported_method_error(exc):
                    return [], f"prompts/list not supported: {exc}"
                raise
            if not isinstance(result, dict):
                raise MCPProtocolError("prompts/list result must be an object")
            raw_items = result.get("prompts", [])
            if not isinstance(raw_items, list):
                raise MCPProtocolError("prompts/list result.prompts must be a list")
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                desc = item.get("description", "")
                if not isinstance(desc, str):
                    desc = str(desc)
                arguments = item.get("arguments", [])
                if not isinstance(arguments, list):
                    arguments = []
                arguments = [a for a in arguments if isinstance(a, dict)]
                prompts.append(
                    MCPPrompt(
                        name=name.strip(),
                        description=desc,
                        arguments=arguments,
                        raw=item,
                    )
                )
            pages += 1
            next_cursor = result.get("nextCursor")
            if page_limit is not None and pages >= page_limit:
                break
            if next_cursor is None or next_cursor == "":
                break
            if not isinstance(next_cursor, str):
                raise MCPProtocolError("prompts/list nextCursor must be a string when present")
            cursor = next_cursor
        return prompts, None


def probe_mcp_tools(
    command: str,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    timeout: float = 10.0,
) -> list[MCPTool]:
    """Convenience helper: initialize and return tool metadata."""
    with MCPStdioClient(command=command, args=args, env=env, cwd=cwd, timeout=timeout) as client:
        client.initialize(timeout=timeout)
        return client.list_tools(timeout=timeout)
