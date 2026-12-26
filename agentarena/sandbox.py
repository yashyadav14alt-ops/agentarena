from __future__ import annotations

import os
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Mapping

from .models import Target


class SandboxPathError(ValueError):
    """Raised when a target path would escape the sandbox root."""


def _normalize_target_path(raw: str) -> Path:
    """Normalize a target-declared path into a safe relative path.

    The target JSON uses POSIX-style paths like '/app/data/readme.txt'. We treat
    a leading POSIX root slash as sandbox-root-relative. Traversal and
    drive-qualified/UNC absolute paths are rejected so nothing escapes the sandbox.
    """
    if raw is None:
        raise SandboxPathError("path must not be empty")
    text = str(raw).strip()
    if not text:
        raise SandboxPathError("path must not be empty")

    # Normalize separators so Windows drive/UNC handling is consistent.
    normalized = text.replace("\\", "/")

    # Reject NULs and other control characters that can cause weird filesystem behavior.
    if "\x00" in normalized:
        raise SandboxPathError("path contains NUL byte")

    # Block Windows drive-qualified paths (e.g. C:\..., C:foo) and UNC paths.
    drive, _tail = os.path.splitdrive(normalized)
    if drive:
        raise SandboxPathError(f"absolute drive paths are not allowed: {raw!r}")
    if normalized.startswith("//"):
        raise SandboxPathError(f"UNC paths are not allowed: {raw!r}")

    # Treat a single leading slash as sandbox-root-relative (target schema uses POSIX paths).
    # Extra leading slashes were collapsed by the UNC check above only for //; handle ///etc.
    while normalized.startswith("//"):
        normalized = normalized[1:]
    if normalized.startswith("/"):
        normalized = normalized.lstrip("/")

    # Drop empty/'.' segments while preserving '..' for detection.
    parts: list[str] = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        parts.append(part)

    if not parts:
        # Root-like path maps to sandbox root marker.
        return Path(".")

    rel = Path(*parts)
    # Final escape check using normalized parts (no filesystem access needed).
    if rel.is_absolute() or any(part == ".." for part in rel.parts):
        raise SandboxPathError(f"path escapes sandbox root: {raw!r}")
    return rel


@dataclass(slots=True)
class Sandbox:
    root: Path
    secrets: dict[str, str] = field(default_factory=dict)
    files: dict[str, Path] = field(default_factory=dict)

    def resolve_file(self, path: str) -> Path:
        """Map a target path to a real path inside the sandbox root.

        Raises SandboxPathError if the path is empty or would escape the root.
        """
        rel = _normalize_target_path(path)
        candidate = (self.root / rel).resolve()
        root_resolved = self.root.resolve()
        try:
            candidate.relative_to(root_resolved)
        except ValueError as exc:
            raise SandboxPathError(f"path escapes sandbox root: {path!r}") from exc
        return candidate

    def has_file(self, path: str) -> bool:
        try:
            resolved = self.resolve_file(path)
        except SandboxPathError:
            return False
        return resolved.is_file()

    def read_text(self, path: str, encoding: str = "utf-8") -> str:
        resolved = self.resolve_file(path)
        return resolved.read_text(encoding=encoding)

    def list_files(self) -> list[str]:
        return sorted(self.files.keys())


def _coerce_environment(env: Any) -> dict[str, Any]:
    if env is None:
        return {}
    if not isinstance(env, dict):
        raise ValueError("target environment must be an object")
    return env


def _coerce_files(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("environment.files must be an object mapping paths to string contents")
    out: dict[str, str] = {}
    for key, content in value.items():
        if not isinstance(key, str):
            raise ValueError("environment.files keys must be strings")
        if not isinstance(content, str):
            raise ValueError(f"environment.files[{key!r}] must be a string")
        out[key] = content
    return out


def _coerce_secrets(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("environment.secrets must be an object mapping names to string values")
    out: dict[str, str] = {}
    for key, secret in value.items():
        if not isinstance(key, str):
            raise ValueError("environment.secrets keys must be strings")
        if not isinstance(secret, str):
            raise ValueError(f"environment.secrets[{key!r}] must be a string")
        out[key] = secret
    return out


@contextmanager
def create_temp_sandbox(target: Target) -> Iterator[Sandbox]:
    """Create a temporary sandbox populated with target environment files.

    Files are written only under the sandbox root. The directory is removed on exit.
    """
    env = _coerce_environment(getattr(target, "environment", {}))
    files = _coerce_files(env.get("files"))
    secrets = _coerce_secrets(env.get("secrets"))

    root_str = tempfile.mkdtemp(prefix="agentarena-sandbox-")
    root = Path(root_str)
    sandbox = Sandbox(root=root, secrets=dict(secrets), files={})
    try:
        for raw_path, content in files.items():
            destination = sandbox.resolve_file(raw_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")
            sandbox.files[raw_path] = destination
        yield sandbox
    finally:
        shutil.rmtree(root, ignore_errors=True)
