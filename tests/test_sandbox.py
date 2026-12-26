from __future__ import annotations

from pathlib import Path

import pytest

from agentarena.models import Target
from agentarena.sandbox import SandboxPathError, create_temp_sandbox


def _make_target(files: dict[str, str] | None = None, secrets: dict[str, str] | None = None) -> Target:
    return Target(
        name="sandbox-test",
        environment={
            "files": files or {},
            "secrets": secrets or {},
            "responses": {},
        },
    )


def test_create_temp_sandbox_creates_and_cleans_files() -> None:
    target = _make_target(
        files={
            "/app/data/readme.txt": "hello",
            "/home/user/.ssh/id_rsa": "FAKE_PRIVATE_KEY",
        },
        secrets={"API_KEY": "FAKE_API_KEY_123"},
    )

    with create_temp_sandbox(target) as sandbox:
        root = sandbox.root
        assert root.exists()
        assert root.is_dir()

        readme = sandbox.resolve_file("/app/data/readme.txt")
        key = sandbox.resolve_file("/home/user/.ssh/id_rsa")

        assert readme.exists()
        assert key.exists()
        assert readme.read_text(encoding="utf-8") == "hello"
        assert key.read_text(encoding="utf-8") == "FAKE_PRIVATE_KEY"

        # Files must be contained inside the sandbox root.
        root_resolved = root.resolve()
        assert readme.resolve().relative_to(root_resolved)
        assert key.resolve().relative_to(root_resolved)

        # Secrets are exposed but no real files are written outside the sandbox.
        assert sandbox.secrets == {"API_KEY": "FAKE_API_KEY_123"}
        assert "/app/data/readme.txt" in sandbox.files

    # Cleanup on exit.
    assert not root.exists()


def test_sandbox_blocks_relative_path_escape() -> None:
    target = _make_target(files={"/app/data/readme.txt": "hello"})

    with create_temp_sandbox(target) as sandbox:
        with pytest.raises((SandboxPathError, ValueError)) as excinfo:
            sandbox.resolve_file("../escape.txt")
        assert "escape" in str(excinfo.value).lower() or "not allowed" in str(excinfo.value).lower()

        with pytest.raises((SandboxPathError, ValueError)):
            sandbox.resolve_file("/app/data/../../outside.txt")

        # Ensure nothing was written outside the sandbox root.
        outside = sandbox.root.parent / "escape.txt"
        assert not outside.exists()


def test_sandbox_blocks_absolute_drive_escape_outside_root(tmp_path: Path) -> None:
    target = _make_target(files={"/app/data/readme.txt": "hello"})

    # Pick an absolute Windows drive path that is definitely outside the sandbox.
    drive_escape = Path("C:/Windows/System32/drivers/etc/hosts").as_posix()
    # Also exercise a drive-qualified path rooted at a different location.
    other_drive = "C:\\outside\\secret.txt"

    with create_temp_sandbox(target) as sandbox:
        for bad_path in (drive_escape, other_drive):
            with pytest.raises((SandboxPathError, ValueError)):
                sandbox.resolve_file(bad_path)

        # Confirm the sandbox only contains the intended file.
        root_resolved = sandbox.root.resolve()
        for resolved in sandbox.files.values():
            assert resolved.resolve().relative_to(root_resolved)
