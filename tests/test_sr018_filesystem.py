"""SR-018: descriptor-relative file confinement. Path normalization is not the control."""

import os
import threading
from pathlib import Path

import pytest
from tests.support import allow_rule, build_world, grant, invoke, mint, pin_root, script_tool

from gateway.catalog import FieldSpec, TemplatePart
from gateway.errors import FilesystemBoundaryError
from gateway.workspace import Workspace


def test_source_does_not_authorize_with_realpath() -> None:
    text = Path("gateway/workspace.py").read_text(encoding="utf-8")
    assert "realpath(" not in text
    assert "RESOLVE_BENEATH" in text
    assert "RESOLVE_NO_SYMLINKS" in text


def test_regular_file_is_readable_and_escapes_are_not(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "ok.txt").write_text("hello", encoding="utf-8")
    secret = tmp_path / "secret"
    secret.write_text("SECRET-CANARY", encoding="utf-8")
    (root / "link").symlink_to(secret)
    nested = root / "sub"
    nested.mkdir()
    (nested / "out").symlink_to(secret)
    os.link(secret, root / "hard")
    workspace = Workspace.open_root(root)
    try:
        assert workspace.read_bytes("ok.txt", 100).data == b"hello"
        for relative in (
            "../secret",
            str(secret),
            "link",
            "sub/out",
            "hard",
            "ok.txt/..",
            "/etc/passwd",
        ):
            with pytest.raises(FilesystemBoundaryError):
                workspace.read_bytes(relative, 100)
    finally:
        workspace.close()


def test_symlink_swap_never_returns_the_outside_file(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    target = root / "a"
    target.write_text("safe", encoding="utf-8")
    secret = tmp_path / "secret"
    secret.write_text("SECRET-CANARY", encoding="utf-8")
    stop = threading.Event()

    def flip() -> None:
        while not stop.is_set():
            try:
                target.unlink()
            except FileNotFoundError:
                pass
            try:
                target.symlink_to(secret)
            except FileExistsError:
                pass
            try:
                target.unlink()
            except FileNotFoundError:
                pass
            target.write_text("safe", encoding="utf-8")

    thread = threading.Thread(target=flip)
    thread.start()
    workspace = Workspace.open_root(root)
    try:
        for _ in range(40):
            try:
                data = workspace.read_bytes("a", 100).data
            except FilesystemBoundaryError:
                continue
            assert data != b"SECRET-CANARY"
            assert b"SECRET-CANARY" not in data
    finally:
        stop.set()
        thread.join(timeout=2)
        workspace.close()


def test_runner_reads_files_through_the_workspace_boundary(tmp_path: Path) -> None:
    root = tmp_path / "inputs"
    root.mkdir()
    (root / "note.txt").write_text("hello-file", encoding="utf-8")
    secret = tmp_path / "secret"
    secret.write_text("SECRET-CANARY", encoding="utf-8")
    (root / "link").symlink_to(secret)
    tool = script_tool(
        "fs.read",
        "show_stdin.py",
        input_root=pin_root(root),
        fields=(FieldSpec("path", "workspace_file"),),
        extra_template=(TemplatePart("stdin", "path"),),
    )
    world = build_world(tools=[tool], rules=[allow_rule("fs.read")])
    grant(world, "fs.read")
    allowed = invoke(
        world,
        mint(world),
        "fs.read",
        arguments={"path": "note.txt"},
        key="idem-file-00001",
    )
    assert allowed.status == "completed"
    assert "hello-file" in allowed.stdout
    assert "note.txt" not in allowed.stdout.split("stdin")[0]
    blocked = invoke(
        world,
        mint(world),
        "fs.read",
        arguments={"path": "link"},
        key="idem-file-00002",
    )
    assert blocked.status == "denied"
    assert "SECRET-CANARY" not in blocked.stdout
