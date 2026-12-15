from __future__ import annotations

import os

import pytest

from gateway.fs_guard import SandboxPathError, open_workspace


def test_opens_root_and_child_by_descriptor(sandbox_root):
    with open_workspace(sandbox_root, ".") as root:
        assert os.fstat(root.fd).st_ino == os.stat(sandbox_root).st_ino
    with open_workspace(sandbox_root, "work") as child:
        assert os.path.isdir(child.proc_cwd)
        assert child.pass_fds == (child.fd,)


@pytest.mark.parametrize(
    "path", ["../outside", "work/../outside", "/etc", "\\etc", "work//child", "work/."]
)
def test_traversal_and_noncanonical_paths_are_rejected(sandbox_root, path):
    with pytest.raises(SandboxPathError):
        open_workspace(sandbox_root, path)


def test_symlink_escape_is_rejected(sandbox_root, tmp_path):
    outside = tmp_path.parent / f"outside-{tmp_path.name}"
    outside.mkdir()
    (sandbox_root / "escape").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SandboxPathError):
        open_workspace(sandbox_root, "escape")


def test_missing_workspace_is_rejected(sandbox_root):
    with pytest.raises(SandboxPathError):
        open_workspace(sandbox_root, "missing")
