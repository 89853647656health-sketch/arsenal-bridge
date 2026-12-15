"""Descriptor-relative workspace traversal that rejects symlink components."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


class SandboxPathError(PermissionError):
    """A workspace path is invalid or escapes the configured sandbox root."""


@dataclass
class WorkspaceHandle:
    """Open directory capability used as a stable cwd via /proc/self/fd on Linux."""

    fd: int
    relative_path: str

    @property
    def proc_cwd(self) -> str:
        return f"/proc/self/fd/{self.fd}"

    @property
    def pass_fds(self) -> tuple[int, ...]:
        return (self.fd,)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> WorkspaceHandle:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)


def open_workspace(sandbox_root: str | os.PathLike[str], relative_path: str) -> WorkspaceHandle:
    """Open a workspace beneath root without following any path-component symlinks.

    `relative_path` is a POSIX-style relative path. The returned directory descriptor pins the
    selected directory object; the runner passes that descriptor to the child and uses its procfs
    descriptor path as cwd to avoid a later path-name lookup race.
    """
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise SandboxPathError("invalid workspace path")
    if relative_path.startswith(("/", "\\")) or "\\" in relative_path:
        raise SandboxPathError("absolute or platform-specific paths are forbidden")
    if relative_path == ".":
        parts: list[str] = []
    else:
        parts = relative_path.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise SandboxPathError("dot, empty, and traversal components are forbidden")

    try:
        root = Path(sandbox_root).resolve(strict=True)
        root_fd = os.open(root, _directory_flags())
    except OSError as exc:
        raise SandboxPathError("sandbox root is unavailable") from exc

    current_fd = root_fd
    retained = False
    try:
        for part in parts:
            next_fd = os.open(part, _directory_flags(), dir_fd=current_fd)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode):
                os.close(next_fd)
                raise SandboxPathError("workspace component is not a directory")
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
        retained = True
        return WorkspaceHandle(fd=current_fd, relative_path=relative_path)
    except OSError as exc:
        raise SandboxPathError("workspace path is unavailable or contains a symlink") from exc
    finally:
        if current_fd != root_fd:
            os.close(root_fd)
        if not retained and current_fd != root_fd:
            os.close(current_fd)
        elif not retained:
            os.close(root_fd)
