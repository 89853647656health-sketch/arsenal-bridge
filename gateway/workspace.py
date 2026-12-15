"""Descriptor-relative workspace reads.

Authorization uses openat2 with RESOLVE_BENEATH and RESOLVE_NO_SYMLINKS.
If that syscall is unavailable, the operation fails closed.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from gateway.errors import FilesystemBoundaryError

_SYS_OPENAT2 = 437
_RESOLVE_NO_XDEV = 0x01
_RESOLVE_NO_MAGICLINKS = 0x02
_RESOLVE_NO_SYMLINKS = 0x04
_RESOLVE_BENEATH = 0x08
_RESOLVE = _RESOLVE_NO_XDEV | _RESOLVE_NO_MAGICLINKS | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH


class _OpenHow(ctypes.Structure):
    _fields_ = (
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    )


_libc = ctypes.CDLL(None, use_errno=True)
_syscall = _libc.syscall
_syscall.restype = ctypes.c_long
_syscall.argtypes = [
    ctypes.c_long,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(_OpenHow),
    ctypes.c_size_t,
]


@dataclass(frozen=True)
class ReadResult:
    data: bytes
    truncated: bool


class Workspace:
    def __init__(self, root: Path, dir_fd: int) -> None:
        self.root = root
        self._dir_fd = dir_fd

    @classmethod
    def create(cls, prefix: str) -> Workspace:
        safe = "".join(char if char.isalnum() else "-" for char in prefix)[:40]
        path = Path(tempfile.mkdtemp(prefix=f"arsenal-{safe}-"))
        os.chmod(path, 0o700)
        return cls.open_root(path)

    @classmethod
    def open_root(cls, root: Path) -> Workspace:
        try:
            dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as exc:
            raise FilesystemBoundaryError("workspace") from exc
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            os.close(dir_fd)
            raise FilesystemBoundaryError("workspace")
        return cls(root, dir_fd)

    def close(self) -> None:
        if self._dir_fd >= 0:
            os.close(self._dir_fd)
            self._dir_fd = -1

    def destroy(self) -> None:
        root = self.root
        self.close()
        shutil.rmtree(root, ignore_errors=True)

    def read_bytes(self, relative: str, max_bytes: int) -> ReadResult:
        if max_bytes < 1:
            raise FilesystemBoundaryError("limit")
        rel = _relative(relative)
        fd = _open_beneath(self._dir_fd, rel)
        try:
            info = os.fstat(fd)
            root_info = os.fstat(self._dir_fd)
            if not stat.S_ISREG(info.st_mode):
                raise FilesystemBoundaryError("not_regular")
            if info.st_nlink != 1:
                raise FilesystemBoundaryError("hard_link")
            if info.st_dev != root_info.st_dev:
                raise FilesystemBoundaryError("device")
            if info.st_size > max_bytes:
                raise FilesystemBoundaryError("too_large")
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) > max_bytes:
                raise FilesystemBoundaryError("too_large")
            return ReadResult(data, False)
        finally:
            os.close(fd)


def _relative(value: str) -> bytes:
    if not isinstance(value, str) or value == "" or "\x00" in value:
        raise FilesystemBoundaryError("path")
    if value.startswith("/") or value.startswith("\\"):
        raise FilesystemBoundaryError("absolute")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise FilesystemBoundaryError("component")
    if any(len(part) > 255 for part in parts):
        raise FilesystemBoundaryError("component")
    return value.encode("utf-8")


def _open_beneath(dir_fd: int, relative: bytes) -> int:
    how = _OpenHow(
        flags=os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        mode=0,
        resolve=_RESOLVE,
    )
    fd = _syscall(
        ctypes.c_long(_SYS_OPENAT2),
        ctypes.c_int(dir_fd),
        ctypes.c_char_p(relative),
        ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(how)),
    )
    if fd < 0:
        err = ctypes.get_errno()
        if err == 38:  # ENOSYS
            raise FilesystemBoundaryError("openat2_unavailable")
        raise FilesystemBoundaryError("open")
    return int(fd)
