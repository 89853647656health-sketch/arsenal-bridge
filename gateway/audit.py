"""Minimal local append-only JSONL audit writer for the MVP."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class AuditWriteError(OSError):
    """Audit durability could not be established; callers must not start work."""


class JsonlAuditLog:
    """Append redacted structured events using O_APPEND, O_NOFOLLOW and fsync.

    Append-only here describes the application write path. It is not tamper-proof against a host
    owner/root; production requires a separately controlled immutable/tamper-evident sink.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._reject_symlink_components(self.path.parent)

    @staticmethod
    def _reject_symlink_components(path: Path) -> None:
        current = Path(path.anchor)
        for part in path.parts[1:]:
            current = current / part
            try:
                mode = current.lstat().st_mode
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(mode):
                raise AuditWriteError("audit path must not contain symlinks")

    def write_intent(
        self,
        *,
        execution_id: str,
        tenant_id: str,
        command: str,
        args_sha256: str,
        policy_version: str,
    ) -> None:
        self._write(
            {
                "event": "audit_intent",
                "execution_id": execution_id,
                "tenant_id": tenant_id,
                "command": command,
                "args_sha256": args_sha256,
                "policy_version": policy_version,
            }
        )

    def write_result(
        self,
        *,
        execution_id: str,
        tenant_id: str,
        command: str,
        args_sha256: str,
        policy_version: str,
        status: str,
        exit_code: int | None,
        duration_ms: int,
        output_bytes: int,
    ) -> None:
        self._write(
            {
                "event": "audit_result",
                "execution_id": execution_id,
                "tenant_id": tenant_id,
                "command": command,
                "args_sha256": args_sha256,
                "policy_version": policy_version,
                "status": status,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "output_bytes": output_bytes,
            }
        )

    def write_denial(
        self,
        *,
        execution_id: str,
        tenant_id: str,
        command: str,
        policy_version: str,
        reason_code: str,
    ) -> None:
        self._write(
            {
                "event": "audit_denial",
                "execution_id": execution_id,
                "tenant_id": tenant_id,
                "command": command,
                "policy_version": policy_version,
                "reason_code": reason_code,
            }
        )

    def _write(self, event: dict[str, Any]) -> None:
        record = {"timestamp": datetime.now(UTC).isoformat(), **event}
        payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        try:
            with self._lock:
                fd = os.open(self.path, flags, 0o600)
                try:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode):
                        raise AuditWriteError("audit target is not a regular file")
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    view = memoryview(payload)
                    while view:
                        written = os.write(fd, view)
                        if written <= 0:
                            raise AuditWriteError("short audit write")
                        view = view[written:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except OSError as exc:
            raise AuditWriteError("audit record could not be durably appended") from exc
