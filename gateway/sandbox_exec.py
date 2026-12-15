"""Bounded subprocess execution with streaming output and process-group cancellation."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess  # nosec B404
import time
from collections.abc import Sequence
from dataclasses import dataclass

# Intentional subprocess boundary; public input is mapped through the fixed command registry.


@dataclass(frozen=True)
class SandboxLimits:
    timeout_seconds: float = 5.0
    max_output_bytes: int = 64 * 1024
    terminate_grace_seconds: float = 0.1

    def __post_init__(self) -> None:
        if not 0 < self.timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be in (0, 30]")
        if not 0 <= self.max_output_bytes <= 1_048_576:
            raise ValueError("max_output_bytes must be in [0, 1048576]")
        if not 0 <= self.terminate_grace_seconds <= 1:
            raise ValueError("terminate_grace_seconds must be in [0, 1]")


@dataclass(frozen=True)
class SandboxResult:
    stdout: str
    stderr: str
    exit_code: int | None
    timed_out: bool
    output_limited: bool
    duration_ms: int
    output_bytes: int

    @property
    def status(self) -> str:
        if self.timed_out:
            return "timed_out"
        if self.output_limited:
            return "output_limited"
        return "completed" if self.exit_code == 0 else "failed"


def sanitized_environment(workspace_tmp: str = "/nonexistent") -> dict[str, str]:
    """Build a small fixed environment; never inherit host variables or credentials."""
    return {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "TMPDIR": workspace_tmp,
        "TZ": "UTC",
    }


def _signal_process_group(process: subprocess.Popen[bytes], sig: int) -> None:
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


def _terminate_process_group(process: subprocess.Popen[bytes], grace_seconds: float) -> None:
    """Terminate then kill the complete session/process group, even if leader exited first."""
    _signal_process_group(process, signal.SIGTERM)
    try:
        process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        pass
    # Also kills descendants that kept the pipes open after the direct child exited.
    _signal_process_group(process, signal.SIGKILL)
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_sandboxed(
    argv: Sequence[str],
    *,
    cwd: str,
    pass_fds: tuple[int, ...],
    limits: SandboxLimits,
) -> SandboxResult:
    """Run a prevalidated argv without a shell; stream and cap combined stdout/stderr bytes."""
    if not argv or any(not isinstance(part, str) or "\x00" in part for part in argv):
        raise ValueError("invalid argv")
    started = time.monotonic()
    deadline = started + limits.timeout_seconds
    # argv comes from validate_command; shell=False and the binary mapping is server-owned.
    process = subprocess.Popen(  # nosec B603
        list(argv),
        shell=False,
        cwd=cwd,
        env=sanitized_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        pass_fds=pass_fds,
        start_new_session=True,
        bufsize=0,
    )
    selector = selectors.DefaultSelector()
    streams = {"stdout": process.stdout, "stderr": process.stderr}
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    if process.stdout is None or process.stderr is None:
        _terminate_process_group(process, limits.terminate_grace_seconds)
        raise RuntimeError("subprocess output pipes were not created")
    timed_out = False
    output_limited = False
    total = 0
    try:
        for name, stream in streams.items():
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, data=name)

        while selector.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                timed_out = True
                _terminate_process_group(process, limits.terminate_grace_seconds)
                break
            events = selector.select(timeout=min(0.05, remaining_time))
            if not events and process.poll() is not None:
                # Pipes close when the direct child and any descendants close their inherited FDs.
                continue
            for key, _ in events:
                remaining_capacity = limits.max_output_bytes - total
                chunk = os.read(key.fileobj.fileno(), min(8192, remaining_capacity + 1))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if len(chunk) > remaining_capacity:
                    if remaining_capacity > 0:
                        buffers[key.data].extend(chunk[:remaining_capacity])
                        total += remaining_capacity
                    output_limited = True
                    _terminate_process_group(process, limits.terminate_grace_seconds)
                    break
                buffers[key.data].extend(chunk)
                total += len(chunk)
            if output_limited:
                break
        if not timed_out and not output_limited:
            process.wait(timeout=max(0.01, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_process_group(process, limits.terminate_grace_seconds)
    finally:
        selector.close()
        for stream in streams.values():
            if stream is not None:
                stream.close()
        if process.poll() is None:
            _terminate_process_group(process, limits.terminate_grace_seconds)

    return SandboxResult(
        stdout=bytes(buffers["stdout"]).decode("utf-8", errors="replace"),
        stderr=bytes(buffers["stderr"]).decode("utf-8", errors="replace"),
        exit_code=process.returncode,
        timed_out=timed_out,
        output_limited=output_limited,
        duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        output_bytes=total,
    )
