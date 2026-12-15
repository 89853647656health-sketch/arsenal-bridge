"""Streaming CLI runner. The shell is not used."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess  # nosec B404
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from gateway.canonical import arguments_digest
from gateway.catalog import ToolRegistry, ToolSpec, pin_directory
from gateway.clock import Clock
from gateway.errors import AuthorizationDenied, TicketRejected
from gateway.limits import ResourceLimits
from gateway.tickets import CLI_AUDIENCE, ExecutionTicket, TicketRegistry
from gateway.workspace import Workspace

_CHILD_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PYTHONNOUSERSITE": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONSAFEPATH": "1",
}
_LAUNCHER = Path(__file__).with_name("launch_limited.py")
ChunkCallback = Callable[[str, bytes], None]


@dataclass(frozen=True)
class CliResult:
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    truncated: bool
    timed_out: bool
    cancelled: bool
    duration_ms: int


class CliHandle:
    def __init__(
        self,
        *,
        process: subprocess.Popen[bytes],
        ticket: ExecutionTicket,
        workspace: Workspace,
        limits: ResourceLimits,
        clock: Clock,
        stdin_data: bytes | None,
        on_chunk: ChunkCallback | None,
    ) -> None:
        self.execution_id = ticket.execution_id
        self.tenant_id = ticket.tenant_id
        self.principal_id = ticket.subject_id
        self.workspace_path = workspace.root
        self._process = process
        self._ticket = ticket
        self._workspace = workspace
        self._limits = limits
        self._clock = clock
        self._stdin_data = stdin_data
        self._on_chunk = on_chunk
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()
        if self._process.pid:
            signal_tree(self._process.pid)

    def wait(self) -> CliResult:
        started = time.monotonic()
        deadline = started + (self._limits.wall_ms / 1000)
        stdout = bytearray()
        stderr = bytearray()
        budget = _Budget(self._limits.output_bytes)
        selector = selectors.DefaultSelector()
        if self._process.stdout is not None:
            selector.register(self._process.stdout, selectors.EVENT_READ, ("stdout", stdout))
        if self._process.stderr is not None:
            selector.register(self._process.stderr, selectors.EVENT_READ, ("stderr", stderr))
        writer: threading.Thread | None = None
        if self._stdin_data is not None and self._process.stdin is not None:
            writer = threading.Thread(
                target=_write_stdin,
                args=(self._process.stdin, self._stdin_data),
                daemon=True,
            )
            writer.start()
        timed_out = False
        cancelled = False
        try:
            while selector.get_map():
                if self._cancel.is_set():
                    cancelled = True
                    _stop(self._process)
                    break
                if time.monotonic() >= deadline or self._clock.now() >= self._ticket.expires_at:
                    timed_out = True
                    _stop(self._process)
                    break
                for key, _event in selector.select(timeout=0.05):
                    name, buffer = key.data
                    try:
                        chunk = os.read(key.fileobj.fileno(), 8192)
                    except OSError:
                        selector.unregister(key.fileobj)
                        continue
                    if chunk == b"":
                        selector.unregister(key.fileobj)
                        continue
                    kept = budget.take(chunk)
                    if kept:
                        buffer.extend(kept)
                        if self._on_chunk is not None:
                            self._on_chunk(name, kept)
                    if budget.truncated:
                        _stop(self._process)
                        _drain_selector(selector)
                        break
            if self._cancel.is_set():
                cancelled = True
            if cancelled or timed_out or budget.truncated:
                _stop(self._process)
            try:
                self._process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _stop(self._process)
                self._process.wait(timeout=2)
        finally:
            if writer is not None:
                writer.join(timeout=1)
            for pipe in (self._process.stdout, self._process.stderr, self._process.stdin):
                if pipe is not None:
                    pipe.close()
            selector.close()
            self._workspace.destroy()
        return CliResult(
            exit_code=self._process.returncode,
            stdout=bytes(stdout),
            stderr=bytes(stderr),
            truncated=budget.truncated,
            timed_out=timed_out,
            cancelled=cancelled,
            duration_ms=int((time.monotonic() - started) * 1000),
        )


class StreamingCliRunner:
    def __init__(self, *, registry: ToolRegistry, tickets: TicketRegistry, clock: Clock) -> None:
        self._registry = registry
        self._tickets = tickets
        self._clock = clock

    def start(
        self,
        ticket: ExecutionTicket,
        arguments: Mapping[str, object],
        *,
        on_chunk: ChunkCallback | None = None,
    ) -> CliHandle:
        if arguments_digest(arguments) != ticket.arguments_digest:
            raise TicketRejected("digest")
        tool = self._registry.get(ticket.tool_id, ticket.tool_version)
        if tool is None:
            raise AuthorizationDenied("unregistered_tool")
        operation = tool.operation(ticket.operation_id)
        if operation is None:
            raise AuthorizationDenied("unregistered_tool")
        bound = operation.bind(dict(arguments))
        if ticket.limits.output_bytes > tool.limits.output_bytes:
            raise AuthorizationDenied("limit_exceeds_policy")
        stdin_data: bytes | None = None
        if bound.stdin_relative_path is not None:
            stdin_data = _read_registered_input(
                tool, bound.stdin_relative_path, ticket.limits.file_bytes
            )
        workspace = Workspace.create(ticket.execution_id)
        try:
            self._tickets.consume(ticket, audience=CLI_AUDIENCE, tenant_id=ticket.tenant_id)
            process = _spawn(tool, bound.argv, ticket.limits, workspace, stdin_data is not None)
        except Exception:
            workspace.destroy()
            raise
        return CliHandle(
            process=process,
            ticket=ticket,
            workspace=workspace,
            limits=ticket.limits,
            clock=self._clock,
            stdin_data=stdin_data,
            on_chunk=on_chunk,
        )


class _Budget:
    def __init__(self, limit: int) -> None:
        self._limit = limit
        self.used = 0
        self.truncated = False

    def take(self, chunk: bytes) -> bytes:
        if self.used >= self._limit:
            self.truncated = True
            return b""
        room = self._limit - self.used
        if len(chunk) <= room:
            self.used += len(chunk)
            return chunk
        self.truncated = True
        self.used = self._limit
        return chunk[:room]


def signal_tree(pid: int) -> None:
    """SIGKILL the process and descendants.

    The process group is signaled only when this pid is the session leader.
    """

    for _ in range(3):
        victims = _descendants(pid)
        victims.append(pid)
        for victim in victims:
            _kill(victim)
        if _pgid(pid) == pid:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.02)


def _read_registered_input(tool: ToolSpec, relative: str, max_bytes: int) -> bytes:
    if tool.input_root is None:
        raise AuthorizationDenied("no_input_root")
    current = pin_directory(tool.input_root.path)
    if (current.device, current.inode) != (tool.input_root.device, tool.input_root.inode):
        raise AuthorizationDenied("input_root_changed")
    source = Workspace.open_root(Path(tool.input_root.path))
    try:
        return source.read_bytes(relative, max_bytes).data
    finally:
        source.close()


def _spawn(
    tool: ToolSpec,
    argv: tuple[str, ...],
    limits: ResourceLimits,
    workspace: Workspace,
    pipe_stdin: bool,
) -> subprocess.Popen[bytes]:
    fd = os.open(tool.executable.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (tool.executable.device, tool.executable.inode):
            raise AuthorizationDenied("executable_changed")
        if not info.st_mode & 0o111:
            raise AuthorizationDenied("executable_changed")
        command = [
            sys.executable,
            "-I",
            str(_LAUNCHER),
            "--cpu",
            str(limits.cpu_seconds),
            "--as",
            str(limits.memory_bytes),
            "--fsize",
            str(limits.file_bytes),
            "--nofile",
            "256",
            "--nproc",
            str(limits.max_pids),
            "--fd",
            str(fd),
            "--",
            tool.executable.path,
            *argv,
        ]
        # shell is disabled. The executable inode was pinned at registration.
        return subprocess.Popen(  # nosec B603
            command,
            cwd=str(workspace.root),
            env=dict(_CHILD_ENV),
            shell=False,
            stdin=subprocess.PIPE if pipe_stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(fd,),
            close_fds=True,
        )
    finally:
        os.close(fd)


def _write_stdin(pipe: object, data: bytes) -> None:
    try:
        pipe.write(data)  # type: ignore[attr-defined]
        pipe.close()  # type: ignore[attr-defined]
    except (BrokenPipeError, OSError, ValueError):
        return


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.pid:
        signal_tree(process.pid)


def _drain_selector(selector: selectors.BaseSelector) -> None:
    for key in list(selector.get_map().values()):
        try:
            selector.unregister(key.fileobj)
        except (KeyError, ValueError):
            continue


def _descendants(pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            text = (entry / "status").read_text(encoding="utf-8")
        except OSError:
            continue
        ppid = _status_value(text, "PPid")
        if ppid is None:
            continue
        children.setdefault(ppid, []).append(int(entry.name))
    found: list[int] = []
    stack = list(children.get(pid, []))
    while stack:
        current = stack.pop()
        found.append(current)
        stack.extend(children.get(current, []))
    return found


def _status_value(text: str, label: str) -> int | None:
    prefix = label + ":"
    for line in text.splitlines():
        if line.startswith(prefix):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def _pgid(pid: int) -> int | None:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    rest = text.rpartition(")")[2].split()
    if len(rest) < 3:
        return None
    try:
        return int(rest[2])
    except ValueError:
        return None


def _kill(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        return
