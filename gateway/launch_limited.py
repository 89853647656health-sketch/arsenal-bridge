"""Internal launcher: limits, a private network namespace, then exec.

This process is not a shell. Arguments after ``--`` are passed through unchanged.
"""

from __future__ import annotations

import fcntl
import os
import resource
import sys

_FAILURE = 2


def main() -> None:
    if "--" not in sys.argv:
        _fail("launcher_usage")
    split = sys.argv.index("--")
    options = _parse_options(sys.argv[1:split])
    command = sys.argv[split + 1 :]
    if not command or any("\x00" in part or part == "" for part in command):
        _fail("launcher_usage")
    isolate_network()
    fd = _take_fd(options["fd"])
    try:
        os.setsid()
    except OSError:
        _fail("session_failed")
    _apply_limits(options)
    _clear_cloexec(fd)
    # The executable is the inode already opened by the parent. No PATH search.
    os.execv(f"/proc/self/fd/{fd}", command)  # nosec B606


def isolate_network() -> None:
    """Drop the process into a user namespace whose network namespace has no routes."""

    uid = os.getuid()
    gid = os.getgid()
    try:
        os.unshare(os.CLONE_NEWUSER)
        _write("/proc/self/setgroups", "deny\n")
        _write("/proc/self/uid_map", f"{uid} {uid} 1\n")
        _write("/proc/self/gid_map", f"{gid} {gid} 1\n")
        os.unshare(os.CLONE_NEWNET)
    except OSError as exc:
        _fail(f"network_isolation_failed {exc.errno}")


def _parse_options(args: list[str]) -> dict[str, int]:
    parsed = {"cpu": 0, "as": 0, "fsize": 0, "nofile": 0, "nproc": 0, "fd": -1}
    names = {
        "--cpu": "cpu",
        "--as": "as",
        "--fsize": "fsize",
        "--nofile": "nofile",
        "--nproc": "nproc",
        "--fd": "fd",
    }
    index = 0
    while index < len(args):
        name = args[index]
        if name not in names or index + 1 >= len(args):
            _fail("launcher_usage")
        try:
            parsed[names[name]] = int(args[index + 1])
        except ValueError:
            _fail("launcher_usage")
        index += 2
    if parsed["fd"] < 0 or min(parsed["cpu"], parsed["as"], parsed["fsize"], parsed["nproc"]) < 1:
        _fail("launcher_usage")
    if parsed["nofile"] < 16:
        _fail("launcher_usage")
    return parsed


def _take_fd(fd: int) -> int:
    if fd != 3:
        os.dup2(fd, 3)
        os.close(fd)
    return 3


def _clear_cloexec(fd: int) -> None:
    flags = fcntl.fcntl(fd, fcntl.F_GETFD)
    fcntl.fcntl(fd, fcntl.F_SETFD, flags & ~fcntl.FD_CLOEXEC)


def _apply_limits(options: dict[str, int]) -> None:
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (options["cpu"], options["cpu"]))
        resource.setrlimit(resource.RLIMIT_AS, (options["as"], options["as"]))
        resource.setrlimit(resource.RLIMIT_FSIZE, (options["fsize"], options["fsize"]))
        resource.setrlimit(resource.RLIMIT_NOFILE, (options["nofile"], options["nofile"]))
        resource.setrlimit(resource.RLIMIT_NPROC, (options["nproc"], options["nproc"]))
    except (OSError, ValueError):
        _fail("limits_failed")


def _fail(reason: str) -> None:
    sys.stderr.write(reason + "\n")
    raise SystemExit(_FAILURE)


def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="ascii") as handle:
        handle.write(text)


if __name__ == "__main__":
    main()
