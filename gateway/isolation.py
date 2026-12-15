"""Worker isolation profiles.

The Docker and gVisor profiles are configuration and an interface. This phase
does not start a container. Tests assert the spec and the generated argv.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from gateway.errors import InvalidRequest, IsolationNotEstablished, UnsafeConfigurationError

_IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]{1,64}")


@dataclass(frozen=True)
class TmpfsMount:
    target: str
    options: tuple[str, ...]


@dataclass(frozen=True)
class ContainerSpec:
    name: str
    runtime: str
    rootless: bool
    read_only: bool
    cap_drop: tuple[str, ...]
    cap_add: tuple[str, ...]
    security_opt: tuple[str, ...]
    tmpfs: tuple[TmpfsMount, ...]
    network_mode: str
    user: str
    privileged: bool
    pid_mode: str
    pids_limit: int
    memory_bytes: int
    nano_cpus: int
    direct_egress: bool


def baseline_spec() -> ContainerSpec:
    """Rootless Docker baseline. Direct egress stays off; the network is internal."""

    return ContainerSpec(
        name="baseline",
        runtime="runc",
        rootless=True,
        read_only=True,
        cap_drop=("ALL",),
        cap_add=(),
        security_opt=("no-new-privileges:true",),
        # Container mount target, not a host temporary directory.
        tmpfs=(TmpfsMount("/tmp", ("noexec", "nosuid", "nodev", "size=64m")),),  # nosec B108
        network_mode="internal",
        user="65534:65534",
        privileged=False,
        pid_mode="",
        pids_limit=64,
        memory_bytes=256 * 1024 * 1024,
        nano_cpus=1_000_000_000,
        direct_egress=False,
    )


def high_risk_spec() -> ContainerSpec:
    """Same controls as the baseline, with the gVisor runtime."""

    return replace(
        baseline_spec(),
        name="high-risk",
        runtime="runsc",
        pids_limit=32,
        memory_bytes=128 * 1024 * 1024,
    )


def spec_for_runtime(runtime: str) -> ContainerSpec:
    if runtime == "rootless-docker":
        return baseline_spec()
    if runtime == "gvisor":
        return high_risk_spec()
    raise UnsafeConfigurationError("isolation_runtime")


def validate_spec(spec: ContainerSpec) -> None:
    problems: list[str] = []
    if not spec.rootless or not spec.read_only or spec.privileged or spec.direct_egress:
        problems.append("boundary")
    if "ALL" not in spec.cap_drop or spec.cap_add:
        problems.append("capabilities")
    if "no-new-privileges:true" not in spec.security_opt:
        problems.append("no_new_privileges")
    if spec.pid_mode == "host" or spec.network_mode in {"host", "bridge", "default"}:
        problems.append("namespace")
    if spec.user in {"", "0", "0:0", "root"}:
        problems.append("user")
    if spec.runtime not in {"runc", "runsc"}:
        problems.append("runtime")
    for mount in spec.tmpfs:
        options = set(mount.options)
        if "noexec" not in options or "nosuid" not in options:
            problems.append("tmpfs")
    if problems:
        raise UnsafeConfigurationError("unsafe_isolation")


def docker_argv(spec: ContainerSpec, *, image: str, command: list[str]) -> list[str]:
    validate_spec(spec)
    if not _IMAGE.fullmatch(image) or any("\x00" in part for part in command):
        raise InvalidRequest("invalid_image")
    argv = [
        "docker",
        "run",
        "--rm",
        "--runtime",
        spec.runtime,
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--network",
        spec.network_mode,
        "--user",
        spec.user,
        "--pids-limit",
        str(spec.pids_limit),
        "--memory",
        str(spec.memory_bytes),
    ]
    for mount in spec.tmpfs:
        argv.extend(["--tmpfs", f"{mount.target}:{','.join(mount.options)}"])
    argv.extend(["--", image, *command])
    return argv


class DockerWorkerLauncher:
    """Builds a container spec. ``launch`` fails closed until a runtime is connected."""

    def __init__(self, spec: ContainerSpec) -> None:
        validate_spec(spec)
        self.spec = spec

    def build(self, *, image: str, command: list[str]) -> list[str]:
        return docker_argv(self.spec, image=image, command=command)

    def launch(self, *, image: str, command: list[str]) -> None:
        self.build(image=image, command=command)
        raise IsolationNotEstablished("container_runtime_not_connected")
