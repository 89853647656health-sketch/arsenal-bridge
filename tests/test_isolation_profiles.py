"""Isolation profiles are configuration. Docker is not started."""

from dataclasses import replace

import pytest

from gateway.errors import IsolationNotEstablished, UnsafeConfigurationError
from gateway.isolation import (
    DockerWorkerLauncher,
    baseline_spec,
    docker_argv,
    high_risk_spec,
    validate_spec,
)
from gateway.runtime import RefusingRunner


def test_baseline_and_high_risk_profiles() -> None:
    baseline = baseline_spec()
    high = high_risk_spec()
    validate_spec(baseline)
    validate_spec(high)
    assert baseline.rootless is True
    assert baseline.read_only is True
    assert baseline.cap_drop == ("ALL",)
    assert "no-new-privileges:true" in baseline.security_opt
    assert baseline.network_mode == "internal"
    assert baseline.direct_egress is False
    assert baseline.privileged is False
    assert baseline.user == "65534:65534"
    assert "noexec" in baseline.tmpfs[0].options
    assert "nosuid" in baseline.tmpfs[0].options
    assert high.runtime == "runsc"
    assert baseline.runtime == "runc"


def test_generated_docker_argv_keeps_the_boundary() -> None:
    argv = docker_argv(baseline_spec(), image="arsenal-worker:local", command=["fixture.report"])
    text = " ".join(argv)
    assert "--read-only" in argv
    assert "ALL" in argv
    assert "no-new-privileges:true" in argv
    assert "internal" in argv
    assert "--tmpfs" in argv
    assert "noexec" in text and "nosuid" in text
    for forbidden in ("--privileged", "--pid=host", "--network=host", "--cap-add", "-v"):
        assert forbidden not in argv
    gvisor = docker_argv(high_risk_spec(), image="arsenal-worker:local", command=["fixture.report"])
    assert "runsc" in gvisor


def test_weakened_profile_is_rejected() -> None:
    weakened = replace(baseline_spec(), privileged=True, read_only=False, network_mode="host")
    with pytest.raises(UnsafeConfigurationError):
        validate_spec(weakened)


def test_launcher_does_not_start_a_container() -> None:
    launcher = DockerWorkerLauncher(baseline_spec())
    with pytest.raises(IsolationNotEstablished):
        RefusingRunner(launcher).start(type("Ticket", (), {"tool_id": "fixture.report"})(), {})
