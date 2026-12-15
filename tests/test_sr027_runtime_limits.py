"""SR-027: wall, CPU, memory, file size, process count, and network limits."""

import json

from tests.support import build_world, script_tool

from gateway.canonical import arguments_digest
from gateway.catalog import TemplatePart
from gateway.limits import ResourceLimits
from gateway.tickets import CLI_AUDIENCE


def _run(script: str, limits: ResourceLimits, extra: tuple[TemplatePart, ...] = ()) -> object:
    tool = script_tool("fixture.limit", script, limits=limits, extra_template=extra)
    world = build_world(tools=[tool], rules=[])
    ticket = world.tickets.issue(
        execution_id="exec_limit",
        request_digest="req",
        arguments_digest=arguments_digest({}),
        tenant_id="tenant-a",
        subject_id="agent-1",
        audience=CLI_AUDIENCE,
        policy_version="test-1",
        tool_id=tool.tool_id,
        tool_version=tool.version,
        operation_id="run",
        limits=limits,
    )
    return world.runner.start(ticket, {}).wait()


def _limits(**overrides: int) -> ResourceLimits:
    base = {
        "wall_ms": 5000,
        "cpu_seconds": 5,
        "memory_bytes": 1024 * 1024 * 1024,
        "file_bytes": 1_048_576,
        "output_bytes": 65_536,
        "max_pids": 64,
    }
    base.update(overrides)
    return ResourceLimits(**base)


def test_wall_clock_stops_a_sleeping_process() -> None:
    result = _run("sleeper.py", _limits(wall_ms=400))
    assert result.timed_out is True
    assert result.duration_ms < 3000


def test_cpu_limit_stops_a_busy_loop() -> None:
    result = _run("busy.py", _limits(cpu_seconds=1, wall_ms=8000))
    assert result.timed_out is False
    assert result.exit_code not in (0, None)
    assert result.duration_ms < 7000


def test_file_size_limit_stops_a_large_write() -> None:
    result = _run("writer.py", _limits(file_bytes=4096))
    assert b"WROTE" not in result.stdout
    assert result.exit_code not in (0, None)


def test_memory_limit_stops_a_large_allocation() -> None:
    small = _run(
        "allocator.py",
        _limits(memory_bytes=1024 * 1024 * 1024),
        (TemplatePart("literal", "33554432"),),
    )
    assert b"ALLOCATED" in small.stdout
    large = _run(
        "allocator.py",
        _limits(memory_bytes=256 * 1024 * 1024, wall_ms=8000),
        (TemplatePart("literal", "419430400"),),
    )
    assert b"ALLOCATED" not in large.stdout


def test_pid_limit_is_enforced_in_the_child() -> None:
    blocked = _run("forker.py", _limits(max_pids=1))
    allowed = _run("forker.py", _limits(max_pids=256))
    assert json.loads(blocked.stdout)["fork"] == "failed"
    assert json.loads(allowed.stdout)["fork"] == "ok"


def test_child_network_namespace_has_no_route() -> None:
    result = _run("netcheck.py", _limits(wall_ms=4000))
    assert result.stdout.strip() == b"101 101"
    assert result.exit_code == 0
