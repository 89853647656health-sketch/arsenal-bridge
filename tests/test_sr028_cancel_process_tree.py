"""SR-028: cancellation kills the descendant process tree, including a new session."""

import json
import time
from pathlib import Path

from tests.support import build_world, script_tool

from gateway.canonical import arguments_digest
from gateway.limits import ResourceLimits
from gateway.tickets import CLI_AUDIENCE


def _running(pid: int) -> bool:
    stat = Path(f"/proc/{pid}/stat")
    try:
        text = stat.read_text(encoding="utf-8")
    except OSError:
        return False
    state = text.rpartition(")")[2].split()[0]
    return state not in {"Z", "X"}


def test_cancel_kills_session_leaders_and_grandchildren() -> None:
    limits = ResourceLimits(
        wall_ms=8000,
        cpu_seconds=5,
        memory_bytes=1024 * 1024 * 1024,
        file_bytes=1_048_576,
        output_bytes=65_536,
        max_pids=256,
    )
    tool = script_tool("fixture.tree", "tree.py", limits=limits)
    world = build_world(tools=[tool], rules=[])
    ticket = world.tickets.issue(
        execution_id="exec_tree",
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
    handle = world.runner.start(ticket, {})
    deadline = time.monotonic() + 3
    names = ("parent.json", "child.json", "gc.json")
    while time.monotonic() < deadline:
        if all((handle.workspace_path / name).exists() for name in names):
            break
        time.sleep(0.01)
    else:
        handle.cancel()
        handle.wait()
        raise AssertionError("process tree did not publish pids")
    pids = [
        json.loads((handle.workspace_path / name).read_text(encoding="utf-8"))["pid"]
        for name in names
    ]
    handle.cancel()
    result = handle.wait()
    assert result.cancelled is True
    assert result.duration_ms < 7000
    for pid in pids:
        assert _running(pid) is False
