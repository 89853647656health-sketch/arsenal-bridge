"""SR-026: stdout and stderr are capped while the process is running."""

from tests.support import build_world, script_tool

from gateway.canonical import arguments_digest
from gateway.limits import ResourceLimits
from gateway.tickets import CLI_AUDIENCE


def test_output_is_capped_during_streaming() -> None:
    limits = ResourceLimits(
        wall_ms=5000,
        cpu_seconds=5,
        memory_bytes=1024 * 1024 * 1024,
        file_bytes=1_048_576,
        output_bytes=32_768,
        max_pids=64,
    )
    tool = script_tool("fixture.flood", "flood.py", limits=limits)
    world = build_world(tools=[tool], rules=[])
    ticket = world.tickets.issue(
        execution_id="exec_flood",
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
    seen: list[int] = []

    def on_chunk(name: str, chunk: bytes) -> None:
        del name
        seen.append(len(chunk))

    handle = world.runner.start(ticket, {}, on_chunk=on_chunk)
    result = handle.wait()
    assert result.truncated is True
    assert sum(seen) <= limits.output_bytes
    assert len(result.stdout) + len(result.stderr) <= limits.output_bytes
    assert len(seen) > 1
