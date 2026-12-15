"""SR-006: execution tickets are bound, expiring, and single-use."""

from dataclasses import replace

import pytest
from tests.support import build_world

from gateway.errors import TicketRejected
from gateway.limits import DEFAULT_LIMITS
from gateway.tickets import CLI_AUDIENCE


def _ticket(world, **overrides):  # type: ignore[no-untyped-def]
    values = {
        "execution_id": "exec_ticket",
        "request_digest": "req",
        "arguments_digest": "args",
        "tenant_id": "tenant-a",
        "subject_id": "agent-1",
        "audience": CLI_AUDIENCE,
        "policy_version": "test-1",
        "tool_id": "fixture.report",
        "tool_version": "1",
        "operation_id": "run",
        "limits": DEFAULT_LIMITS,
    }
    values.update(overrides)
    return world.tickets.issue(**values)


def test_ticket_round_trip_and_replay() -> None:
    world = build_world(tools=[], rules=[])
    ticket = _ticket(world)
    world.tickets.consume(ticket, audience=CLI_AUDIENCE, tenant_id="tenant-a")
    with pytest.raises(TicketRejected) as caught:
        world.tickets.consume(ticket, audience=CLI_AUDIENCE, tenant_id="tenant-a")
    assert caught.value.reason_code == "replay"


def test_mutated_ticket_is_rejected() -> None:
    world = build_world(tools=[], rules=[])
    ticket = _ticket(world)
    mutated = replace(ticket, tenant_id="tenant-b")
    with pytest.raises(TicketRejected) as caught:
        world.tickets.consume(mutated, audience=CLI_AUDIENCE, tenant_id="tenant-b")
    assert caught.value.reason_code == "signature"


def test_cross_tenant_and_wrong_audience_are_rejected() -> None:
    world = build_world(tools=[], rules=[])
    ticket = _ticket(world)
    with pytest.raises(TicketRejected):
        world.tickets.consume(ticket, audience=CLI_AUDIENCE, tenant_id="tenant-b")
    with pytest.raises(TicketRejected):
        world.tickets.consume(ticket, audience="other-worker", tenant_id="tenant-a")


def test_expired_ticket_is_rejected() -> None:
    world = build_world(tools=[], rules=[])
    ticket = _ticket(world)
    world.clock.advance(31)
    with pytest.raises(TicketRejected) as caught:
        world.tickets.consume(ticket, audience=CLI_AUDIENCE, tenant_id="tenant-a")
    assert caught.value.reason_code == "expired"
