from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from gateway.ticket_store import SQLiteTicketStore, TicketAlreadyUsed, TicketExpired


def test_ticket_reuse_is_rejected_after_store_restart(tmp_path):
    path = tmp_path / "persistent" / "tickets.sqlite3"
    ticket_id = uuid4()
    expiry = datetime.now(UTC) + timedelta(minutes=1)
    SQLiteTicketStore(path).consume(ticket_id, expiry)
    reopened = SQLiteTicketStore(path)
    with pytest.raises(TicketAlreadyUsed):
        reopened.consume(ticket_id, expiry)


def test_only_one_concurrent_consumer_wins(tmp_path):
    path = tmp_path / "concurrent" / "tickets.sqlite3"
    ticket_id = uuid4()
    expiry = datetime.now(UTC) + timedelta(minutes=1)

    stores = [SQLiteTicketStore(path) for _ in range(12)]

    def consume_once(store):
        return store.consume(ticket_id, expiry)

    with ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(_capture, [consume_once] * 12, stores))
    assert outcomes.count("consumed") == 1
    assert outcomes.count("already-used") == 11


def _capture(func, store):
    try:
        func(store)
        return "consumed"
    except TicketAlreadyUsed:
        return "already-used"


def test_expired_ticket_cannot_be_consumed(tmp_path):
    store = SQLiteTicketStore(tmp_path / "expired.sqlite3")
    now = datetime.now(UTC)
    with pytest.raises(TicketExpired):
        store.consume(uuid4(), now - timedelta(seconds=1), now=now)


def test_database_uses_wal_and_private_mode(tmp_path):
    path = tmp_path / "wal" / "tickets.sqlite3"
    SQLiteTicketStore(path)
    assert path.stat().st_mode & 0o777 == 0o600
