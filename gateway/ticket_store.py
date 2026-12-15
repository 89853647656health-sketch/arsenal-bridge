"""Persistent, atomic one-time ticket consumption backed by SQLite WAL."""

from __future__ import annotations

import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID


class TicketStoreError(RuntimeError):
    """The ticket store could not establish a safe, durable state."""


class TicketAlreadyUsed(TicketStoreError):
    """A ticket identifier has already been consumed."""


class TicketExpired(TicketStoreError):
    """A ticket expired before consumption."""


class SQLiteTicketStore:
    """SQLite-backed one-use ticket store.

    Each consume operation opens its own connection and uses BEGIN IMMEDIATE plus a unique key.
    This protects concurrent threads/processes and survives gateway restarts when the DB file is
    on a persistent local filesystem. Do not put a WAL database on an unverified network share.
    """

    def __init__(self, path: str | os.PathLike[str], *, busy_timeout_ms: int = 5000) -> None:
        self.path = Path(path)
        self.busy_timeout_ms = busy_timeout_ms
        if busy_timeout_ms < 1:
            raise ValueError("busy_timeout_ms must be positive")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._reject_symlink_path(self.path.parent)
        try:
            if stat.S_ISLNK(self.path.lstat().st_mode):
                raise TicketStoreError("ticket database must not be a symlink")
        except FileNotFoundError:
            pass
        self._initialize()

    @staticmethod
    def _reject_symlink_path(path: Path) -> None:
        current = Path(path.anchor)
        for part in path.parts[1:]:
            current = current / part
            try:
                mode = current.lstat().st_mode
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(mode):
                raise TicketStoreError("ticket database directory must not contain symlinks")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=self.busy_timeout_ms / 1000,
            isolation_level=None,
        )
        connection.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _initialize(self) -> None:
        connection = None
        try:
            connection = self._connect()
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()
            if not mode or str(mode[0]).lower() != "wal":
                raise TicketStoreError("SQLite WAL mode could not be enabled")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS consumed_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    consumed_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                ) WITHOUT ROWID"""
            )
            connection.execute("PRAGMA wal_autocheckpoint=1000")
        except sqlite3.Error as exc:
            raise TicketStoreError("ticket database initialization failed") from exc
        finally:
            if connection is not None:
                connection.close()
        try:
            os.chmod(self.path, 0o600)
        except OSError as exc:
            raise TicketStoreError("ticket database permissions could not be restricted") from exc

    def consume(
        self,
        ticket_id: UUID,
        expires_at: datetime,
        *,
        now: datetime | None = None,
    ) -> None:
        current = now or datetime.now(UTC)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise ValueError("expires_at must be timezone-aware")
        if expires_at <= current:
            raise TicketExpired("TICKET_EXPIRED")
        current_text = current.astimezone(UTC).isoformat()
        expiry_text = expires_at.astimezone(UTC).isoformat()
        try:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                # Expired ticket rows cannot be valid again because the signed expiry is checked
                # before insertion. Prune old rows to bound the replay table safely.
                cutoff = (current.astimezone(UTC) - timedelta(days=365)).isoformat()
                connection.execute(
                    "DELETE FROM consumed_tickets WHERE expires_at < ?", (cutoff,)
                )
                try:
                    connection.execute(
                        "INSERT INTO consumed_tickets(ticket_id, consumed_at, expires_at) "
                        "VALUES (?, ?, ?)",
                        (str(ticket_id), current_text, expiry_text),
                    )
                except sqlite3.IntegrityError as exc:
                    connection.rollback()
                    raise TicketAlreadyUsed("TICKET_ALREADY_USED") from exc
                connection.commit()
            finally:
                connection.close()
        except TicketStoreError:
            raise
        except sqlite3.Error as exc:
            raise TicketStoreError("ticket consumption could not be committed") from exc

    def contains(self, ticket_id: UUID) -> bool:
        connection = None
        try:
            connection = self._connect()
            row = connection.execute(
                "SELECT 1 FROM consumed_tickets WHERE ticket_id = ?", (str(ticket_id),)
            ).fetchone()
            return row is not None
        except sqlite3.Error as exc:
            raise TicketStoreError("ticket state could not be read") from exc
        finally:
            if connection is not None:
                connection.close()
