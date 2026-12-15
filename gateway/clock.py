"""Clock injection so expiry tests do not sleep."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta


class Clock:
    def now(self) -> datetime:
        return datetime.now(UTC)


class FakeClock(Clock):
    def __init__(self, now: datetime | None = None) -> None:
        self._now = now or datetime(2026, 12, 15, tzinfo=UTC)

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now = self._now + timedelta(seconds=seconds)


def epoch_seconds(moment: datetime) -> int:
    if moment.tzinfo is None:
        raise ValueError("timezone-aware datetime required")
    return int(moment.timestamp())
