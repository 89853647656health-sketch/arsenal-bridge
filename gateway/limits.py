"""Resource ceilings. Callers may only tighten them."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from gateway.errors import AuthorizationDenied, InvalidRequest

_FIELDS = (
    "wall_ms",
    "cpu_seconds",
    "memory_bytes",
    "file_bytes",
    "output_bytes",
    "max_pids",
)


@dataclass(frozen=True)
class ResourceLimits:
    wall_ms: int
    cpu_seconds: int
    memory_bytes: int
    file_bytes: int
    output_bytes: int
    max_pids: int

    def as_dict(self) -> dict[str, int]:
        return {
            "wall_ms": self.wall_ms,
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "file_bytes": self.file_bytes,
            "output_bytes": self.output_bytes,
            "max_pids": self.max_pids,
        }

    def check_bounds(self) -> None:
        bounds = {
            "wall_ms": (10, 300_000),
            "cpu_seconds": (1, 30),
            "memory_bytes": (16 * 1024 * 1024, 2 * 1024 * 1024 * 1024),
            "file_bytes": (1024, 64 * 1024 * 1024),
            "output_bytes": (1024, 1_048_576),
            "max_pids": (1, 256),
        }
        values = self.as_dict()
        for name, (low, high) in bounds.items():
            value = values[name]
            if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
                raise InvalidRequest("invalid_limits")


DEFAULT_LIMITS = ResourceLimits(
    wall_ms=5_000,
    cpu_seconds=5,
    memory_bytes=1024 * 1024 * 1024,
    file_bytes=1_048_576,
    output_bytes=65_536,
    max_pids=64,
)


def resolve_limits(maximum: ResourceLimits, requested: Mapping[str, int] | None) -> ResourceLimits:
    maximum.check_bounds()
    if requested is None:
        return maximum
    if not isinstance(requested, Mapping):
        raise InvalidRequest("invalid_limits")
    unknown = set(requested) - set(_FIELDS)
    if unknown:
        raise InvalidRequest("invalid_limits")
    values = maximum.as_dict()
    for key, raw in requested.items():
        if not isinstance(raw, int) or isinstance(raw, bool) or raw <= 0:
            raise InvalidRequest("invalid_limits")
        if raw > values[key]:
            raise AuthorizationDenied("limit_exceeds_policy")
        values[key] = raw
    tightened = ResourceLimits(**values)
    tightened.check_bounds()
    return tightened
