"""Small fail-closed policy primitives.

This module is not an OS sandbox. It only provides deterministic authorization
checks; callers must enforce isolation and resource limits independently.
"""

from dataclasses import dataclass
from typing import FrozenSet


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    """Explicit set of permitted tool identifiers."""

    allowed_tools: FrozenSet[str]


class PolicyDenied(PermissionError):
    """Raised when a requested tool is not explicitly authorized."""


def authorize_tool(tool_name: str, policy: ToolPolicy) -> None:
    """Authorize an exact tool identifier or deny by default."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise PolicyDenied("A non-empty tool identifier is required")
    if tool_name not in policy.allowed_tools:
        raise PolicyDenied("Tool is not explicitly allowed")
