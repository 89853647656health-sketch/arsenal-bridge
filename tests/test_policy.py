import pytest

from arsenal_bridge.policy import PolicyDenied, ToolPolicy, authorize_tool


def test_explicitly_allowed_tool_is_authorized() -> None:
    authorize_tool("weather.lookup", ToolPolicy(frozenset({"weather.lookup"})))


def test_unknown_tool_is_denied() -> None:
    with pytest.raises(PolicyDenied):
        authorize_tool("filesystem.delete", ToolPolicy(frozenset({"weather.lookup"})))


@pytest.mark.parametrize("tool_name", ["", " ", None])
def test_invalid_tool_identifier_is_denied(tool_name: str | None) -> None:
    with pytest.raises(PolicyDenied):
        authorize_tool(tool_name, ToolPolicy(frozenset({"weather.lookup"})))  # type: ignore[arg-type]
