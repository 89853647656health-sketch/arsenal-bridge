"""SR-017: operation schemas reject dangerous arguments and combinations."""

import json

import pytest
from tests.support import allow_rule, build_world, grant, invoke, mint, script_tool

from gateway.catalog import FieldSpec, TemplatePart
from gateway.errors import InvalidRequest

_BAD = [
    "; rm -rf /",
    "$(id)",
    "`id`",
    "hello\nworld",
    "hello\x00",
    "--output=/etc/passwd",
    "-c",
    "../etc/passwd",
    "A" * 300,
]


def _world():
    tool = script_tool(
        "fixture.echo",
        "report_env.py",
        fields=(
            FieldSpec("text", "string", pattern=r"^[A-Za-z0-9]{1,32}$"),
            FieldSpec("force", "boolean", required=False),
            FieldSpec("recursive", "boolean", required=False),
        ),
        extra_template=(TemplatePart("literal", "--"), TemplatePart("field", "text")),
        forbidden=(frozenset({"force", "recursive"}),),
    )
    world = build_world(tools=[tool], rules=[allow_rule("fixture.echo")])
    grant(world, "fixture.echo")
    return world


@pytest.mark.parametrize("value", _BAD)
def test_adversarial_arguments_do_not_run(value: str) -> None:
    world = _world()
    try:
        outcome = invoke(
            world,
            mint(world),
            "fixture.echo",
            arguments={"text": value},
            key="idem-arg-" + str(abs(hash(value)) % 10**8).zfill(8),
        )
    except InvalidRequest:
        return
    assert outcome.status == "denied"
    assert outcome.stdout == ""


def test_type_confusion_is_rejected() -> None:
    world = _world()
    for arguments in ({"text": ["ok"]}, {"text": True}, {"text": 1}, {"unknown": "ok"}):
        outcome = invoke(world, mint(world), "fixture.echo", arguments=arguments)
        assert outcome.stdout == ""
        assert outcome.status == "denied"


def test_forbidden_combination_does_not_run() -> None:
    world = _world()
    outcome = invoke(
        world,
        mint(world),
        "fixture.echo",
        arguments={"text": "Hello", "force": True, "recursive": True},
        key="idem-combo-0001",
    )
    assert outcome.reason_code == "forbidden_combination"
    assert outcome.stdout == ""


def test_accepted_argument_is_one_argv_element() -> None:
    world = _world()
    outcome = invoke(
        world,
        mint(world),
        "fixture.echo",
        arguments={"text": "Hello"},
        key="idem-echo-00001",
    )
    assert outcome.status == "completed"
    payload = json.loads(outcome.stdout)
    assert payload["argv"][-2:] == ["--", "Hello"]
    assert payload["argv"].count("Hello") == 1
