"""SR-016: registered executable, structured argv, fixed cwd, controlled environment."""

import json
import os
import sys
from pathlib import Path

from tests.support import allow_rule, build_world, grant, invoke, mint, script_tool


def test_launch_uses_registration_not_the_caller(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("ARSENAL_SIGNING_KEY", "CANARY-SECRET-VALUE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "CANARY-SECRET-VALUE")
    tool = script_tool("fixture.report", "report_env.py")
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")])
    grant(world, "fixture.report")
    outcome = invoke(world, mint(world), "fixture.report", key="idem-launch-001")
    assert outcome.status == "completed"
    payload = json.loads(outcome.stdout)
    assert payload["argv"][0].endswith("report_env.py")
    assert payload["argv"][1:] == []
    assert "arsenal-" in payload["cwd"]
    assert payload["env"] == [
        "LANG",
        "LC_ALL",
        "PATH",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONNOUSERSITE",
        "PYTHONSAFEPATH",
    ]
    assert payload["cwd"] != "/"
    assert "CANARY-SECRET-VALUE" not in outcome.stdout
    assert "ARSENAL_SIGNING_KEY" not in payload["env"]
    assert os.environ["ARSENAL_SIGNING_KEY"] == "CANARY-SECRET-VALUE"


def test_package_does_not_call_a_shell() -> None:
    for path in Path("gateway").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "shell=True" not in text
        assert "os.system(" not in text
        assert "subprocess.getoutput" not in text
        assert "subprocess.getstatusoutput" not in text


def test_spawn_kwargs_disable_the_shell(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    seen: dict[str, object] = {}

    class Proc:
        pid = 0
        stdout = None
        stderr = None
        stdin = None
        returncode = 0

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 0

    def fake_popen(command, **kwargs):  # type: ignore[no-untyped-def]
        seen["command"] = command
        seen["shell"] = kwargs["shell"]
        seen["env"] = kwargs["env"]
        return Proc()

    monkeypatch.setattr("gateway.runner.subprocess.Popen", fake_popen)
    tool = script_tool("fixture.report", "report_env.py")
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")])
    grant(world, "fixture.report")
    invoke(world, mint(world), "fixture.report", key="idem-launch-002")
    command = seen["command"]
    assert seen["shell"] is False
    assert isinstance(command, list)
    assert command[0] == sys.executable
    assert "-I" in command
    assert "sh" not in command
    assert "-c" not in command
    assert "CANARY" not in json.dumps(seen["env"])
