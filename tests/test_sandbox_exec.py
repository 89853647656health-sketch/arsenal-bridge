from __future__ import annotations

import os
import signal

import pytest

import gateway.sandbox_exec as sandbox_exec
from gateway.fs_guard import open_workspace
from gateway.sandbox_exec import SandboxLimits, run_sandboxed, sanitized_environment


def test_sanitized_environment_does_not_inherit_host_secrets(monkeypatch):
    monkeypatch.setenv("ARSENAL_CANARY_SECRET", "do-not-leak")
    env = sanitized_environment()
    assert "ARSENAL_CANARY_SECRET" not in env
    assert set(env) == {"HOME", "LANG", "LC_ALL", "PATH", "TMPDIR", "TZ"}


def test_streaming_output_is_capped_and_process_is_stopped(sandbox_root, monkeypatch):
    signals = []
    original_killpg = os.killpg

    def recording_killpg(pid, sig):
        signals.append(sig)
        return original_killpg(pid, sig)

    monkeypatch.setattr(sandbox_exec.os, "killpg", recording_killpg)
    with open_workspace(sandbox_root, ".") as workspace:
        result = run_sandboxed(
            ["/usr/bin/seq", "1", "1000"],
            cwd=workspace.proc_cwd,
            pass_fds=workspace.pass_fds,
            limits=SandboxLimits(timeout_seconds=2, max_output_bytes=64),
        )
    assert result.output_limited is True
    assert result.output_bytes <= 64
    assert len(result.stdout.encode()) <= 64
    assert signal.SIGTERM in signals


def test_timeout_kills_entire_process_group(sandbox_root, monkeypatch):
    signals = []
    original_killpg = os.killpg

    def recording_killpg(pid, sig):
        signals.append((pid, sig))
        return original_killpg(pid, sig)

    monkeypatch.setattr(sandbox_exec.os, "killpg", recording_killpg)
    with open_workspace(sandbox_root, ".") as workspace:
        result = run_sandboxed(
            ["/usr/bin/sleep", "2"],
            cwd=workspace.proc_cwd,
            pass_fds=workspace.pass_fds,
            limits=SandboxLimits(timeout_seconds=0.1, max_output_bytes=128),
        )
    assert result.timed_out is True
    assert signals
    assert all(pid > 0 for pid, _ in signals)
    assert signal.SIGTERM in [sig for _, sig in signals]
    assert signal.SIGKILL in [sig for _, sig in signals]


def test_runner_rejects_empty_argv():
    with pytest.raises(ValueError):
        run_sandboxed([], cwd=".", pass_fds=(), limits=SandboxLimits())
