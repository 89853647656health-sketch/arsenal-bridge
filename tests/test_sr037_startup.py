"""SR-037: development mode is explicit and cannot bind a public interface."""

import pytest
from pydantic import SecretStr
from tests.support import KEY

from gateway.config import Settings, load_settings, loopback_bind, validate_settings
from gateway.errors import UnsafeConfigurationError
from gateway.main import main

_BASE = {
    "signing_key": SecretStr(KEY),
    "token_issuer": "arsenal-test",
    "token_audience": "arsenal-gateway",
}


def _check(env: str, **overrides: object) -> Settings:
    data: dict[str, object] = {"arsenal_env": env, **_BASE, **overrides}
    settings = Settings.model_validate(data)
    validate_settings(settings)
    return settings


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "1.2.3.4", "example.com", ""])
def test_development_refuses_public_bind(host: str) -> None:
    with pytest.raises(UnsafeConfigurationError) as caught:
        _check("development", bind_host=host)
    assert caught.value.reason_code == "bind_host"
    if host:
        assert host not in str(caught.value)


def test_development_accepts_loopback_only() -> None:
    assert loopback_bind("127.0.0.1")
    assert loopback_bind("::1")
    assert loopback_bind("localhost")
    settings = _check("development", bind_host="127.0.0.1")
    assert settings.production is False
    assert settings.hardened is False
    assert "not a hardened deployment" in settings.public_notice()
    _check("test", bind_host="::1")


def test_missing_environment_is_refused(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("ARSENAL_ENV", raising=False)
    with pytest.raises(UnsafeConfigurationError) as caught:
        load_settings({})
    assert caught.value.reason_code == "missing_environment"


def test_weak_or_short_signing_key_is_refused() -> None:
    with pytest.raises(UnsafeConfigurationError) as caught:
        _check("development", signing_key=SecretStr("x" * 40))
    assert caught.value.reason_code == "signing_key"
    with pytest.raises(UnsafeConfigurationError):
        _check("development", signing_key=SecretStr("short-key"))


def test_secret_is_not_in_settings_repr() -> None:
    settings = _check("development")
    assert KEY not in repr(settings)


def test_production_refuses_local_subprocess_and_memory_audit() -> None:
    with pytest.raises(UnsafeConfigurationError):
        _check(
            "production",
            token_issuer="arsenal-prod",
            token_audience="arsenal-gateway",
            audit_backend="memory",
            isolation_runtime="rootless-docker",
            database_url=SecretStr("postgresql://db.internal/arsenal"),
        )
    with pytest.raises(UnsafeConfigurationError):
        _check(
            "production",
            token_issuer="arsenal-prod",
            token_audience="arsenal-gateway",
            audit_backend="postgres",
            database_url=SecretStr("postgresql://db.internal/arsenal"),
            isolation_runtime="local-subprocess",
        )


def test_production_accepts_postgres_and_rootless_docker() -> None:
    settings = _check(
        "production",
        bind_host="0.0.0.0",
        token_issuer="arsenal-prod",
        token_audience="arsenal-gateway",
        audit_backend="postgres",
        database_url=SecretStr("postgresql://db.internal/arsenal"),
        isolation_runtime="rootless-docker",
    )
    assert settings.hardened is False


def test_main_does_not_bind_when_configuration_is_unsafe(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("ARSENAL_ENV", "development")
    monkeypatch.setenv("ARSENAL_BIND_HOST", "0.0.0.0")
    monkeypatch.setenv("ARSENAL_SIGNING_KEY", KEY)
    monkeypatch.setenv("ARSENAL_TOKEN_ISSUER", "arsenal-test")
    monkeypatch.setenv("ARSENAL_TOKEN_AUDIENCE", "arsenal-gateway")
    called = {"yes": False}

    def boom(*args: object, **kwargs: object) -> None:
        del args, kwargs
        called["yes"] = True

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", boom)
    with pytest.raises(UnsafeConfigurationError):
        main()
    assert called["yes"] is False


def test_main_uses_the_loopback_host(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("ARSENAL_ENV", "development")
    monkeypatch.setenv("ARSENAL_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("ARSENAL_SIGNING_KEY", KEY)
    monkeypatch.setenv("ARSENAL_TOKEN_ISSUER", "arsenal-test")
    monkeypatch.setenv("ARSENAL_TOKEN_AUDIENCE", "arsenal-gateway")
    seen: dict[str, object] = {}

    def record(app: object, host: str, port: int, access_log: bool = True) -> None:
        del app
        seen["host"] = host
        seen["port"] = port
        seen["access_log"] = access_log

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", record)
    main()
    assert seen["host"] == "127.0.0.1"
    assert seen["access_log"] is False
