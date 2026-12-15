"""Startup configuration. Development mode is explicit and loopback-only."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict, SecretStr, ValidationError

from gateway.errors import UnsafeConfigurationError

EnvironmentName = Literal["development", "test", "production"]
AuditBackend = Literal["memory", "postgres"]
IsolationRuntime = Literal["local-subprocess", "rootless-docker", "gvisor"]

_ISSUER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")
_WEAK_KEYS = frozenset(
    {
        "change-me",
        "changeme",
        "secret",
        "password",
        "arsenal",
        "dev-key",
        "test",
        "default",
    }
)


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arsenal_env: EnvironmentName
    bind_host: str = "127.0.0.1"
    bind_port: int = 8080
    signing_key: SecretStr
    token_issuer: str
    token_audience: str
    audit_backend: AuditBackend = "memory"
    database_url: SecretStr | None = None
    isolation_runtime: IsolationRuntime = "local-subprocess"

    @property
    def production(self) -> bool:
        return self.arsenal_env == "production"

    @property
    def hardened(self) -> bool:
        """This build never claims a hardened deployment."""

        return False

    def public_notice(self) -> str:
        if self.arsenal_env == "development":
            return (
                "Development profile is local-only, is not a hardened deployment, "
                "and refuses public bind addresses."
            )
        if self.arsenal_env == "test":
            return "Test profile is non-production and is not a hardened deployment."
        return (
            "Production configuration still runs the MVP core. "
            "It is not an independently verified hardened deployment."
        )

    def __repr__(self) -> str:
        return (
            "Settings("
            f"arsenal_env={self.arsenal_env!r}, bind_host={self.bind_host!r}, "
            f"bind_port={self.bind_port!r}, audit_backend={self.audit_backend!r}, "
            f"isolation_runtime={self.isolation_runtime!r})"
        )


def validate_settings(settings: Settings) -> None:
    _validate_key(settings.signing_key.get_secret_value())
    _validate_issuer(settings.token_issuer, settings.arsenal_env, "token_issuer")
    _validate_issuer(settings.token_audience, settings.arsenal_env, "token_audience")
    if not 1 <= settings.bind_port <= 65535:
        raise UnsafeConfigurationError("bind_port")
    if settings.arsenal_env in {"development", "test"}:
        if not loopback_bind(settings.bind_host):
            raise UnsafeConfigurationError("bind_host")
        if settings.isolation_runtime != "local-subprocess":
            raise UnsafeConfigurationError("isolation_runtime")
        if settings.audit_backend != "memory":
            raise UnsafeConfigurationError("audit_backend")
        return
    if settings.audit_backend != "postgres" or settings.database_url is None:
        raise UnsafeConfigurationError("audit_backend")
    if not _postgres_dsn(settings.database_url.get_secret_value()):
        raise UnsafeConfigurationError("database_url")
    if settings.isolation_runtime == "local-subprocess":
        raise UnsafeConfigurationError("isolation_runtime")
    if not _production_bind(settings.bind_host):
        raise UnsafeConfigurationError("bind_host")


def loopback_bind(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return address == ipaddress.ip_address("::1")
    network = ipaddress.ip_network("127.0.0.0/8")
    return address in network


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if environ is None else environ
    raw_env = env.get("ARSENAL_ENV", "")
    if raw_env.strip() == "":
        raise UnsafeConfigurationError("missing_environment")
    data: dict[str, object] = {
        "arsenal_env": raw_env,
        "signing_key": env.get("ARSENAL_SIGNING_KEY", ""),
        "token_issuer": env.get("ARSENAL_TOKEN_ISSUER", ""),
        "token_audience": env.get("ARSENAL_TOKEN_AUDIENCE", ""),
    }
    if "ARSENAL_BIND_HOST" in env:
        data["bind_host"] = env["ARSENAL_BIND_HOST"]
    if "ARSENAL_BIND_PORT" in env:
        port = env["ARSENAL_BIND_PORT"]
        if not port.isdigit():
            raise UnsafeConfigurationError("bind_port")
        data["bind_port"] = int(port)
    if "ARSENAL_AUDIT_BACKEND" in env:
        data["audit_backend"] = env["ARSENAL_AUDIT_BACKEND"]
    if "ARSENAL_DATABASE_URL" in env:
        data["database_url"] = env["ARSENAL_DATABASE_URL"]
    if "ARSENAL_ISOLATION_RUNTIME" in env:
        data["isolation_runtime"] = env["ARSENAL_ISOLATION_RUNTIME"]
    try:
        settings = Settings.model_validate(data)
    except ValidationError as exc:
        raise UnsafeConfigurationError("unsafe_configuration") from exc
    validate_settings(settings)
    return settings


def _validate_key(value: str) -> None:
    if len(value.encode("utf-8")) < 32 or len(set(value)) < 8:
        raise UnsafeConfigurationError("signing_key")
    if value.strip().lower() in _WEAK_KEYS:
        raise UnsafeConfigurationError("signing_key")


def _validate_issuer(value: str, environment: str, reason: str) -> None:
    if not _ISSUER.fullmatch(value):
        raise UnsafeConfigurationError(reason)
    if environment == "production" and value.lower() in {"development", "test", "localhost"}:
        raise UnsafeConfigurationError(reason)


def _postgres_dsn(value: str) -> bool:
    if any(char.isspace() for char in value) or len(value) > 2000:
        return False
    return value.startswith("postgresql://") or value.startswith("postgres://")


def _production_bind(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True
