"""Local HMAC token verification. This is not an external OIDC deployment."""

from __future__ import annotations

import re
import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from gateway.clock import Clock, epoch_seconds
from gateway.errors import AuthenticationError

_MAX_TTL_SECONDS = 900
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_JTI = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$")
_PRINCIPAL_TYPES = frozenset(
    {
        "agent",
        "end_user",
        "connector",
        "policy_administrator",
        "security_auditor",
        "platform_operator",
    }
)
_SCOPE = re.compile(r"^[a-z][a-z0-9._:-]{0,63}$")


@dataclass(frozen=True)
class VerifiedIdentity:
    principal_id: str
    principal_type: str
    tenant_id: str
    agent_id: str
    session_id: str
    scopes: frozenset[str]
    token_jti: str
    expires_at: datetime


@dataclass(frozen=True)
class Session:
    session_id: str
    tenant_id: str
    principal_id: str
    status: str
    expires_at: datetime


class MemorySessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def put(self, session: Session) -> None:
        if session.status not in {"active", "revoked"}:
            raise AuthenticationError("invalid_session")
        with self._lock:
            self._sessions[session.session_id] = session

    def get(self, session_id: str) -> Session | None:
        with self._lock:
            return self._sessions.get(session_id)

    def revoke(self, session_id: str) -> None:
        with self._lock:
            current = self._sessions.get(session_id)
            if current is None:
                return
            self._sessions[session_id] = Session(
                session_id=current.session_id,
                tenant_id=current.tenant_id,
                principal_id=current.principal_id,
                status="revoked",
                expires_at=current.expires_at,
            )


class ReplayStore:
    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def consume(self, jti: str, expires_at: int) -> None:
        now = epoch_seconds(self._clock.now())
        with self._lock:
            expired = [key for key, until in self._seen.items() if until <= now]
            for key in expired:
                del self._seen[key]
            if jti in self._seen:
                raise AuthenticationError("replay")
            self._seen[jti] = expires_at


class TokenVerifier:
    def __init__(
        self,
        *,
        key: str,
        issuer: str,
        audience: str,
        sessions: MemorySessionStore,
        replay: ReplayStore,
        clock: Clock,
    ) -> None:
        self._key = key
        self._issuer = issuer
        self._audience = audience
        self._sessions = sessions
        self._replay = replay
        self._clock = clock

    def verify(self, token: str) -> VerifiedIdentity:
        if not isinstance(token, str) or token.strip() == "" or token.count(".") != 2:
            raise AuthenticationError("malformed")
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=["HS256"],
                audience=self._audience,
                issuer=self._issuer,
                options={
                    "require": ["exp", "iat", "nbf", "iss", "aud", "jti", "sub"],
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_signature": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("invalid_token") from exc
        self._check_header(token)
        identity = self._identity_from_claims(claims)
        self._replay.consume(identity.token_jti, epoch_seconds(identity.expires_at))
        return identity

    def _check_header(self, token: str) -> None:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("malformed") from exc
        if header.get("alg") != "HS256" or header.get("typ", "JWT") != "JWT":
            raise AuthenticationError("invalid_token")

    def _identity_from_claims(self, claims: Mapping[str, Any]) -> VerifiedIdentity:
        now = epoch_seconds(self._clock.now())
        try:
            iat = int(claims["iat"])
            nbf = int(claims["nbf"])
            exp = int(claims["exp"])
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthenticationError("malformed") from exc
        if iat > now or nbf > now or exp <= now or exp - iat > _MAX_TTL_SECONDS or exp < iat:
            raise AuthenticationError("expired_or_not_yet_valid")
        principal_id = _require_id(claims.get("sub"), "principal")
        principal_type = claims.get("principal_type")
        if principal_type not in _PRINCIPAL_TYPES:
            raise AuthenticationError("invalid_principal")
        tenant_id = _require_id(claims.get("tenant_id"), "tenant")
        session_id = _require_id(claims.get("session_id"), "session")
        agent_raw = claims.get("agent_id", "")
        if principal_type == "agent":
            agent_id = _require_id(agent_raw, "agent")
        elif agent_raw in ("", None):
            agent_id = ""
        else:
            agent_id = _require_id(agent_raw, "agent")
        jti = claims.get("jti")
        if not isinstance(jti, str) or not _JTI.fullmatch(jti):
            raise AuthenticationError("invalid_jti")
        scopes = _scopes(claims.get("scopes"))
        session = self._sessions.get(session_id)
        expires_at = datetime.fromtimestamp(exp, tz=UTC)
        if session is None or session.status != "active" or session.expires_at <= self._clock.now():
            raise AuthenticationError("session")
        if session.tenant_id != tenant_id or session.principal_id != principal_id:
            raise AuthenticationError("session_binding")
        return VerifiedIdentity(
            principal_id=principal_id,
            principal_type=str(principal_type),
            tenant_id=tenant_id,
            agent_id=agent_id,
            session_id=session_id,
            scopes=scopes,
            token_jti=jti,
            expires_at=expires_at,
        )


def issue_token(
    *,
    key: str,
    issuer: str,
    audience: str,
    principal_id: str,
    principal_type: str,
    tenant_id: str,
    agent_id: str,
    session_id: str,
    scopes: list[str],
    now: datetime,
    ttl_seconds: int = 300,
    jti: str | None = None,
    nbf: datetime | None = None,
) -> str:
    """Mint a local HMAC token. There is no HTTP route for this function."""

    if ttl_seconds <= 0 or ttl_seconds > _MAX_TTL_SECONDS:
        raise AuthenticationError("ttl")
    issued = epoch_seconds(now)
    not_before = epoch_seconds(nbf) if nbf is not None else issued
    payload = {
        "iss": issuer,
        "aud": audience,
        "iat": issued,
        "nbf": not_before,
        "exp": issued + ttl_seconds,
        "jti": jti or uuid.uuid4().hex,
        "sub": principal_id,
        "principal_type": principal_type,
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "session_id": session_id,
        "scopes": list(scopes),
    }
    return jwt.encode(payload, key, algorithm="HS256", headers={"typ": "JWT"})


def active_session(
    *,
    session_id: str,
    tenant_id: str,
    principal_id: str,
    now: datetime,
    ttl_seconds: int = 900,
) -> Session:
    return Session(
        session_id=session_id,
        tenant_id=tenant_id,
        principal_id=principal_id,
        status="active",
        expires_at=now + timedelta(seconds=ttl_seconds),
    )


def _require_id(value: object, _kind: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise AuthenticationError("invalid_claim")
    return value


def _scopes(value: object) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > 32:
        raise AuthenticationError("invalid_scopes")
    scopes: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not _SCOPE.fullmatch(item):
            raise AuthenticationError("invalid_scopes")
        scopes.add(item)
    return frozenset(scopes)
