"""SR-002: issuer, audience, signature, expiry, scopes, tenant, session, and replay."""

import base64
import json
from datetime import UTC, datetime

import jwt
import pytest
from tests.support import AUDIENCE, ISSUER, KEY, build_world, mint, script_tool

from gateway.errors import AuthenticationError
from gateway.identity import issue_token


def _world():
    return build_world(tools=[script_tool("fixture.report", "ok.py")], rules=[])


def _payload(world, **overrides):  # type: ignore[no-untyped-def]
    now = int(world.clock.now().timestamp())
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "jti": "jti-0123456789abcdef",
        "sub": "agent-1",
        "principal_type": "agent",
        "tenant_id": "tenant-a",
        "agent_id": "agent-1",
        "session_id": "session-1",
        "scopes": ["tools.invoke"],
    }
    payload.update(overrides)
    return payload


def _register_session(world, payload) -> None:  # type: ignore[no-untyped-def]
    from gateway.identity import active_session

    world.sessions.put(
        active_session(
            session_id=payload["session_id"],
            tenant_id=payload["tenant_id"],
            principal_id=payload["sub"],
            now=world.clock.now(),
        )
    )


def test_valid_token_verifies() -> None:
    world = _world()
    token = mint(world)
    identity = world.verifier.verify(token)
    assert identity.principal_id == "agent-1"
    assert identity.tenant_id == "tenant-a"
    assert "tools.invoke" in identity.scopes


def test_replayed_token_is_rejected() -> None:
    world = _world()
    token = mint(world)
    world.verifier.verify(token)
    with pytest.raises(AuthenticationError) as caught:
        world.verifier.verify(token)
    assert caught.value.reason_code == "replay"


@pytest.mark.parametrize(
    "claim",
    ["iss", "aud"],
)
def test_wrong_issuer_or_audience(claim: str) -> None:
    world = _world()
    payload = _payload(world, **{claim: "other-issuer" if claim == "iss" else "other-aud"})
    _register_session(world, payload)
    token = jwt.encode(payload, KEY, algorithm="HS256")
    with pytest.raises(AuthenticationError):
        world.verifier.verify(token)


def test_expired_token() -> None:
    world = _world()
    token = mint(world, ttl_seconds=30)
    world.clock.advance(31)
    with pytest.raises(AuthenticationError) as caught:
        world.verifier.verify(token)
    assert caught.value.reason_code == "expired_or_not_yet_valid"


def test_not_before_in_the_future() -> None:
    world = _world()
    payload = _payload(world, nbf=int(world.clock.now().timestamp()) + 60)
    _register_session(world, payload)
    token = jwt.encode(payload, KEY, algorithm="HS256")
    with pytest.raises(AuthenticationError):
        world.verifier.verify(token)


def test_issued_at_in_the_future() -> None:
    world = _world()
    payload = _payload(world, iat=int(world.clock.now().timestamp()) + 30)
    _register_session(world, payload)
    token = jwt.encode(payload, KEY, algorithm="HS256")
    with pytest.raises(AuthenticationError):
        world.verifier.verify(token)


def test_lifetime_over_maximum_is_rejected() -> None:
    world = _world()
    now = int(world.clock.now().timestamp())
    payload = _payload(world, iat=now, nbf=now, exp=now + 901)
    _register_session(world, payload)
    token = jwt.encode(payload, KEY, algorithm="HS256")
    with pytest.raises(AuthenticationError):
        world.verifier.verify(token)


def test_bad_signature_and_malformed_tokens() -> None:
    world = _world()
    payload = _payload(world)
    _register_session(world, payload)
    forged = jwt.encode(payload, "another-signing-key-not-the-real-one", algorithm="HS256")
    with pytest.raises(AuthenticationError):
        world.verifier.verify(forged)
    for token in ("", "not-a-token", "a.b", "a.b.c"):
        with pytest.raises(AuthenticationError):
            world.verifier.verify(token)


def test_none_algorithm_is_rejected() -> None:
    world = _world()
    payload = _payload(world)
    _register_session(world, payload)
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    body = _b64(json.dumps(payload).encode())
    with pytest.raises(AuthenticationError):
        world.verifier.verify(f"{header}.{body}.")


def test_algorithm_confusion_is_rejected() -> None:
    world = _world()
    payload = _payload(world)
    _register_session(world, payload)
    signed = jwt.encode(payload, KEY, algorithm="HS256")
    _header, body, signature = signed.split(".")
    header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    with pytest.raises(AuthenticationError):
        world.verifier.verify(f"{header}.{body}.{signature}")


def test_revoked_session_is_rejected() -> None:
    world = _world()
    token = mint(world)
    session_id = next(iter(world.sessions._sessions))
    world.sessions.revoke(session_id)
    with pytest.raises(AuthenticationError) as caught:
        world.verifier.verify(token)
    assert caught.value.reason_code == "session"


def test_session_tenant_mismatch_is_rejected() -> None:
    world = _world()
    token = mint(world, session_tenant="tenant-b")
    with pytest.raises(AuthenticationError) as caught:
        world.verifier.verify(token)
    assert caught.value.reason_code == "session_binding"


def test_missing_scope_fails_authorization() -> None:
    from gateway.service import InvokeCommand

    world = _world()
    token = mint(world, scopes=())
    identity = world.verifier.verify(token)
    from gateway.errors import AuthorizationDenied

    with pytest.raises(AuthorizationDenied):
        world.service.invoke(
            identity,
            InvokeCommand(
                tool_id="fixture.report",
                operation_id="run",
                arguments={},
                idempotency_key="idem-scope-01",
            ),
        )


def test_issue_token_rejects_long_ttl() -> None:
    with pytest.raises(AuthenticationError):
        issue_token(
            key=KEY,
            issuer=ISSUER,
            audience=AUDIENCE,
            principal_id="agent-1",
            principal_type="agent",
            tenant_id="tenant-a",
            agent_id="agent-1",
            session_id="session-1",
            scopes=["tools.invoke"],
            now=datetime(2026, 12, 15, tzinfo=UTC),
            ttl_seconds=901,
        )


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
