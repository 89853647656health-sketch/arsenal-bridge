"""Declarative policy engine and the fail-closed PolicyGuard.

OPA/Rego is an adapter boundary only. This phase does not call a policy service.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Protocol

import yaml

from gateway.canonical import digest
from gateway.catalog import OperationSpec, ToolSpec
from gateway.clock import Clock
from gateway.errors import InvalidRequest, PolicyEngineUnavailable
from gateway.identity import VerifiedIdentity
from gateway.limits import ResourceLimits

_MAX_DOCUMENT_BYTES = 256 * 1024
_DECISION_TTL = timedelta(seconds=60)


class DecisionEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class PolicyContext:
    principal_id: str
    principal_type: str
    agent_id: str
    tenant_id: str
    session_id: str
    tool_id: str
    tool_version: str
    operation_id: str
    arguments_digest: str
    resource_scope: str
    risk_class: str
    requested_scopes: frozenset[str]
    effective_grants: frozenset[str]
    approval_reference: str | None
    limits: tuple[tuple[str, int], ...]
    network_capabilities: frozenset[str]
    filesystem_capabilities: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    idempotency_key: str
    execution_id: str


@dataclass(frozen=True)
class PolicyDecision:
    effect: DecisionEffect
    policy_version: str
    reason_code: str
    rule_id: str | None = None


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    effect: DecisionEffect
    tool_id: str
    operation_id: str
    risk_classes: frozenset[str]
    required_scopes: frozenset[str]
    required_grants: frozenset[str]
    principal_types: frozenset[str]

    def matches(self, context: PolicyContext) -> bool:
        return (
            self.tool_id == context.tool_id
            and self.operation_id == context.operation_id
            and context.risk_class in self.risk_classes
            and self.required_scopes <= context.requested_scopes
            and self.required_grants <= context.effective_grants
            and context.principal_type in self.principal_types
        )


@dataclass(frozen=True)
class PolicyDocument:
    version: str
    rules: tuple[_Rule, ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicyDocument:
        if data.get("default_effect", "deny") != "deny":
            raise PolicyEngineUnavailable("default_effect")
        version = data.get("version")
        if not isinstance(version, str) or not version or len(version) > 64:
            raise PolicyEngineUnavailable("policy_version")
        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            raise PolicyEngineUnavailable("rules")
        rules: list[_Rule] = []
        seen: set[str] = set()
        for raw in raw_rules:
            rule = _parse_rule(raw)
            if rule.rule_id in seen:
                raise PolicyEngineUnavailable("duplicate_rule")
            seen.add(rule.rule_id)
            rules.append(rule)
        return cls(version, tuple(rules))

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        matched = [rule for rule in self.rules if rule.matches(context)]
        denied = [rule for rule in matched if rule.effect is DecisionEffect.DENY]
        if denied:
            return PolicyDecision(DecisionEffect.DENY, self.version, "denied", denied[0].rule_id)
        allowed = [rule for rule in matched if rule.effect is DecisionEffect.ALLOW]
        if allowed:
            return PolicyDecision(DecisionEffect.ALLOW, self.version, "allowed", allowed[0].rule_id)
        return PolicyDecision(DecisionEffect.DENY, self.version, "denied", None)


class PolicyEvaluator(Protocol):
    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        """Return a decision. Any exception is treated as deny by PolicyGuard."""


class DeclarativePolicyEvaluator:
    """YAML/JSON rule engine. Unknown or missing rules deny."""

    def __init__(self, document: PolicyDocument) -> None:
        self._document = document
        self._lock = threading.Lock()

    def replace(self, document: PolicyDocument) -> None:
        with self._lock:
            self._document = document

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        with self._lock:
            document = self._document
        return document.evaluate(context)

    @property
    def version(self) -> str:
        with self._lock:
            return self._document.version


class OpaRegoEvaluator:
    """Placeholder for a future signed OPA/Rego bundle.

    Calling it fails closed. It does not open a network connection.
    """

    def __init__(self, endpoint: str | None = None) -> None:
        self._endpoint = endpoint

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        del context, self._endpoint
        raise PolicyEngineUnavailable("opa_not_configured")


class PolicyGuard:
    """Default-deny guard in front of a pluggable evaluator."""

    def __init__(self, evaluator: PolicyEvaluator, clock: Clock) -> None:
        self._evaluator = evaluator
        self._clock = clock

    def decide(self, context: PolicyContext) -> PolicyDecision:
        try:
            _require_context(context)
            raw = self._evaluator.evaluate(context)
            effect = DecisionEffect(raw.effect)
            version = raw.policy_version
            rule_id = raw.rule_id
            if not isinstance(version, str) or version == "":
                raise PolicyEngineUnavailable("policy_version")
        except Exception:
            return PolicyDecision(DecisionEffect.DENY, "unknown", "policy_unavailable")
        if effect is DecisionEffect.DENY:
            return PolicyDecision(DecisionEffect.DENY, version, "denied", rule_id)
        if context.risk_class in {"C", "D"} or context.principal_type == "end_user":
            return PolicyDecision(
                DecisionEffect.REQUIRE_APPROVAL,
                version,
                "approval_required",
                rule_id,
            )
        if effect is DecisionEffect.REQUIRE_APPROVAL:
            return PolicyDecision(
                DecisionEffect.REQUIRE_APPROVAL, version, "approval_required", rule_id
            )
        if effect is DecisionEffect.ALLOW and context.risk_class in {"A", "B"}:
            return PolicyDecision(DecisionEffect.ALLOW, version, "allowed", rule_id)
        return PolicyDecision(DecisionEffect.DENY, version, "denied", rule_id)


def server_context(
    *,
    identity: VerifiedIdentity,
    tool: ToolSpec,
    operation: OperationSpec,
    arguments_digest: str,
    limits: ResourceLimits,
    execution_id: str,
    idempotency_key: str,
    approval_reference: str | None,
    grants: frozenset[str],
    now: datetime,
) -> PolicyContext:
    """Build a policy context from server state. Caller claims are not parameters."""

    if identity.principal_type == "agent" and identity.agent_id == "":
        raise InvalidRequest("invalid_identity")
    return PolicyContext(
        principal_id=identity.principal_id,
        principal_type=identity.principal_type,
        agent_id=identity.agent_id,
        tenant_id=identity.tenant_id,
        session_id=identity.session_id,
        tool_id=tool.tool_id,
        tool_version=tool.version,
        operation_id=operation.operation_id,
        arguments_digest=arguments_digest,
        resource_scope=tool.resource_scope,
        risk_class=tool.risk_class,
        requested_scopes=identity.scopes,
        effective_grants=frozenset(grants),
        approval_reference=approval_reference,
        limits=tuple(sorted(limits.as_dict().items())),
        network_capabilities=frozenset() if tool.network == "none" else frozenset({tool.network}),
        filesystem_capabilities=frozenset({"workspace"}),
        issued_at=now,
        expires_at=now + _DECISION_TTL,
        idempotency_key=idempotency_key,
        execution_id=execution_id,
    )


def load_policy_text(raw: str, *, fmt: str) -> PolicyDocument:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > _MAX_DOCUMENT_BYTES:
        raise PolicyEngineUnavailable("policy_document")
    try:
        if fmt == "json":
            data = json.loads(raw)
        elif fmt == "yaml":
            data = yaml.safe_load(raw)
        else:
            raise PolicyEngineUnavailable("policy_document")
    except PolicyEngineUnavailable:
        raise
    except Exception as exc:
        raise PolicyEngineUnavailable("policy_document") from exc
    if not isinstance(data, Mapping):
        raise PolicyEngineUnavailable("policy_document")
    return PolicyDocument.from_dict(data)


def action_digest(context: PolicyContext) -> str:
    return digest(
        {
            "tenant_id": context.tenant_id,
            "principal_id": context.principal_id,
            "agent_id": context.agent_id,
            "session_id": context.session_id,
            "tool_id": context.tool_id,
            "tool_version": context.tool_version,
            "operation_id": context.operation_id,
            "arguments_digest": context.arguments_digest,
            "resource_scope": context.resource_scope,
            "risk_class": context.risk_class,
        }
    )


def _parse_rule(raw: object) -> _Rule:
    if not isinstance(raw, Mapping):
        raise PolicyEngineUnavailable("rule")
    effect_text = raw.get("effect")
    if effect_text == "allow":
        effect = DecisionEffect.ALLOW
    elif effect_text == "deny":
        effect = DecisionEffect.DENY
    else:
        raise PolicyEngineUnavailable("rule_effect")
    rule_id = raw.get("id")
    tool_id = raw.get("tool_id")
    operation_id = raw.get("operation_id")
    if not all(isinstance(item, str) and item for item in (rule_id, tool_id, operation_id)):
        raise PolicyEngineUnavailable("rule")
    grants = _string_set(raw.get("required_grants", []), "grants")
    if effect is DecisionEffect.ALLOW and not grants:
        raise PolicyEngineUnavailable("allow_without_grant")
    return _Rule(
        rule_id=str(rule_id),
        effect=effect,
        tool_id=str(tool_id),
        operation_id=str(operation_id),
        risk_classes=_risk_set(raw.get("risk_classes")),
        required_scopes=_string_set(raw.get("required_scopes", []), "scopes"),
        required_grants=grants,
        principal_types=_principal_set(raw.get("principal_types")),
    )


def _risk_set(value: object) -> frozenset[str]:
    items = _string_set(value, "risk")
    if not items or not items <= {"A", "B", "C", "D"}:
        raise PolicyEngineUnavailable("risk")
    return items


def _principal_set(value: object) -> frozenset[str]:
    items = _string_set(value, "principal_types")
    allowed = {"agent", "end_user", "policy_administrator", "platform_operator"}
    if not items or not items <= allowed:
        raise PolicyEngineUnavailable("principal_types")
    return items


def _string_set(value: object, _reason: str) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise PolicyEngineUnavailable("rule")
    return frozenset(value)


def _require_context(context: PolicyContext) -> None:
    required = (
        context.principal_id,
        context.principal_type,
        context.tenant_id,
        context.session_id,
        context.tool_id,
        context.tool_version,
        context.operation_id,
        context.arguments_digest,
        context.resource_scope,
        context.risk_class,
        context.idempotency_key,
        context.execution_id,
    )
    if any(not isinstance(item, str) or item == "" for item in required):
        raise PolicyEngineUnavailable("context")
    if context.principal_type == "agent" and context.agent_id == "":
        raise PolicyEngineUnavailable("context")
    if context.risk_class not in {"A", "B", "C", "D"}:
        raise PolicyEngineUnavailable("context")
    if context.expires_at <= context.issued_at:
        raise PolicyEngineUnavailable("context")
