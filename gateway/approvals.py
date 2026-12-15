"""Action-bound, short-lived, single-use approvals."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from gateway.errors import AuthorizationDenied
from gateway.identity import VerifiedIdentity

PENDING_TTL = timedelta(minutes=15)
APPROVAL_TTL = timedelta(minutes=5)
_APPROVER_TYPES = frozenset({"end_user", "policy_administrator"})


@dataclass(frozen=True)
class PendingApproval:
    pending_id: str
    action_digest: str
    tenant_id: str
    requester_id: str
    requester_session_id: str
    tool_id: str
    tool_version: str
    operation_id: str
    policy_version: str
    risk_class: str
    expires_at: datetime


@dataclass(frozen=True)
class Approval:
    approval_id: str
    pending_id: str
    action_digest: str
    tenant_id: str
    requester_id: str
    requester_session_id: str
    approver_id: str
    tool_id: str
    tool_version: str
    operation_id: str
    policy_version: str
    risk_class: str
    expires_at: datetime
    nonce: str


class ApprovalStore:
    def __init__(self) -> None:
        self._pending: dict[str, PendingApproval] = {}
        self._approvals: dict[str, Approval] = {}
        self._used: set[str] = set()
        self._lock = threading.Lock()

    def create_pending(
        self,
        *,
        action_digest: str,
        tenant_id: str,
        requester_id: str,
        requester_session_id: str,
        tool_id: str,
        tool_version: str,
        operation_id: str,
        policy_version: str,
        risk_class: str,
        now: datetime,
    ) -> PendingApproval:
        pending = PendingApproval(
            pending_id="pend_" + uuid.uuid4().hex,
            action_digest=action_digest,
            tenant_id=tenant_id,
            requester_id=requester_id,
            requester_session_id=requester_session_id,
            tool_id=tool_id,
            tool_version=tool_version,
            operation_id=operation_id,
            policy_version=policy_version,
            risk_class=risk_class,
            expires_at=now + PENDING_TTL,
        )
        with self._lock:
            self._pending[pending.pending_id] = pending
        return pending

    def grant(self, pending_id: str, approver: VerifiedIdentity, now: datetime) -> Approval:
        with self._lock:
            pending = self._pending.get(pending_id)
            if pending is None or pending.expires_at <= now:
                raise AuthorizationDenied("approval_invalid")
            _check_approver(pending, approver)
            approval = Approval(
                approval_id="appr_" + uuid.uuid4().hex,
                pending_id=pending.pending_id,
                action_digest=pending.action_digest,
                tenant_id=pending.tenant_id,
                requester_id=pending.requester_id,
                requester_session_id=pending.requester_session_id,
                approver_id=approver.principal_id,
                tool_id=pending.tool_id,
                tool_version=pending.tool_version,
                operation_id=pending.operation_id,
                policy_version=pending.policy_version,
                risk_class=pending.risk_class,
                expires_at=now + APPROVAL_TTL,
                nonce=uuid.uuid4().hex,
            )
            self._approvals[approval.approval_id] = approval
            return approval

    def validate(
        self,
        approval_id: str,
        *,
        action_digest: str,
        tenant_id: str,
        requester_id: str,
        requester_session_id: str,
        tool_id: str,
        tool_version: str,
        operation_id: str,
        policy_version: str,
        now: datetime,
    ) -> Approval:
        with self._lock:
            approval = self._match(
                approval_id,
                action_digest=action_digest,
                tenant_id=tenant_id,
                requester_id=requester_id,
                requester_session_id=requester_session_id,
                tool_id=tool_id,
                tool_version=tool_version,
                operation_id=operation_id,
                policy_version=policy_version,
                now=now,
            )
            if approval.approval_id in self._used:
                raise AuthorizationDenied("approval_replay")
            return approval

    def consume(
        self,
        approval_id: str,
        *,
        action_digest: str,
        tenant_id: str,
        requester_id: str,
        requester_session_id: str,
        tool_id: str,
        tool_version: str,
        operation_id: str,
        policy_version: str,
        now: datetime,
    ) -> Approval:
        with self._lock:
            approval = self._match(
                approval_id,
                action_digest=action_digest,
                tenant_id=tenant_id,
                requester_id=requester_id,
                requester_session_id=requester_session_id,
                tool_id=tool_id,
                tool_version=tool_version,
                operation_id=operation_id,
                policy_version=policy_version,
                now=now,
            )
            if approval.approval_id in self._used:
                raise AuthorizationDenied("approval_replay")
            self._used.add(approval.approval_id)
            return approval

    def _match(
        self,
        approval_id: str,
        *,
        action_digest: str,
        tenant_id: str,
        requester_id: str,
        requester_session_id: str,
        tool_id: str,
        tool_version: str,
        operation_id: str,
        policy_version: str,
        now: datetime,
    ) -> Approval:
        approval = self._approvals.get(approval_id)
        if approval is None:
            raise AuthorizationDenied("approval_invalid")
        if (
            approval.action_digest != action_digest
            or approval.tenant_id != tenant_id
            or approval.requester_id != requester_id
            or approval.requester_session_id != requester_session_id
            or approval.tool_id != tool_id
            or approval.tool_version != tool_version
            or approval.operation_id != operation_id
            or approval.policy_version != policy_version
            or approval.expires_at <= now
        ):
            raise AuthorizationDenied("approval_mismatch")
        return approval


def _check_approver(pending: PendingApproval, approver: VerifiedIdentity) -> None:
    if approver.principal_type == "agent" or approver.principal_type not in _APPROVER_TYPES:
        raise AuthorizationDenied("approver_role")
    if "approvals.grant" not in approver.scopes:
        raise AuthorizationDenied("approver_scope")
    if approver.tenant_id != pending.tenant_id:
        raise AuthorizationDenied("approver_tenant")
    if approver.principal_id == pending.requester_id:
        raise AuthorizationDenied("separation_of_duties")
    if pending.risk_class == "D" and approver.principal_type != "policy_administrator":
        raise AuthorizationDenied("approver_role")
