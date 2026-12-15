"""Stable, non-sensitive gateway errors."""

from __future__ import annotations


class GatewayError(Exception):
    """Base error. ``str(error)`` is a fixed public sentence."""

    reason_code = "error"
    http_status = 400
    public_message = "The request was rejected."

    def __init__(self, reason_code: str | None = None, http_status: int | None = None) -> None:
        if reason_code is not None:
            self.reason_code = reason_code
        if http_status is not None:
            self.http_status = http_status
        super().__init__(self.public_message)


class UnsafeConfigurationError(GatewayError):
    reason_code = "unsafe_configuration"
    http_status = 500
    public_message = "Startup refused because the configuration is unsafe."


class AuthenticationError(GatewayError):
    reason_code = "authentication_failed"
    http_status = 401
    public_message = "Authentication failed."


class AuthorizationDenied(GatewayError):
    reason_code = "denied"
    http_status = 403
    public_message = "The operation is not permitted."


class InvalidRequest(GatewayError):
    reason_code = "invalid_request"
    http_status = 422
    public_message = "The request is invalid."


class IdempotencyConflict(GatewayError):
    reason_code = "idempotency_conflict"
    http_status = 409
    public_message = "The idempotency key was already used for a different request."


class AuditUnavailable(GatewayError):
    reason_code = "audit_unavailable"
    http_status = 503
    public_message = "The operation was not started because audit is unavailable."


class TicketRejected(GatewayError):
    reason_code = "ticket_rejected"
    http_status = 403
    public_message = "The execution authorization is not valid."


class FilesystemBoundaryError(GatewayError):
    reason_code = "filesystem_boundary"
    http_status = 403
    public_message = "The file operation is outside the allowed workspace."


class PolicyEngineUnavailable(GatewayError):
    reason_code = "policy_unavailable"
    http_status = 403
    public_message = "The operation is not permitted."


class IsolationNotEstablished(GatewayError):
    reason_code = "isolation_not_established"
    http_status = 503
    public_message = "The operation was not started because isolation is not established."
