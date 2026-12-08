from __future__ import annotations


class WebError(Exception):
    code = "INTERNAL_ERROR"
    http_status = 500

    def __init__(self, message: str, *, stage: str | None = None, request_id: str | None = None):
        super().__init__(message)
        self.message = message
        self.stage = stage
        self.request_id = request_id


class BadRequest(WebError):
    code = "BAD_REQUEST"
    http_status = 400


class Unauthorized(WebError):
    code = "UNAUTHORIZED"
    http_status = 401


class NotFound(WebError):
    code = "NOT_FOUND"
    http_status = 404


class MethodNotAllowed(WebError):
    code = "METHOD_NOT_ALLOWED"
    http_status = 405


class Conflict(WebError):
    code = "CONFLICT"
    http_status = 409


class DuplicateId(WebError):
    code = "DUPLICATE_ID"
    http_status = 409


class InvalidReference(WebError):
    code = "INVALID_REFERENCE"
    http_status = 400


class IdempotencyConflict(WebError):
    code = "IDEMPOTENCY_KEY_CONFLICT"
    http_status = 409


class PayloadTooLarge(WebError):
    code = "PAYLOAD_TOO_LARGE"
    http_status = 413


class UnsupportedMediaType(WebError):
    code = "UNSUPPORTED_MEDIA_TYPE"
    http_status = 415


class NotImplemented(WebError):
    code = "NOT_IMPLEMENTED"
    http_status = 501


class ServiceNotReady(WebError):
    code = "SERVICE_NOT_READY"
    http_status = 501


class ExecutionDenied(WebError):
    code = "EXECUTION_DENIED"
    http_status = 403


class RuntimeProfileRejected(WebError):
    code = "RUNTIME_PROFILE_REJECTED"
    http_status = 409
