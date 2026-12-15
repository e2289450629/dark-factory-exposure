"""API error types and wire serialization for Exposure."""
from __future__ import annotations


class ApiError(Exception):
    """Structured HTTP API error matching spec §4."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_dict(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def unauthenticated(message: str = "authentication required") -> ApiError:
    return ApiError(401, "unauthenticated", message)


def forbidden(message: str = "caller is not allowed to perform this action") -> ApiError:
    return ApiError(403, "forbidden", message)


def not_found(message: str = "resource not found") -> ApiError:
    return ApiError(404, "not_found", message)


def validation_failed(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def conflict(code: str, message: str) -> ApiError:
    return ApiError(409, code, message)
