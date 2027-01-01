"""Structured errors shared by every tool (R23).

Every tool returns JSON-serializable dicts. Failures look like:
    {"ok": false, "error": {"code": ..., "message": ..., "suggested_fix": ...,
                            "retryable": false}, "session_state": ...}
"""

from __future__ import annotations

from typing import Any


class UrmError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        suggested_fix: str | None = None,
        retryable: bool = False,
        detail: Any = None,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.suggested_fix = suggested_fix
        self.retryable = retryable
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        e: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.suggested_fix:
            e["suggested_fix"] = self.suggested_fix
        if self.detail is not None:
            e["detail"] = self.detail
        return e


# Canonical codes -----------------------------------------------------------
ENGINE_MISSING = "ENGINE_MISSING"
ENGINE_UNSUPPORTED = "ENGINE_UNSUPPORTED"
DB_NOT_FOUND = "DB_NOT_FOUND"
DB_NOT_OPEN = "DB_NOT_OPEN"
ADDR_NOT_IN_MODULE = "ADDR_NOT_IN_MODULE"
ADDR_NOT_FOUND = "ADDR_NOT_FOUND"
TARGET_RUNNING = "TARGET_RUNNING"
TARGET_NOT_RUNNING = "TARGET_NOT_RUNNING"
BACKEND_MISSING = "BACKEND_MISSING"
CAPABILITY_UNSUPPORTED = "CAPABILITY_UNSUPPORTED"
ILLEGAL_STATE = "ILLEGAL_STATE"
TIMEOUT = "TIMEOUT"
SAFETY_BLOCKED = "SAFETY_BLOCKED"
NOT_FOUND = "NOT_FOUND"
BAD_ARGS = "BAD_ARGS"
INTERNAL = "INTERNAL"


def fail(
    code: str,
    message: str,
    suggested_fix: str | None = None,
    retryable: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
            **({"suggested_fix": suggested_fix} if suggested_fix else {}),
        },
    }
    out.update(extra)
    return out


def ok(**payload: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": True}
    out.update(payload)
    return out


def from_exception(exc: Exception, tool: str | None = None) -> dict[str, Any]:
    if isinstance(exc, UrmError):
        d = {"ok": False, "error": exc.to_dict()}
    else:
        d = fail(INTERNAL, f"{type(exc).__name__}: {exc}", retryable=True)
    if tool:
        d["tool"] = tool
    return d
