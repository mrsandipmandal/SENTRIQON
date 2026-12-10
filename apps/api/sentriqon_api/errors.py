"""Domain errors rendered as RFC 9457 problem details."""

from __future__ import annotations


class PolicyViolation(Exception):
    """A request was refused by authorization/scope/approval policy."""

    def __init__(self, code: str, detail: str, status_code: int = 403) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.status_code = status_code


class NotFound(Exception):
    """Object is absent or belongs to another tenant (do not leak existence)."""

    def __init__(self, detail: str = "resource not found") -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = 404
