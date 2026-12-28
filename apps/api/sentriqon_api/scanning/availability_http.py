"""Bounded HTTP transport for controlled-availability runs.

Every request re-checks the egress guard, redirects are never followed, and
each response body read is capped. The adapter still enforces the load budget
and stop conditions through ``availability_runner.run_bounded``.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from typing import Any

from sentriqon_api.scanning.availability_runner import TransportResult
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: Any,
        msg: Any,
        headers: Any,
        newurl: Any,
    ) -> Any:
        raise EgressDenied(
            "redirect_not_followed", f"redirect to {newurl} is not followed by design"
        )


class HttpAvailabilityTransport:
    def __init__(
        self,
        guard: EgressGuard,
        *,
        timeout_seconds: float = 5.0,
        max_bytes: int = 65536,
    ) -> None:
        self._guard = guard
        self._timeout = timeout_seconds
        self._max_bytes = max_bytes
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())  # noqa: S310 - guard checked schemes above

    def __call__(self, url: str) -> TransportResult:
        self._guard.check_url(url)
        if not url.lower().startswith(("http://", "https://")):
            raise EgressDenied(
                "scheme_not_allowed", "availability transport supports only http and https"
            )
        request = urllib.request.Request(  # noqa: S310 - egress guard checked http/https
            url,
            method="GET",
            headers={"User-Agent": "sentriqon-availability/1.0"},
        )
        started = time.monotonic()
        try:
            with self._opener.open(request, timeout=self._timeout) as response:  # noqa: S310
                data = response.read(self._max_bytes)
                latency_ms = (time.monotonic() - started) * 1000.0
                status = int(getattr(response, "status", 0) or response.getcode())
                return TransportResult(
                    status_code=status,
                    bytes_received=len(data),
                    latency_ms=latency_ms,
                )
        except urllib.error.HTTPError as exc:
            with exc:
                data = exc.read(self._max_bytes) or b""
            latency_ms = (time.monotonic() - started) * 1000.0
            return TransportResult(
                status_code=int(exc.code),
                bytes_received=len(data),
                latency_ms=latency_ms,
            )
