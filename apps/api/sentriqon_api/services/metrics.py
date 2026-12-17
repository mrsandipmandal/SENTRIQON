"""Process metrics for the Prometheus text exposition format (ADR-0028).

No tenant data is exposed. Counters are per-process request counters and
readiness/version gauges; an external monitoring stack can scrape ``/metrics``
and alert on them. This module stores no credentials and writes no files.
"""

from __future__ import annotations

import threading
import time

_MAX_LABEL_LENGTH = 16


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, int], int] = {}
        self._started = time.monotonic()

    def observe_http(self, method: str, status_code: int) -> None:
        key = (method.upper()[:_MAX_LABEL_LENGTH], int(status_code))
        with self._lock:
            self._requests[key] = self._requests.get(key, 0) + 1

    def snapshot(self) -> tuple[float, dict[tuple[str, int], int]]:
        with self._lock:
            return self._started, dict(self._requests)

    def render(self, *, version: str, ready: bool) -> str:
        started, counts = self.snapshot()
        uptime = max(0.0, time.monotonic() - started)
        safe_version = version.replace("\\", "\\\\").replace('"', '\\"')
        lines = [
            "# HELP sentriqon_up 1 when the API process is serving requests.",
            "# TYPE sentriqon_up gauge",
            "sentriqon_up 1",
            "# HELP sentriqon_ready 1 when the database readiness check passes.",
            "# TYPE sentriqon_ready gauge",
            f"sentriqon_ready {1 if ready else 0}",
            "# HELP sentriqon_uptime_seconds Process uptime in seconds.",
            "# TYPE sentriqon_uptime_seconds gauge",
            f"sentriqon_uptime_seconds {uptime:.3f}",
            "# HELP sentriqon_info Build information.",
            "# TYPE sentriqon_info gauge",
            f'sentriqon_info{{version="{safe_version}"}} 1',
            "# HELP sentriqon_http_requests_total HTTP requests handled by the API.",
            "# TYPE sentriqon_http_requests_total counter",
        ]
        for (method, status), count in sorted(counts.items()):
            lines.append(
                f'sentriqon_http_requests_total{{method="{method}",status="{status}"}} {count}'
            )
        return "\n".join(lines) + "\n"


METRICS = Metrics()
