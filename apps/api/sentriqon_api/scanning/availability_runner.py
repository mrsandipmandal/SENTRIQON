"""Bounded controlled-availability runner (spec §5.12, §8.4, §8.5).

Pure orchestration: every request, health check and clock read comes from an
injected callable. The adapter supplies a transport that checks the egress
guard before every request; this module never opens a socket itself.

Hard limits:
- only the requests in the gradual ramp plan are sent;
- ``evaluate_stop`` is checked before and after every request (duration,
  request, data, error-rate and server-error-rate limits);
- a failed health check at a stage boundary stops the run;
- the first stop reason ends the run and is returned to the caller.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from sentriqon_api.scanning.network import (
    LoadBudget,
    SampleWindow,
    StopThresholds,
    evaluate_stop,
    plan_load,
)


@dataclass(frozen=True)
class TransportResult:
    status_code: int
    bytes_received: int = 0
    latency_ms: float = 0.0


@dataclass(frozen=True)
class RunOutcome:
    #: "completed", "health_check_failed", or an ``evaluate_stop`` reason code.
    stop_reason: str
    stages_completed: int
    requests_sent: int
    data_received_bytes: int
    error_count: int
    server_error_count: int
    total_count: int
    p95_latency_ms: float
    elapsed_seconds: float


def _percentile95(latencies: list[float]) -> float:
    if not latencies:
        return 0.0
    ordered = sorted(latencies)
    index = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return ordered[index]


def run_bounded(
    budget: LoadBudget,
    send_request: Callable[[str], TransportResult],
    *,
    target_url: str,
    clock: Callable[[], float],
    health_check: Callable[[], bool] | None = None,
    thresholds: StopThresholds | None = None,
) -> RunOutcome:
    """Run the ramp plan inside ``budget``. Stops at the first limit hit."""
    stages = plan_load(budget)
    start = clock()
    elapsed = 0.0
    requests_sent = 0
    data_received = 0
    error_count = 0
    server_error_count = 0
    total_count = 0
    latencies: list[float] = []
    stages_completed = 0
    stop_reason = "completed"

    def current_window() -> SampleWindow:
        return SampleWindow(
            elapsed_seconds=elapsed,
            requests_sent=requests_sent,
            data_sent_bytes=data_received,
            error_count=error_count,
            server_error_count=server_error_count,
            total_count=total_count,
            p95_latency_ms=_percentile95(latencies),
        )

    for stage in stages:
        if health_check is not None and not health_check():
            stop_reason = "health_check_failed"
            break
        stage_was_stopped = False
        for index in range(stage.planned_requests):
            elapsed = clock() - start
            reason = evaluate_stop(current_window(), budget, thresholds)
            if reason is not None:
                stop_reason = reason
                stage_was_stopped = True
                break
            result = send_request(target_url)
            requests_sent += 1
            total_count += 1
            data_received += max(0, result.bytes_received)
            latencies.append(max(0.0, result.latency_ms))
            if result.status_code >= 500:
                server_error_count += 1
                error_count += 1
            elif result.status_code >= 400:
                error_count += 1
            elapsed = clock() - start
            is_final_request = stage is stages[-1] and index == stage.planned_requests - 1
            if is_final_request:
                # Reaching the end of the ramp plan is normal completion,
                # not a budget stop.
                continue
            reason = evaluate_stop(current_window(), budget, thresholds)
            if reason is not None:
                stop_reason = reason
                stage_was_stopped = True
                break
        if stage_was_stopped:
            break
        stages_completed += 1

    return RunOutcome(
        stop_reason=stop_reason,
        stages_completed=stages_completed,
        requests_sent=requests_sent,
        data_received_bytes=data_received,
        error_count=error_count,
        server_error_count=server_error_count,
        total_count=total_count,
        p95_latency_ms=_percentile95(latencies),
        elapsed_seconds=elapsed,
    )
