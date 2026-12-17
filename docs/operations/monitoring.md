# Monitoring and alerting (ADR-0028)

The API exposes two unauthenticated operational endpoints on the loopback
listener (`127.0.0.1:8000` by default, behind the TLS reverse proxy):

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness: `{"status": "ok", "version": ...}` |
| `GET /readyz` | Readiness: database `SELECT 1`; `200 ready` or `503 not_ready` |
| `GET /metrics` | Prometheus text format metrics |

No endpoint returns tenant data, finding data or credentials.

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `sentriqon_up` | gauge | `1` while the API process serves requests |
| `sentriqon_ready` | gauge | `1` when the database readiness check passes |
| `sentriqon_uptime_seconds` | gauge | Process uptime |
| `sentriqon_info{version="..."}` | gauge | Build version |
| `sentriqon_http_requests_total{method,status}` | counter | Requests handled since start |

Counters are per process. Restarting the API resets them.

## Scrape example

```yaml
scrape_configs:
  - job_name: sentriqon
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:8000"]
```

## Sample alert rules

```yaml
groups:
  - name: sentriqon
    rules:
      - alert: SentriqonApiDown
        expr: up{job="sentriqon"} == 0
        for: 2m
        labels: {severity: critical}
        annotations: {summary: "Sentriqon API is not scrapeable"}
      - alert: SentriqonNotReady
        expr: sentriqon_ready == 0
        for: 2m
        labels: {severity: critical}
        annotations: {summary: "Sentriqon API database readiness check failed"}
      - alert: SentriqonServerErrorRate
        expr: |
          sum(rate(sentriqon_http_requests_total{status=~"5.."}[5m]))
          / clamp_min(sum(rate(sentriqon_http_requests_total[5m])), 1)
          > 0.05
        for: 10m
        labels: {severity: warning}
        annotations: {summary: "Sentriqon API 5xx rate is above 5%"}
      - alert: SentriqonScanRefusals
        expr: |
          increase(sentriqon_http_requests_total{method="POST",status="403"}[15m]) > 0
        for: 15m
        labels: {severity: info}
        annotations: {summary: "Sentriqon API refused scan-related requests"}
```

The audit trail and `scripts/restore_drill.py` remain the record for
security events and backup checks. No monitoring stack or on-call rotation
is deployed by this repository; the host operator chooses those.
