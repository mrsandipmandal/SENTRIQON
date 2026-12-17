# Production deployment note (systemd shape)

Owner decisions recorded in ADR-0027:

- **Topology:** systemd services on one Linux host.
- **Encryption at rest:** OS / disk-level encryption, managed by the host
  owner. The application adds no extra encryption layer and no KMS client.
- **Database:** PostgreSQL. Migrations run as the table owner; the API and
  worker connect as the non-owner role `sentriqon_app` so row-level security
  applies (ADR-0021, ADR-0026).
- **Evidence retention default:** 365 days (ADR-0027).

## Layout

- `/opt/sentriqon` - checkout with the `uv` virtualenv at `.venv`.
- `/var/lib/sentriqon/artifacts` - artifact bytes, owned by user `sentriqon`.
- `/etc/sentriqon/sentriqon.env` - service environment (`SENTRIQON_DATABASE_URL`
  for `sentriqon_app`, `SENTRIQON_ENVIRONMENT=production`,
  `SENTRIQON_ARTIFACT_DIR=/var/lib/sentriqon/artifacts`,
  `SENTRIQON_TOOLS_DIR`, secret resolver variables, optional
  `SENTRIQON_NOTIFICATION_WEBHOOK_URL`, optional
  `SENTRIQON_PLUGIN_PUBLIC_KEY`). Mode `0640`, `root:sentriqon`.
- `/etc/sentriqon/sentriqon-migrate.env` - the migration-owner URL only
  (`SENTRIQON_DATABASE_URL` for the owner role), mode `0600`, `root:root`.
- `/etc/sentriqon/plugin-signing.pub.pem` - the operator-owned trusted
  Ed25519 public key for plugin manifests (optional; no key is created by
  the repository). Private key stays offline with the operator
  (`scripts/plugin_signing.py`, ADR-0028).

## Units (`deploy/systemd/`)

System units in `/etc/systemd/system/`:

| Unit | Purpose |
|---|---|
| `sentriqon-migrate.service` | oneshot `alembic upgrade head` with the owner URL |
| `sentriqon-api.service` | uvicorn on `127.0.0.1:8000`, non-root user `sentriqon` |
| `sentriqon-retention.service` + `.timer` | daily `scripts/run_retention.py` (365-day default) |
| `sentriqon-billing.service` + `.timer` | monthly `scripts/run_billing.py` (idempotent invoices) |

Worker user units for user `sentriqon` in
`/home/sentriqon/.config/systemd/user/`:

| Unit | Purpose |
|---|---|
| `sentriqon-worker.service` | oneshot `scripts/run_worker.py --once` |
| `sentriqon-worker.timer` | runs the worker every 30 seconds |

The worker runs as a user unit because the sandbox uses
`systemd-run --user --scope` (ADR-0014). Enable lingering once:

```bash
sudo loginctl enable-linger sentriqon
sudo -u sentriqon systemctl --user daemon-reload
sudo -u sentriqon systemctl --user enable --now sentriqon-worker.timer
```

## Install sequence

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin sentriqon
sudo install -d -o sentriqon -g sentriqon /opt/sentriqon /var/lib/sentriqon/artifacts
sudo install -d -m 0750 -o root -g sentriqon /etc/sentriqon
# place sentriqon.env and sentriqon-migrate.env with the values above
sudo systemctl daemon-reload
sudo systemctl start sentriqon-migrate.service
sudo systemctl enable --now sentriqon-api.service \
  sentriqon-retention.timer sentriqon-billing.timer
```

## Host prerequisites

- OS / disk-level encryption for the PostgreSQL data volume and
  `/var/lib/sentriqon` (owner-managed keys; ADR-0027).
- PostgreSQL reachable only from the host; migration-owner role creates the
  schema, `sentriqon_app` is the only application role.
- `bwrap` and `systemd-run` on the worker host (ADR-0014); binary tools under
  `SENTRIQON_TOOLS_DIR`.
- Local Agent on a customer machine still runs the whole worker process via
  `scripts/local_agent.py --once` / `--serve`; there is no remote enrollment
  service, and none is claimed. An operator starts it locally.
- Reverse proxy with TLS in front of the loopback API listener.
- Monitoring: scrape `GET /metrics` or probe `GET /readyz`; sample alert rules
  are in `docs/operations/monitoring.md` (ADR-0028).
- Assignment notifications are disabled unless
  `SENTRIQON_NOTIFICATION_WEBHOOK_URL` is set (ADR-0028).

This note records the shape. No host was provisioned and no §26 production
approval is claimed.
