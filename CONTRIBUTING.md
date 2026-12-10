# Contributing

Read [`AGENTS.md`](./AGENTS.md) and the master specification before changing
code. The spec, not personal preference, decides architecture.

## Build order

Work **one phase at a time** in the order defined by spec §22. Do not implement a
later phase's scanner (e.g. mobile or cloud) before the earlier phase gates pass.

## Before opening a change

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy apps/api/sentriqon_api
uv run pytest
```

All four must pass. CI runs the same gate plus a secret scan.

## Rules

- **Authorization before execution.** Any code path that starts a scan must
  require verified target + exact scope + approval. Never add a path that
  accepts a bare URL or shell command.
- **No scanner code in the API or MCP process.** Adapters run only in isolated
  workers; see spec §9.4.
- **Tenant scoping is not optional.** Every tenant-owned query filters by
  `tenant_id` in the repository/service layer.
- **Tests use lab fixtures only** (Juice Shop, WebGoat, crAPI, local mocks,
  sample binaries). Never point tests at public third-party targets.
- **Do not commit or push without the repository owner's explicit
  authorization** (spec §22 build policy).
- **Open decisions** (license, deployment model, AI provider, identity scheme,
  evidence retention, Local Agent scope) are listed in spec §25 — confirm
  before implementing one.

## Commit and branch conventions

Default branch is `main`. Use short-lived feature branches and Semantic
Versioning tags (`v0.1.0`, …). Keep commits focused and explain *why* in the
message.
