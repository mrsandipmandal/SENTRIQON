# ADR-0005: API and WebSocket testing from documented contracts

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 3 (API & WebSocket)
- **Spec refs:** §5.2, §5.3, §12.1, §13, §22

## Context

Phase 3 must inventory API surface (OpenAPI/GraphQL/gRPC), run schema-based
testing, and produce a message-level WebSocket test plan with evidence mapping.
Spec §5.3 is explicit that WebSocket business-level authorization cannot be
discovered automatically: it needs a documented message contract or a
customer-provided test workflow. This environment also has no Schemathesis
binary and no external network access for lab targets.

## Decision

1. **Discovery starts from a customer-supplied contract, never from probing.**
   `POST /api/v1/inventory` accepts an OpenAPI/Swagger JSON document, GraphQL SDL
   or a protobuf `.proto` file (2 MB limit), parses it in the control plane, and
   persists one `target_assets` row per operation (`GET /users`,
   `Mutation.deleteUser`, `Users/GetUser`). Ingest is idempotent on
   `(tenant_id, target_id, kind, name)`.
2. **Inventory findings only claim what the document states.** A missing
   security requirement, an `http://` server URL and an API key declared `in:
   query` are reportable because they are written in the contract. The finding
   text says server-side enforcement must still be confirmed; nothing is claimed
   as exploitable.
3. **YAML OpenAPI is not supported yet.** No YAML parser ships in this build, so
   the endpoint returns `422 invalid_inventory` with an explicit message rather
   than guessing. This is a deliberate, documented gap.
4. **Adapters stay database-free.** The worker derives the approved inventory and
   the WebSocket contract into the immutable `JobSpec` (`inventory`,
   `ws_contract`, `auth_profile`), so adapters receive data, not a session.
   `api-inventory` re-derives findings from those persisted operations, which
   means a scan reports against the inventory that was approved with the scope.
5. **WebSocket testing requires a documented contract.** `POST
   /api/v1/ws-contracts` validates and stores the contract; the `websocket`
   adapter refuses to run without one. The adapter performs real RFC 6455
   handshakes through the egress guard and reports only demonstrated outcomes:
   unauthenticated handshake accepted (`CWE-306`), foreign `Origin` accepted
   (`CWE-346`), oversized frame accepted (`CWE-770`), a step the contract marks
   denied returning data (`CWE-639`/`CWE-285`), and steps that could not be
   exercised (coverage gap, `info`).
6. **The message-level test plan is a report artifact.** `scanning/ws_contract.py`
   maps every check to its standard reference and `reports` embeds it as
   `coverage.test_plan`, so the plan and the evidence live next to each other.
7. **Authenticated testing needs a secret-manager reference.** `auth_profiles`
   stores `secret_ref` only (`vault://…`), and a literal credential is rejected
   with `422 secret_ref_required`. `profile="authenticated"` requires an auth
   profile for the same target (`409 auth_profile_required`), and the worker
   refuses (`auth_profile_missing`) if one is absent.
8. **Schemathesis is binary-gated.** The adapter builds an argv list, runs with
   `shell=False`, and parses its JUnit report into findings; without the binary
   `health()` reports unavailable and `build_argv` raises `AdapterUnavailable`.

## Consequences and known gaps

- Only OpenAPI **JSON**, GraphQL **SDL** and protobuf **source** are parsed.
  YAML, Postman collections, live GraphQL introspection and gRPC reflection are
  later increments.
- No secret resolver exists yet: the worker receives an auth profile **name**,
  not a credential, so authenticated scans against a live target cannot run
  until a secret-manager client is wired in. The gate and the refusal path are
  implemented and tested; the resolver is deliberately absent.
- Schemathesis, like ZAP/Nuclei/testssl.sh, has never been executed against a
  live tool here. Its parser and argv are unit-tested.
- The WebSocket client is intentionally minimal (one text frame out, one frame
  back, pings answered, no fragmentation, no permessage-deflate). It is enough
  for documented request/response steps, not for streaming protocols.
- Loopback remains blocked even in lab scopes. The unit tests for the WS adapter
  patch `ip_is_blocked` around a loopback fixture server, which is a test-only
  seam, not a production allowance.
