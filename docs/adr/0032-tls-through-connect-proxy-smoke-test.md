# ADR-0032: TLS through the scoped HTTP CONNECT proxy smoke test

- **Status:** Verification record. No product decision is made here.
- **Date:** 2026-12-21
- **Phase:** Remaining work, proxy verification
- **Spec refs:** §8.3, §9.4, §20, ADR-0020, ADR-0029, ADR-0031

## Scope

`tests/integration/test_proxy_tls_smoke.py` starts a real HTTPS fixture with a
self-signed certificate, opens a `CONNECT` tunnel through `ScopedProxy`'s HTTP
listener, performs a verified TLS handshake, and sends an HTTP `GET`. It asserts
HTTP 200 and the expected response body.

The fixture binds `127.0.0.1`. The test temporarily allows loopback through the
same `egress.ip_is_blocked` test seam used by the WebSocket tests, so it runs on
hosts with no LAN address. Production still blocks loopback unconditionally.
`ScopedProxy` still checks the allowed host and port through `EgressGuard` and
pins the resolver to the loopback address.

## Result

On 2026-12-21 the focused test and the full repository suite passed. The test
adds real TLS verification on top of the plaintext CONNECT relay tests in
`tests/unit/test_proxy.py`.
