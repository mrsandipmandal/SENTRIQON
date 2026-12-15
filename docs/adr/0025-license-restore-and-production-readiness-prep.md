# ADR-0025: AGPLv3 LICENSE restored and §26 preparation work

- **Status:** Recorded 2026-12-15. §26 production approval is NOT claimed.
- **Date:** 2026-12-15
- **Phase:** §25 decision 1 (license) close-out and §26 preparation
- **Spec refs:** §20, §22 Phase 10 exit, §25, §26, ADR-0020, ADR-0023

## Context

The owner answered the open §25 license question: keep GNU AGPLv3 and restore
the `LICENSE` file. The pending retention route/script work from the previous
close-out (ADR-0024) was still uncommitted. The owner also asked for the §26
production preparation work that can be done without an owner or human
decision.

## Decisions

1. **License restored.** `LICENSE` is the official GNU AGPLv3 text from
   gnu.org, SHA-256
   `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`
   (same hash recorded in ADR-0020). README, AGENTS.md, ADR-0020, ADR-0023 and
   ADR-0024 now point to it. Commit `a6e69d0` also contains the retention
   routes/script and tests. No push was made.
2. **§26 preparation added without claiming §26 approval:**
   - Threat model updated to a review-ready draft with current controls and
     test evidence (`docs/threat-model/README.md`).
   - Production readiness checklist (`docs/operations/production-readiness.md`)
     maps every §26 bullet to evidence and names remaining owner/human work.
   - Runtime prerequisites by target OS documented
     (`docs/operations/runtime-prerequisites.md`).
   - Third-party adapter license register updated; stale "none yet" removed
     (`THIRD_PARTY_NOTICES.md`).
   - Release SBOM generator added (`scripts/generate_sbom.py`, CycloneDX 1.5,
     local metadata only) with a CI step/artifact and a unit test.
   - Report document and HTML/PDF renderers now include scope, exclusions,
     methodology, coverage gaps, limitations and tool versions with escaping.
   - Adversarial security suite added at
     `tests/security/test_security_controls.py` (REST/MCP auth, role
     boundaries, cross-tenant 404s, narrow start contract, egress SSRF/redirect
     checks, secret literal refusal, report escaping/content, availability
     stop conditions, plugin signing, immutable JobSpec).
   - Legal/policy drafts prepared for counsel review only:
     `policies/legal/privacy-policy.md`, `terms-of-service.md`,
     `authorization-agreement.md`, `vulnerability-disclosure-policy.md`.
     SECURITY.md now points to the draft disclosure policy and current phase.
3. **At-rest encryption is not built.** Redaction, hashing, secret references
   and retention exist; database/file encryption and key management remain a
   deployment/owner decision. It is listed as open, not claimed.

## Still open (owner, human or independent review; not claimed)

- Owner/independent approval of the threat model and security architecture.
- Independent human pen-test of Sentriqon itself.
- Qualified counsel review and sign-off of the four legal documents; the
  security contact channel is not provisioned.
- Payment provider (billing ledger only), remote object storage,
  notifications, multi-step remediation approval.
- Encryption-at-rest key management and production deployment shape.
- Dependency/container vulnerability scan wiring in CI; E2E/regression suite
  cases (`tests/e2e` is still empty); monitoring/alerting.
- §26 production approval signature.

## Consequences

- The project has a valid, committed AGPLv3 license and a clean working tree
  for the license/retention change.
- §26 remains open; the readiness checklist and drafts reduce review
  blockers but cannot replace owner, independent, pen-test or legal sign-off.
