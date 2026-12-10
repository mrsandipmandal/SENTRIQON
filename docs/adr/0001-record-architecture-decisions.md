# ADR-0001: Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-12-10
- **Phase:** 0 (Foundation)

## Context

Sentriqon makes security-sensitive decisions (authorization, scope, egress,
worker isolation) that must be reviewable long after the code changes. Without a
record, rationale is lost and agents or contributors re-litigate settled
choices.

## Decision

Every architecturally significant decision is captured as a numbered ADR in
`docs/adr/`, using this template:

- Title, Status (proposed / accepted / superseded), Date, Phase
- Context — the forces at play
- Decision — what we will do
- Consequences — trade-offs, follow-ups, and what this rules out

Accepted ADRs are immutable; supersede rather than rewrite. Decisions still open
in the master spec §25 must not be recorded here as accepted until confirmed.

## Consequences

- New contributors and agents get the reasoning, not just the result.
- Small overhead per significant change, offset by fewer reversals.
- The ADR index below must be kept current.

## Index

| ADR | Title |
|---|---|
| 0001 | Record architecture decisions |
| 0002 | Control plane / execution plane separation |
| 0003 | Phase 1 auth, storage and tenancy |
| 0004 | Phase 2 scanner execution, egress and evidence |
| 0005 | Phase 3 API and WebSocket testing from documented contracts |
