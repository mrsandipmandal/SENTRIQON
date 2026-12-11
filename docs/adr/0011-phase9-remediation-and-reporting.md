# ADR-0011: Phase 9 — Remediation and Reporting (bounded slice)

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-11
- **Phase:** 9 (Remediation & Reporting)
- **Spec refs:** §10.1, §10.4, §10.5, §12.1, §13, §15.3, §22

## Context

Phase 9 asks for assignment, retest, executive/technical reports, and
SARIF/JSON. Exit needs the finding lifecycle and a regression retest to
work end-to-end (spec §22).

Before this phase:
- `Finding.status` existed but no code changed it.
- Reports made JSON and HTML only.
- No remediation or retest record existed.

The safe slice follows Phases 4 to 8. Records are created in the control
plane. Nothing sends traffic. Nothing deploys a fix. A retest scan runs
later through the normal gate only: plan, approval, worker revalidation.

## Decision

1. **Lifecycle rules live in one place.** `services/findings.py` holds
   `TRANSITIONS`, the full §10.1 map. Illegal moves raise a policy error.
   Every move writes an audit event. A manual move to `resolved` is always
   refused: only `decide_retest()` resolves a finding.
2. **Assignment adds two columns.** `findings.assignee_id` and
   `findings.due_at`. The assignee must be a tenant member. Write roles
   only. Clearing uses nulls.
3. **Remediation is a record.** New table `remediations` (§12.1).
   `POST /findings/{id}/remediations` requires the finding to be
   `validated`. It moves the finding to `remediation_proposed`. System
   never deploys, commits, or pushes (§10.4). A human applies the fix.
4. **Retest is a request record.** New table `retests` (§12.1) with
   `build_ref`, `scan_id`, `status`, `result_note`. Request requires
   `fix_in_progress` (or an open request). It sends no traffic. The check
   runs later as a gated scan.
5. **Resolution needs proof or a human note.** `decide_retest`:
   `passed`/`failed` need a completed scan for the same target;
   `passed` resolves, `failed` returns to `fix_in_progress`. `waived`
   is a documented human disposition and resolves with no scan. Absence
   of a finding alone is not proof (§10.5), nor is a draft (§10.4).
6. **Reports gain SARIF and CSV.** `build_document` now includes finding
   status, assignee, due date, remediations, and retests. SARIF 2.1.0
   uses stored facts only. CSV is one row per finding. PDF stays out:
   it needs a renderer choice (Open Decision §25).
7. **MCP contracts only.** `RetestCreateInput/Output` and
   `ReportGenerateInput/Output` follow the ID-only, extras-forbidden
   pattern. No MCP server or handler is added.
8. **No new scan path.** Creating records never calls an adapter. The
   worker gate, scope, approval, and revalidation rules are unchanged.

## Consequences and known gaps

- No live retest ran here. Tests use synthetic stored scans.
- No PDF report. Renderer choice is an open decision.
- No assignment notification or escalation. Due dates are records only.
- Multi-step remediation approval (proposed → approved) is not modelled;
  `remediations.status` exists for later use.
- `create_all` still creates tables; no Alembic migration yet (§12 note).
