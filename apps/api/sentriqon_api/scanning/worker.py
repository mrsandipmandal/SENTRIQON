"""Worker-side scan execution.

Called by ``scripts/run_worker.py``, never by an API handler. It loads a queued
scan, runs the approved adapters inside the worker, normalises and persists
findings, and records tool provenance.
"""

from __future__ import annotations

import errno
import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sentriqon_api.config import load_settings
from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import (
    Artifact,
    Finding,
    FindingEvidence,
    Scan,
    ScanPlan,
    Scope,
    Target,
    ToolRun,
)
from sentriqon_api.db.session import set_tenant
from sentriqon_api.errors import NotFound
from sentriqon_api.scanning.contracts import ArtifactRef, JobSpec
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.normalizer import normalize
from sentriqon_api.scanning.registry import (
    DEFAULT_API_ADAPTERS,
    DEFAULT_AVAILABILITY_ADAPTERS,
    DEFAULT_DESKTOP_ADAPTERS,
    DEFAULT_INTELLIGENCE_ADAPTERS,
    DEFAULT_MOBILE_ADAPTERS,
    DEFAULT_NETWORK_ADAPTERS,
    DEFAULT_SUPPLY_CHAIN_ADAPTERS,
    DEFAULT_WEB_ADAPTERS,
    get_adapter,
)
from sentriqon_api.scanning.sandbox import MAX_RUN_SECONDS
from sentriqon_api.services import approvals, audit, inventory, scopes, targets
from sentriqon_api.services import artifacts as artifacts_service

_TERMINAL = frozenset({"completed", "failed", "cancelled"})


_SUPPLY_CHAIN_ADAPTERS = frozenset({"supply-chain-static", "trivy", "checkov", "semgrep"})
#: Binary file tools in the supply-chain set; they run under the sandbox.
_BINARY_SCAN_ADAPTERS = _SUPPLY_CHAIN_ADAPTERS - {"supply-chain-static"}


class WorkerBusy(RuntimeError):
    """Another scan already holds the single-scan worker lock."""


@contextmanager
def _single_scan_lock() -> Iterator[None]:
    """Hold an exclusive flock so this host runs one scan at a time.

    The lock file lives beside the artifacts (``.worker.lock``). A second
    worker process that cannot take the lock raises ``WorkerBusy`` and
    leaves its scan queued; a scan run through ``run_scan`` directly
    (single call) still takes the lock for its duration.
    """
    root = Path(load_settings().artifacts_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / ".worker.lock"
    handle = lock_path.open("a+")
    try:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in {errno.EAGAIN, errno.EACCES}:
                raise WorkerBusy("another scan is already running on this worker") from exc
            raise
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    finally:
        handle.close()


def _load(
    session: Session, *, tenant_id: str, scan_id: str
) -> tuple[Scan, ScanPlan, Scope, Target]:
    scan = session.scalar(select(Scan).where(Scan.id == scan_id, Scan.tenant_id == tenant_id))
    if scan is None:
        raise NotFound("scan not found")
    plan = approvals.get_plan(session, tenant_id=tenant_id, plan_id=scan.plan_id)
    scope = scopes.get_scope(session, tenant_id=tenant_id, scope_id=plan.scope_id)
    target = targets.get_target(session, tenant_id=tenant_id, target_id=plan.target_id)
    return scan, plan, scope, target


def _job(session: Session, scan: Scan, plan: ScanPlan, scope: Scope) -> JobSpec:
    auth_profile_record = None
    auth_profile = None
    auth_secret = None
    if plan.auth_profile_id:
        auth_profile_record = inventory.get_auth_profile(
            session, tenant_id=scan.tenant_id, profile_id=plan.auth_profile_id
        )
        auth_profile = auth_profile_record.name
        # Resolve the reference on the worker at run time. A failure raises
        # SecretResolutionError, which the scan loop records as a failed run;
        # it never continues unauthenticated. The value is never logged.
        from sentriqon_api.security.secrets import resolve_secret  # noqa: PLC0415 - lazy: worker-only import

        resolved = resolve_secret(
            auth_profile_record.secret_ref, header_name=auth_profile_record.header_name
        )
        auth_secret = (resolved.header_name, resolved.name, resolved.value)
    return JobSpec(
        scan_id=scan.id,
        tenant_id=scan.tenant_id,
        target_id=plan.target_id,
        profile=plan.profile,
        environment=plan.environment,
        hosts=tuple(scope.hosts),
        url_prefixes=tuple(scope.url_prefixes),
        ports=tuple(int(p) for p in scope.ports),
        allowed_test_categories=tuple(scope.allowed_test_categories),
        max_requests_per_second=scope.max_requests_per_second,
        max_concurrency=scope.max_concurrency,
        max_duration_seconds=scope.max_duration_seconds,
        inventory=tuple(
            inventory.operations_for_target(
                session, tenant_id=scan.tenant_id, target_id=plan.target_id
            )
        ),
        ws_contract=inventory.ws_contract_for_target(
            session, tenant_id=scan.tenant_id, target_id=plan.target_id
        ),
        auth_profile=auth_profile,
        exclusions=tuple(str(item) for item in (scope.exclusions or [])),
        allow_private=bool(scope.allow_private),
        auth_secret=auth_secret,
        artifacts=tuple(
            ArtifactRef(
                id=item.id,
                kind=item.kind,
                filename=item.filename,
                sha256=item.sha256,
                size_bytes=item.size_bytes,
                media_type=item.media_type,
                path=str(_artifact_path(item)),
            )
            for item in _plan_artifacts(session, scan.tenant_id, plan)
        ),
    )


def _plan_artifacts(session: Session, tenant_id: str, plan: ScanPlan) -> list[Artifact]:
    resolved: list[Artifact] = []
    for artifact_id in plan.artifact_ids or []:
        resolved.append(
            artifacts_service.get_artifact(session, tenant_id=tenant_id, artifact_id=artifact_id)
        )
    return resolved


def _artifact_path(artifact: Artifact) -> Path:
    return (Path(load_settings().artifacts_dir).resolve() / artifact.storage_path).resolve()


_MOBILE_KINDS = frozenset({"apk", "ipa"})
_DESKTOP_KINDS = frozenset({"exe", "dll", "msi", "msix", "appx", "dmg", "pkg", "macho", "macapp"})
_SUPPLY_CHAIN_KINDS = frozenset({"source", "sbom", "image"})
_INTELLIGENCE_KINDS = frozenset({"threat-feed"})
_INTELLIGENCE_ADAPTERS = frozenset({"threat-intel-static"})


def _needs_artifacts(plan: ScanPlan) -> bool:
    """True when the plan asks for static artifact analysis.

    An artifact scan without an artifact has nothing to analyse, so the worker
    refuses it exactly like a lapsed approval (§5.4, §5.5, §5.6, §5.7).
    """
    return (
        plan.profile == "artifact_static"
        or "mobile-static" in (plan.adapter_ids or [])
        or "desktop-static" in (plan.adapter_ids or [])
        or bool(_SUPPLY_CHAIN_ADAPTERS & set(plan.adapter_ids or []))
        or bool(_INTELLIGENCE_ADAPTERS & set(plan.adapter_ids or []))
    )


def _revalidate(
    session: Session,
    *,
    tenant_id: str,
    scan: Scan,
    plan: ScanPlan,
    scope: Scope,
) -> list[str]:
    """Re-check the gate immediately before execution (spec §8, §9.2).

    Approval and scope can lapse between queueing and a worker picking the job
    up, so the worker re-derives the decision instead of trusting the queue.
    """
    problems: list[str] = []
    now = utcnow()
    if plan.status != "approved":
        problems.append("plan_not_approved")
    if not scopes.scope_is_active(scope, now):
        problems.append("scope_inactive")
    approval = approvals.get_approval(session, tenant_id=tenant_id, approval_id=scan.approval_id)
    if not approvals.approval_is_valid(approval, plan_id=plan.id, scope_id=plan.scope_id, now=now):
        problems.append("approval_invalid")
    if scopes.active_authorization(session, tenant_id=tenant_id, target_id=plan.target_id) is None:
        problems.append("authorization_missing")
    target = targets.get_target(session, tenant_id=tenant_id, target_id=plan.target_id)
    if target.verification_status != "verified":
        problems.append("target_not_verified")
    if plan.profile == "authenticated" and not plan.auth_profile_id:
        problems.append("auth_profile_missing")
    if _needs_artifacts(plan) and not plan.artifact_ids:
        problems.append("artifact_missing")
    if _BINARY_SCAN_ADAPTERS & set(plan.adapter_ids or []) and (
        int(scope.max_duration_seconds) > MAX_RUN_SECONDS
    ):
        problems.append("duration_exceeds_worker_limit")
    if plan.profile == "availability_controlled":
        # §5.12/§8.4: load needs its own written approval and a hard budget.
        # The scope row already carries rate, concurrency and duration, but
        # validate it again here in case it was edited after queueing.
        from sentriqon_api.scanning.network import LoadBudget, budget_problems  # noqa: PLC0415 import cycle guard

        budget = LoadBudget(
            max_requests_per_second=int(scope.max_requests_per_second),
            max_concurrency=int(scope.max_concurrency),
            max_duration_seconds=int(scope.max_duration_seconds),
            max_total_requests=int(scope.max_requests_per_second) * int(scope.max_duration_seconds),
            max_data_transfer_bytes=int(scope.max_requests_per_second)
            * int(scope.max_duration_seconds)
            * 8192,
        )
        problems.extend(budget_problems(budget))
    return problems


def run_scan(
    session: Session,
    *,
    tenant_id: str,
    scan_id: str,
    adapter_ids: list[str] | None = None,
    actor: str = "worker",
    guard: EgressGuard | None = None,
) -> Scan:
    """Execute a queued scan. Returns the updated scan.

    ``guard`` may be injected by tests to supply a deterministic resolver; in
    production it is always derived from the scope.

    One scan runs at a time on this host: the body holds the worker lock
    (``WorkerBusy`` when another worker already holds it, scan stays queued).
    """
    with _single_scan_lock():
        return _run_scan_locked(
            session,
            tenant_id=tenant_id,
            scan_id=scan_id,
            adapter_ids=adapter_ids,
            actor=actor,
            guard=guard,
        )


def _run_scan_locked(
    session: Session,
    *,
    tenant_id: str,
    scan_id: str,
    adapter_ids: list[str] | None = None,
    actor: str = "worker",
    guard: EgressGuard | None = None,
) -> Scan:
    # Bind the scan's tenant for PostgreSQL RLS (ADR-0021) before the first
    # read; the service-layer tenant filter stays authoritative underneath.
    set_tenant(session, tenant_id)
    scan, plan, scope, target = _load(session, tenant_id=tenant_id, scan_id=scan_id)
    if scan.status in _TERMINAL or scan.status == "running":
        return scan

    violations = _revalidate(session, tenant_id=tenant_id, scan=scan, plan=plan, scope=scope)
    if violations:
        scan.status = "cancelled"
        scan.finished_at = utcnow()
        scan.error = "authorization revalidation failed: " + ", ".join(violations)
        audit.record(
            session,
            tenant_id=tenant_id,
            actor=actor,
            action="scan.refused",
            object_type="scan",
            object_id=scan.id,
            detail={"violations": violations},
        )
        session.flush()
        return scan

    scan.status = "running"
    scan.started_at = utcnow()
    session.flush()
    try:
        job = _job(session, scan, plan, scope)
    except Exception as exc:  # noqa: BLE001 - a failed job build must end the scan, not strand it queued
        # Secret resolution also lands here: a bad reference fails the run,
        # it never continues unauthenticated.
        scan.status = "failed"
        scan.finished_at = utcnow()
        scan.error = f"job setup failed: {type(exc).__name__}: {exc}"[:2000]
        audit.record(
            session,
            tenant_id=tenant_id,
            actor=actor,
            action="scan.refused",
            object_type="scan",
            object_id=scan.id,
            detail={"reason": "job_setup_failed", "error": type(exc).__name__},
        )
        session.flush()
        return scan
    egress = guard or EgressGuard.from_scope(scope)

    if adapter_ids is not None:
        selected = tuple(adapter_ids)
    elif plan.adapter_ids:
        selected = tuple(plan.adapter_ids)
    elif _needs_artifacts(plan):
        kinds = {artifact.kind for artifact in job.artifacts}
        if kinds & _INTELLIGENCE_KINDS:
            selected = DEFAULT_INTELLIGENCE_ADAPTERS
        elif kinds & _SUPPLY_CHAIN_KINDS:
            selected = DEFAULT_SUPPLY_CHAIN_ADAPTERS
        elif kinds & _DESKTOP_KINDS and not kinds & _MOBILE_KINDS:
            selected = DEFAULT_DESKTOP_ADAPTERS
        elif kinds & _MOBILE_KINDS and not kinds & _DESKTOP_KINDS:
            selected = DEFAULT_MOBILE_ADAPTERS
        elif kinds & _MOBILE_KINDS and kinds & _DESKTOP_KINDS:
            selected = DEFAULT_MOBILE_ADAPTERS + DEFAULT_DESKTOP_ADAPTERS
        else:
            selected = DEFAULT_MOBILE_ADAPTERS
    elif target.kind == "ai":
        selected = DEFAULT_INTELLIGENCE_ADAPTERS
    elif target.kind in {"cloud", "source"}:
        selected = DEFAULT_SUPPLY_CHAIN_ADAPTERS
    elif plan.profile == "availability_controlled":
        selected = DEFAULT_AVAILABILITY_ADAPTERS
    elif plan.profile in {"passive", "safe_active", "authenticated"} and (
        job.inventory or job.ws_contract is not None
    ):
        selected = DEFAULT_API_ADAPTERS
    elif target.kind == "network":
        selected = DEFAULT_NETWORK_ADAPTERS
    else:
        selected = DEFAULT_WEB_ADAPTERS

    completed = 0
    for plugin_id in selected:
        tool_run = ToolRun(
            tenant_id=tenant_id,
            scan_id=scan.id,
            plugin_id=plugin_id,
            plugin_version="unknown",
            status="running",
            started_at=utcnow(),
        )
        session.add(tool_run)
        session.flush()

        try:
            adapter = get_adapter(plugin_id)
            if plugin_id == "availability" and load_settings().availability_http_transport:
                from sentriqon_api.scanning.adapters.availability import AvailabilityAdapter  # noqa: PLC0415
                from sentriqon_api.scanning.availability_http import (  # noqa: PLC0415
                    HttpAvailabilityTransport,
                )

                adapter = AvailabilityAdapter(transport=HttpAvailabilityTransport(egress))
            if plugin_id == "threat-intel-static":
                adapter.inject_session(session)  # type: ignore[attr-defined]
            tool_run.plugin_version = adapter.version
            adapter.validate_config(job)
            raw_findings = adapter.execute(job, egress)
        except Exception as exc:  # noqa: BLE001 - any adapter failure is isolated
            tool_run.status = "failed"
            tool_run.error = f"{type(exc).__name__}: {exc}"[:2000]
            tool_run.finished_at = utcnow()
            continue

        count = 0
        provenance: dict[str, object] = {
            "plugin_id": plugin_id,
            "plugin_version": adapter.version,
            "ruleset_version": tool_run.ruleset_version,
            "scan_id": scan.id,
            "target_id": target.id,
        }
        now = utcnow()
        for raw in raw_findings:
            normalized = normalize(raw, provenance=provenance, guard=egress)
            existing = session.scalar(
                select(Finding).where(
                    Finding.tenant_id == tenant_id,
                    Finding.scan_id == scan.id,
                    Finding.fingerprint == normalized.fingerprint,
                )
            )
            if existing is not None:
                existing.last_seen = now
                continue
            finding = Finding(
                tenant_id=tenant_id,
                scan_id=scan.id,
                target_id=target.id,
                fingerprint=normalized.fingerprint,
                title=normalized.title,
                category=normalized.category,
                severity=normalized.severity,
                confidence=normalized.confidence,
                affected_location=normalized.affected_location,
                description=normalized.description,
                cwe_ids=normalized.cwe_ids,
                standard_refs=normalized.standard_refs,
                tool_provenance=provenance,
                first_seen=now,
                last_seen=now,
            )
            session.add(finding)
            session.flush()
            session.add(
                FindingEvidence(
                    tenant_id=tenant_id,
                    finding_id=finding.id,
                    excerpt=normalized.excerpt,
                    sha256=normalized.evidence_sha256,
                )
            )
            count += 1

        tool_run.status = "completed"
        tool_run.finding_count = count
        tool_run.finished_at = utcnow()
        completed += 1

    scan.status = "completed" if completed else "failed"
    scan.finished_at = utcnow()
    if completed == 0 and not selected:
        scan.error = "no adapters selected"
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="scan.complete",
        object_type="scan",
        object_id=scan.id,
        detail={"status": scan.status, "adapters": list(selected)},
    )
    session.flush()
    return scan


def run_queued(session: Session, *, limit: int = 10, actor: str = "worker") -> list[Scan]:
    """Process up to ``limit`` queued scans across tenants, one at a time.

    Stops at the first ``WorkerBusy``: the other worker keeps its scan and
    the rest stay queued for the next drain.
    """
    processed: list[Scan] = []
    if session.get_bind().dialect.name == "postgresql":
        # PostgreSQL RLS hides rows with no tenant bound. The SECURITY
        # DEFINER helper returns only queued (tenant_id, scan_id) pairs;
        # run_scan binds each scan's tenant before loading it.
        queued_pairs = session.execute(
            text("SELECT tenant_id, scan_id FROM sentriqon_queued_scans(:limit)"),
            {"limit": limit},
        ).all()
        for tenant_id, scan_id in queued_pairs:
            try:
                processed.append(
                    run_scan(
                        session,
                        tenant_id=str(tenant_id),
                        scan_id=str(scan_id),
                        actor=actor,
                    )
                )
            except WorkerBusy:
                break
        return processed
    queued = list(
        session.scalars(
            select(Scan).where(Scan.status == "queued").order_by(Scan.created_at).limit(limit)
        )
    )
    for scan in queued:
        try:
            processed.append(
                run_scan(session, tenant_id=scan.tenant_id, scan_id=scan.id, actor=actor)
            )
        except WorkerBusy:
            break
    return processed
