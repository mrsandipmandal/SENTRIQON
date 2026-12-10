"""Offline source, SBOM, and container-image metadata adapter (spec §5.9, §5.10).

Runs only in a worker, only on stored bytes, and never executes an uploaded
program, build script, Dockerfile step, or package installation. It reads a
source archive, an SBOM document, or a container image tar in memory under
explicit size caps, reports only what the files state, and checks the job
scope before it trusts anything.

This adapter covers the bounded Phase 7 slice. It does not clone a remote
repository, pull an image, contact a cloud account, or run Semgrep, CodeQL,
Gitleaks, Trivy, Syft, Grype, Checkov, Prowler, Kubescape, or kube-bench.
Those tools are reported through ``health()`` and can return parsed reports
in a later bounded runner phase.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import tarfile
from pathlib import Path

from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.artifacts.source_archive import (
    SourceMember,
    member_text,
    read_source_archive,
)
from sentriqon_api.scanning.cloud import CloudValidationError, parse_sbom
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    ArtifactRef,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard

SUPPORTED_KINDS = frozenset({"source", "sbom", "image"})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    (
        "begin_private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "critical",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b"),
        "high",
    ),
    (
        "generic_api_key",
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
        "high",
    ),
    (
        "hardcoded_password",
        re.compile(r"(?i)\bpassword\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
        "high",
    ),
)

_DANGEROUS_PATTERNS: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    (
        "unsafe_deserialization",
        re.compile(r"\b(?:pickle\.loads?|yaml\.load\s*\([^)]*\)|Marshal\.load|unserialize\s*\()"),
        "high",
        "CWE-502",
    ),
    (
        "sql_string_concatenation",
        re.compile(
            r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,120}(?:\+|\$\{|%s|format\s*\()"
        ),
        "high",
        "CWE-89",
    ),
    (
        "unsafe_shell_execution",
        re.compile(r"\b(?:os\.system|subprocess\.call|subprocess\.run|exec\s*\(|eval\s*\()"),
        "medium",
        "CWE-78",
    ),
    (
        "weak_random",
        re.compile(r"\b(?:random\.random|Math\.random|rand\s*\(\s*\))"),
        "medium",
        "CWE-338",
    ),
)

_WORKFLOW_PERMISSION_RE = re.compile(r"(?m)^\s*permissions\s*:\s*write-all\s*$")
_WORKFLOW_PRIVILEGED_RE = re.compile(
    r"(?m)^\s*(?:id-token|contents|packages|security-events)\s*:\s*write\s*$"
)


class SupplyChainStaticAdapter(ScannerAdapter):
    plugin_id = "supply-chain-static"
    name = "Sentriqon supply-chain static analysis"
    version = "1.0.0"
    asset_types = ("source", "cloud")
    capabilities = (
        "source_archive_inventory",
        "secret_pattern_scan",
        "dangerous_pattern_scan",
        "ci_workflow_permissions",
        "dockerfile_review",
        "sbom_inventory",
        "container_image_config",
        "iac_template_review",
    )
    limitations = (
        "Static and offline only. No code, build script, Dockerfile step, or package was executed.",
        "No repository clone, image pull, or cloud API call in this phase. "
        "No Semgrep, CodeQL, Gitleaks, Trivy, Syft, Grype, Checkov, Prowler, "
        "Kubescape, or kube-bench run in this phase.",
        "Secret and code patterns are heuristics. Findings need review. "
        "They are not proof of exploitation.",
        "SBOM license and component facts come from the supplied document. "
        "CVE matching is not done.",
        "Container image review reads config and layer names only. "
        "It does not unpack or run layers.",
    )

    def health(self) -> AdapterHealth:
        names = ("semgrep", "gitleaks", "trivy", "syft", "grype", "checkov", "prowler", "kubescape")
        found = [name for name in names if shutil.which(name)]
        detail = (
            "in-process static parser;"
            f" external={'found: ' + ', '.join(found) if found else 'none installed'}"
        )
        return AdapterHealth(self.plugin_id, True, self.version, detail)

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("supply-chain-static requires at least one uploaded artifact")
        for artifact in job.artifacts:
            if artifact.kind not in SUPPORTED_KINDS:
                raise ValueError(f"unsupported artifact kind: {artifact.kind}")

    def prepare_job(self, job: JobSpec) -> dict[str, object]:
        return {
            "artifacts": [
                {"id": item.id, "kind": item.kind, "sha256": item.sha256} for item in job.artifacts
            ],
            "hosts": list(job.hosts),
            "url_prefixes": list(job.url_prefixes),
        }

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard  # offline only; no network access
        findings: list[RawFinding] = []
        for artifact in job.artifacts:
            findings.extend(self._analyse(artifact))
        return findings

    def _read(self, artifact: ArtifactRef) -> bytes | list[RawFinding]:
        location = f"artifact:{artifact.id}#{artifact.kind}"
        try:
            data = Path(artifact.path).read_bytes()
        except OSError:
            return [
                RawFinding(
                    title="Uploaded artifact could not be read",
                    category="artifact_unavailable",
                    severity="info",
                    confidence="high",
                    affected_location=location,
                    description=(
                        "The stored bytes are gone or unreadable. This artifact was not analysed."
                    ),
                    evidence=f"artifact id {artifact.id}",
                )
            ]
        digest = hashlib.sha256(data).hexdigest()
        if digest != artifact.sha256:
            return [
                RawFinding(
                    title="Artifact content does not match its recorded hash",
                    category="artifact_tampered",
                    severity="high",
                    confidence="high",
                    affected_location=location,
                    description=(
                        "The stored bytes hash differently from the digest recorded at intake. "
                        "The analysis was aborted; investigate storage integrity."
                    ),
                    cwe_ids=["CWE-345"],
                    evidence=f"expected {artifact.sha256}, observed {digest}",
                )
            ]
        return data

    def _summary(self, artifact: ArtifactRef, label: str) -> RawFinding:
        return RawFinding(
            title=f"{artifact.kind.upper()} artifact analysed statically",
            category="supply_chain_inventory",
            severity="info",
            confidence="high",
            affected_location=f"artifact:{artifact.id}",
            description=(
                f"Parsed {artifact.filename} ({artifact.size_bytes} bytes) as {artifact.kind}. "
                f"{label} Findings describe declared file content only."
            ),
            standard_refs=["ISO27001-A.8.19"],
            evidence=f"sha256 {artifact.sha256}",
        )

    def _analyse(self, artifact: ArtifactRef) -> list[RawFinding]:
        location = f"artifact:{artifact.id}#{artifact.kind}"
        data = self._read(artifact)
        if isinstance(data, list):
            return data
        try:
            if artifact.kind == "sbom":
                return self._analyse_sbom(artifact, data)
            if artifact.kind == "image":
                return self._analyse_image(artifact, data)
            return self._analyse_source(artifact, data)
        except (ArtifactError, CloudValidationError) as exc:
            code = getattr(exc, "code", "parse_error")
            return [
                RawFinding(
                    title="Artifact could not be parsed",
                    category="supply_chain_parse_error",
                    severity="info",
                    confidence="high",
                    affected_location=location,
                    description=(
                        f"The package failed safety or format validation ({code}). "
                        "No conclusion is drawn about this artifact."
                    ),
                    evidence=f"{code}: {exc}",
                )
            ]

    def _analyse_sbom(self, artifact: ArtifactRef, data: bytes) -> list[RawFinding]:
        document = parse_sbom(data)
        findings = [
            self._summary(
                artifact,
                f"Format {document.format.upper()}; {len(document.components)} components.",
            )
        ]
        with_purl = sum(1 for item in document.components if item.purl)
        no_purl = [item.name for item in document.components if not item.purl]
        if no_purl:
            findings.append(
                RawFinding(
                    title="SBOM components without a package URL",
                    category="sbom_missing_purl",
                    severity="low",
                    confidence="high",
                    affected_location=f"artifact:{artifact.id}#sbom",
                    description=(
                        f"{with_purl} of {len(document.components)} components "
                        "carry a package URL. Without one, matching is less reliable."
                    ),
                    evidence=", ".join(no_purl[:10]),
                    raw={"total": len(document.components), "with_purl": with_purl},
                )
            )
        no_license = [item.name for item in document.components if not item.licenses]
        if no_license:
            findings.append(
                RawFinding(
                    title="SBOM components without a license",
                    category="sbom_missing_license",
                    severity="low",
                    confidence="high",
                    affected_location=f"artifact:{artifact.id}#sbom",
                    description=(
                        "These components declare no license in the supplied SBOM. "
                        "Confirm the license before reuse or distribution."
                    ),
                    evidence=", ".join(no_license[:10]),
                )
            )
        return findings

    def _analyse_image(self, artifact: ArtifactRef, data: bytes) -> list[RawFinding]:
        findings = list(self._image_findings(artifact, data))
        config_count = sum(1 for item in findings if item.category == "image_config_present")
        label = f"Container image tar read in memory; config entries={config_count}."
        return [*findings, self._summary(artifact, label)]

    def _image_findings(self, artifact: ArtifactRef, data: bytes) -> list[RawFinding]:
        location = f"artifact:{artifact.id}#image"
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        except tarfile.TarError as exc:
            raise ArtifactError("malformed_image", "image artifact is not a readable tar") from exc
        findings: list[RawFinding] = []
        with archive:
            members = [member for member in archive.getmembers() if member.isfile()]
            for member in members:
                if member.name.endswith(".json") and (
                    "config" in member.name or member.name.count("/") == 0
                ):
                    handle = archive.extractfile(member)
                    if handle is None:
                        continue
                    with handle:
                        raw = handle.read(2 * 1024 * 1024)
                    try:
                        config = json.loads(raw.decode("utf-8", errors="replace"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if not isinstance(config, dict):
                        continue
                    findings.append(
                        RawFinding(
                            title="Container image config present",
                            category="image_config_present",
                            severity="info",
                            confidence="high",
                            affected_location=f"{location}#{member.name}",
                            description=(
                                "The image tar contains a readable config document. "
                                "Only declared config was read; no layer was unpacked or run."
                            ),
                            evidence=member.name,
                            raw={"keys": sorted(str(key) for key in config)[:20]},
                        )
                    )
                    user = (
                        config.get("config", {}).get("User")
                        if isinstance(config.get("config"), dict)
                        else None
                    )
                    if not user:
                        findings.append(
                            RawFinding(
                                title="Container image does not declare a non-root user",
                                category="image_root_user",
                                severity="medium",
                                confidence="medium",
                                affected_location=f"{location}#{member.name}",
                                description=(
                                    "No User value was declared in the image config. "
                                    "Confirm the runtime user is not root."
                                ),
                                cwe_ids=["CWE-269"],
                                evidence=member.name,
                            )
                        )
                if member.name.endswith("manifest.json"):
                    findings.append(
                        RawFinding(
                            title="Container image manifest present",
                            category="image_manifest_present",
                            severity="info",
                            confidence="high",
                            affected_location=f"{location}#{member.name}",
                            description="The image tar contains a Docker/OCI manifest entry.",
                            evidence=member.name,
                        )
                    )
        return findings

    def _analyse_source(self, artifact: ArtifactRef, data: bytes) -> list[RawFinding]:
        members = read_source_archive(data)
        findings: list[RawFinding] = []
        text_count = 0
        for member in members:
            text = member_text(member)
            if text is None:
                continue
            text_count += 1
            findings.extend(self._source_findings(artifact, member, text))
        label = (
            f"Source archive read in memory; {len(members)} files, {text_count} text files scanned."
        )
        return [*findings, self._summary(artifact, label)]

    def _source_findings(
        self, artifact: ArtifactRef, member: SourceMember, text: str
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        location = f"artifact:{artifact.id}#{member.name}"
        for label, pattern, severity in _SECRET_PATTERNS:
            for _match in pattern.finditer(text):
                findings.append(
                    RawFinding(
                        title=f"Possible secret in source: {label}",
                        category="source_secret_pattern",
                        severity=severity,
                        confidence="medium",
                        affected_location=location,
                        description=(
                            "A value matching a known secret shape was found. "
                            "Review and rotate it if real. The value is not stored."
                        ),
                        cwe_ids=["CWE-798"],
                        standard_refs=["ISO27001-A.8.19"],
                        evidence=f"{member.name}: pattern {label}",
                        raw={"rule": label},
                    )
                )
                break
        for rule, pattern, severity, cwe in _DANGEROUS_PATTERNS:
            if pattern.search(text):
                findings.append(
                    RawFinding(
                        title=f"Possible unsafe code pattern: {rule}",
                        category="source_code_pattern",
                        severity=severity,
                        confidence="medium",
                        affected_location=location,
                        description=(
                            "A static pattern associated with unsafe code was found. "
                            "Confirm the surrounding code and data flow "
                            "before treating it as a defect."
                        ),
                        cwe_ids=[cwe],
                        standard_refs=["ISO27001-A.8.28"],
                        evidence=f"{member.name}: pattern {rule}",
                        raw={"rule": rule},
                    )
                )
        if ".github/workflows/" in member.name and member.name.endswith((".yml", ".yaml")):
            if _WORKFLOW_PERMISSION_RE.search(text):
                findings.append(
                    RawFinding(
                        title="CI workflow grants write-all permissions",
                        category="ci_workflow_permissions",
                        severity="high",
                        confidence="high",
                        affected_location=location,
                        description=(
                            "The workflow declares permissions: write-all. "
                            "Scope tokens to jobs that need them."
                        ),
                        cwe_ids=["CWE-732"],
                        evidence=f"{member.name}: permissions write-all",
                    )
                )
            if _WORKFLOW_PRIVILEGED_RE.search(text):
                findings.append(
                    RawFinding(
                        title="CI workflow grants a privileged token permission",
                        category="ci_workflow_privileged_permission",
                        severity="medium",
                        confidence="medium",
                        affected_location=location,
                        description=(
                            "A workflow job receives a write permission. Confirm each job needs it."
                        ),
                        cwe_ids=["CWE-732"],
                        evidence=f"{member.name}: privileged write permission",
                    )
                )
        if member.name.endswith("Dockerfile") or "/Dockerfile" in member.name:
            findings.extend(self._dockerfile_findings(location, text))
        if member.name.endswith((".tf", ".yaml", ".yml", ".json")) and _looks_like_iac(
            member.name, text
        ):
            findings.extend(self._iac_findings(location, text))
        return findings

    def _dockerfile_findings(self, location: str, text: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if any(line.upper().startswith("FROM ") and ":latest" in line for line in lines):
            findings.append(
                RawFinding(
                    title="Dockerfile uses an unpinned latest base image",
                    category="dockerfile_unpinned_image",
                    severity="medium",
                    confidence="high",
                    affected_location=location,
                    description=(
                        "Pin the base image by digest or exact version. "
                        "This makes builds repeatable."
                    ),
                    cwe_ids=["CWE-1104"],
                    evidence="FROM with :latest",
                )
            )
        if not any(line.upper().startswith("USER ") for line in lines):
            findings.append(
                RawFinding(
                    title="Dockerfile does not declare a runtime user",
                    category="dockerfile_root_user",
                    severity="medium",
                    confidence="medium",
                    affected_location=location,
                    description=(
                        "No USER instruction was found. Confirm the container does not run as root."
                    ),
                    cwe_ids=["CWE-269"],
                    evidence="no USER instruction",
                )
            )
        if any(line.upper().startswith("ADD ") and "http" in line.lower() for line in lines):
            findings.append(
                RawFinding(
                    title="Dockerfile downloads content with ADD",
                    category="dockerfile_remote_add",
                    severity="medium",
                    confidence="medium",
                    affected_location=location,
                    description="ADD from a remote URL can fetch unreviewed content. "
                    "Prefer pinned COPY and checksum checks.",
                    cwe_ids=["CWE-494"],
                    evidence="ADD with http URL",
                )
            )
        return findings

    def _iac_findings(self, location: str, text: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        lowered = text.lower()
        if '"publicread"' in lowered or "public-read" in lowered or 'acl = "public' in lowered:
            findings.append(
                RawFinding(
                    title="Infrastructure template declares public storage access",
                    category="iac_public_storage",
                    severity="high",
                    confidence="medium",
                    affected_location=location,
                    description="The template mentions public-read storage access. "
                    "Confirm the bucket or object should not be public.",
                    cwe_ids=["CWE-732"],
                    evidence="public storage access",
                )
            )
        if "0.0.0.0/0" in text or "::/0" in text:
            findings.append(
                RawFinding(
                    title="Infrastructure template opens a range to the whole Internet",
                    category="iac_open_cidr",
                    severity="high",
                    confidence="medium",
                    affected_location=location,
                    description="The template contains 0.0.0.0/0 or ::/0. "
                    "Confirm the rule is intended and narrow.",
                    cwe_ids=["CWE-200"],
                    evidence="open CIDR",
                )
            )
        if '"action": "*"' in lowered or '"action":"*"' in lowered or 'actions = ["*"]' in lowered:
            findings.append(
                RawFinding(
                    title="Infrastructure template grants a wildcard action",
                    category="iac_wildcard_action",
                    severity="high",
                    confidence="medium",
                    affected_location=location,
                    description="The template grants every action. Replace it with least actions.",
                    cwe_ids=["CWE-732"],
                    evidence="wildcard action",
                )
            )
        return findings


def _looks_like_iac(name: str, text: str) -> bool:
    if name.endswith(".tf"):
        return True
    if name.endswith((".yaml", ".yml")):
        return any(marker in text for marker in ("apiVersion:", "kind:", "resources:"))
    if name.endswith(".json"):
        return any(
            marker in text for marker in ("AWSTemplateFormatVersion", "resources", "Resource")
        )
    return False
