# ADR-0009: Offline supply-chain analysis and bounded cloud posture review

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 7 (Cloud & Supply Chain)
- **Spec refs:** §5.9, §5.10, §8.2, §9.3, §22

## Context

Phase 7 covers cloud, container, Kubernetes, IaC, source-code, dependency,
secret, and SBOM review. The spec names Trivy, Syft, Grype, Checkov, Prowler,
Kubescape, kube-bench, Semgrep, CodeQL, and Gitleaks. No such binary is
installed here. A live cloud review would also need a secret reference, a
worker-side resolver, and a read-only role assumption, none of which exists
yet. Cloning a repository or pulling an image would widen scope beyond the
approved artifact. The safe slice is the Phase 4–6 pattern: accept bounded
uploads, hash them, parse them offline in a worker, and treat external tool
reports as untrusted parser input when a tool is later installed.

## Decision

1. **New artifact kinds are detected from bytes and structure.**
   `source` is a declared ZIP or tar source archive, `sbom` is a CycloneDX
   or SPDX JSON document, and `image` is a tar with a manifest plus config
   or layers. A declared `source` kind must match a ZIP/tar shape. Other
   names still refuse at intake. Storage stays outside the database under
   the tenant directory, and the API exposes metadata only.
2. **`supply-chain-static` is the in-process default.** It re-verifies the
   SHA-256 hash before reading, reads members in memory under size and
   count caps, and never extracts to disk, follows links, executes code,
   installs packages, builds an image, or contacts a network service. It
   reports source secret shapes, unsafe code patterns, CI workflow token
   permissions, Dockerfile `latest`/root/remote-`ADD` risks, simple IaC
   public-storage/open-CIDR/wildcard-action declarations, SBOM component,
   package URL, and license gaps, and image config/manifest facts.
3. **Source archives are read through a dedicated safe reader.**
   `scanning/artifacts/source_archive.py` accepts ZIP and tar regular files
   only. It refuses unsafe paths, links, oversized members, and oversized
   archives. Text is decoded as UTF-8 with a cap. Binary members are
   skipped for text rules.
4. **External tools degrade like ZAP, Nmap, and k6.** `trivy`, `checkov`,
   and `semgrep` adapters validate that an artifact exists, build a fixed
   argv list with `shell=False`, and raise `AdapterUnavailable` when the
   binary is absent. The worker records a failed `ToolRun` instead of
   crashing. Their parsers are tested with synthetic JSON only. No binary
   was installed or run here.
5. **Cloud access stays out of this phase.** There is no cloud connector,
   credential resolver, role assumption, AWS/Azure/GCP API call, Kubernetes
   API call, repository clone, registry pull, image build, or IaC apply.
   `AuthProfile.secret_ref` remains a reference only. A later read-only
   connector phase must add the resolver, permission boundary, audit trail,
   and worker revalidation before any live posture check.

## Consequences and known gaps

- No live Trivy, Checkov, Semgrep, Syft, Grype, Prowler, Kubescape,
  kube-bench, CodeQL, or Gitleaks scan ran here. Health reports their
  absence and parsers were tested with synthetic reports only.
- No CVE matching ran. SBOM findings state missing package URLs or licenses
  in the supplied document. They do not claim a component is vulnerable or
  safe.
- No cloud account posture was read. §5.9 live checks such as IAM privilege,
  public storage exposure, Kubernetes RBAC/admission/pod security, and
  network policy posture still need a read-only connector design.
- Secret and code findings are medium-confidence heuristics. They require
  human review and rotation checks. The adapters never store a matched
  secret value.
- Container image review reads config and manifest names only. It does not
  unpack layers, inspect packages inside layers, or run the image.
