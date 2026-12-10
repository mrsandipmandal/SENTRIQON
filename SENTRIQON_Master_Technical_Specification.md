# SENTRIQON
## Master Technical Specification

**Product:** Sentriqon — Universal Security Intelligence & Testing Platform  
**Tagline:** One Platform. Every Attack Surface. Verified Security.  
**Document:** Master Technical Specification (MTS)  
**Version:** 1.0 (Proposed baseline)  
**Status:** Architecture proposal — implementation not started  
**Prepared:** 10 December 2026  
**Primary repository slug:** `sentriqon`  
**Proposed owner path:** `github.com/mrsandipmandal/sentriqon`  
**Proposed primary domain:** `sentriqon.com`  

> **Naming and availability notice:** “Sentriqon” is a proposed product name, not a confirmed trademark clearance. A public GitHub API lookup for `mrsandipmandal/sentriqon` returned HTTP 404 at the time of preparation, which only indicates that the repository was not found through that lookup; it does not reserve the name. Domain availability for `sentriqon.com`, `sentriqon.dev`, and `sentriqon.io` was not authoritatively verified. Check GitHub and a domain registrar/RDAP service immediately before registration, and complete trademark review before commercial launch.

---

## 1. Executive Summary

Sentriqon is a modular, AI-assisted security assessment platform controlled through a Model Context Protocol (MCP) server and a web dashboard. It coordinates approved security tools against explicitly authorized targets and application artifacts. It normalizes scanner output into evidence-backed findings, explains technical and business impact, proposes remediation, and runs safe retests after a fix.

Sentriqon is intended for cybersecurity service providers, internal AppSec/DevSecOps teams, product security teams, and authorized penetration testers. It supports both cloud-managed assessments and customer-controlled local assessments through an outbound-connected Local Agent.

### 1.1 Product promise

A customer can register an authorized target, define the permitted scope, select an assessment profile, run the suitable engines, review verified findings, approve remediation, and receive an auditable report from one platform.

### 1.2 Supported attack surfaces

1. Web applications and browser-based applications.
2. REST, GraphQL, SOAP, gRPC and other documented APIs.
3. WebSocket and real-time application protocols.
4. Android packages and source projects: APK, AAB, DEX, native libraries and supported hybrid bundles.
5. iOS packages and source projects: IPA, frameworks and supported app builds.
6. Windows desktop packages and binaries: EXE, DLL, MSI, MSIX/APPX and .NET assemblies.
7. macOS applications and binaries: APP, DMG, PKG, Mach-O and frameworks.
8. Network services, DNS, TLS and infrastructure configuration.
9. Cloud, containers, Kubernetes and Infrastructure as Code.
10. Source code, dependencies, secrets and software supply chain.
11. AI/LLM applications, RAG systems and agent/tool integrations.
12. Availability and resilience under controlled, approved load tests.

**Coverage limitation:** no platform can guarantee detection of every vulnerability, unknown exploit, zero-day, or future attack technique. Sentriqon will provide extensible plugins, threat-intelligence updates, fuzzing and continuous validation to improve coverage. Results must state what was and was not tested.

---

## 2. Goals, Non-Goals and Product Principles

### 2.1 Goals

- Provide one policy-controlled interface for multiple security testing engines.
- Support web, API, WebSocket, mobile, desktop, infrastructure, cloud, source-code and AI application assessments.
- Support passive discovery, safe active testing, authenticated testing, source/binary analysis and isolated fuzzing.
- Require documented authorization and exact scope before any active scan.
- Preserve evidence, provenance, scanner versions, ruleset versions and execution context.
- Use AI to explain evidence and propose fixes without inventing or overstating vulnerabilities.
- Provide retest workflows and customer-facing reports.
- Support single-tenant self-hosting first, then multi-tenant SaaS operation.
- Allow new scanners and threat feeds to be added without changing the core orchestrator.

### 2.2 Non-goals

- Unrestricted attack automation against arbitrary Internet targets.
- Botnet operation, traffic amplification, reflection attacks, destructive denial of service, credential stuffing, persistence, stealth, lateral movement, ransomware or data exfiltration functionality.
- Claiming that an automated scan proves an application is secure.
- Automatically changing production systems or deploying code fixes without explicit customer approval.
- Treating a successful scan as legal authorization to test every related IP, tenant, subdomain or third-party service.

### 2.3 Product principles

1. **Authorization before execution.** No active scan without a valid target, scope, permission record and policy approval.
2. **Evidence before claims.** Every finding carries evidence, tool provenance and confidence.
3. **Safe by default.** Default profile is passive; active testing is rate-limited and non-destructive.
4. **Least privilege.** Workers receive only the job-specific credentials and network access they need.
5. **Human control.** High-impact actions require a human approval step.
6. **No hidden scope expansion.** Redirects, DNS changes and discovered assets do not automatically become authorized targets.
7. **Explainability.** AI output links back to scanner evidence and standards mappings.
8. **Plugin isolation.** Third-party scanners run in disposable, restricted workers.
9. **Privacy by design.** Secrets and personal data are minimized, masked and encrypted.
10. **Continuous maintenance.** Tool versions, signatures, rules and vulnerability feeds are tracked and updated.

---

## 3. Users, Roles and Core Use Cases

### 3.1 User roles

| Role | Responsibilities | Key permissions |
|---|---|---|
| Platform Owner | Operates Sentriqon instance | Global configuration, plugins, tenant administration |
| Tenant Admin | Manages one customer workspace | Users, targets, policies, quotas, reports |
| Security Lead | Approves assessments and risk decisions | Scope approval, scan approval, finding acceptance |
| Security Analyst | Runs and investigates assessments | Plans, scans, finding validation, remediation drafts |
| Developer | Fixes assigned findings | Read assigned findings, submit fixes, request retest |
| Client Viewer | Reads approved reports | View/export authorized reports only |
| Auditor | Reviews evidence and activity | Read-only access to audit trail and reports |

### 3.2 Core use cases

- Assess a customer-owned website and its explicitly allowlisted APIs.
- Assess a local development service through a Local Agent without exposing it to the public Internet.
- Upload an APK/IPA/EXE/DMG artifact and run static analysis in a sandbox.
- Perform dynamic mobile or desktop testing on a customer-provided test device or isolated VM.
- Compare a baseline scan with a later scan and identify new, fixed or regressed findings.
- Run a controlled availability test against a designated staging environment or an explicitly approved production window.
- Generate a remediation plan and retest a fix.
- Query relevant CVEs and advisories for the target's identified software inventory.

---

## 4. System Context and High-Level Architecture

Sentriqon uses a **control plane / execution plane** separation. The control plane stores business records, policy, approvals, jobs and findings. The execution plane runs scanners in ephemeral workers and has only narrowly scoped network access.

```mermaid
flowchart TD
    A[AI Client / MCP Client] --> B[MCP Gateway]
    C[React Dashboard] --> D[FastAPI API]
    B --> D
    D --> E[Identity, Tenant and Policy Service]
    D --> F[Assessment Planner]
    F --> G[Durable Workflow Orchestrator]
    G --> H[Policy-aware Job Dispatcher]
    H --> I[Isolated Scanner Workers]
    H --> J[Customer Local Agent]
    I --> K[Scanner Adapters / Plugin Runtime]
    J --> K
    K --> L[Evidence and Finding Normalizer]
    L --> M[Finding Validation]
    M --> N[AI Analysis / Remediation Service]
    N --> O[Retest and Report Service]
    D --> P[(PostgreSQL)]
    G --> P
    L --> Q[(Encrypted Object Storage)]
    D --> R[(Redis Cache / Rate Limits)]
    S[Threat Intelligence Feeds] --> T[Feed Ingestion]
    T --> P
    O --> C
```

### 4.1 Logical planes

**Control plane**
- API gateway and MCP server.
- Authentication, tenant management and RBAC.
- Target registry, scope registry and authorization evidence.
- Policy-as-code, scan planning, quotas and approvals.
- Workflow orchestration and job state management.
- Finding lifecycle, reporting and audit trail.

**Execution plane**
- Disposable web/API scanner workers.
- Mobile static and dynamic analysis workers.
- Windows and macOS analysis runners.
- Network and infrastructure assessment workers.
- Source-code, dependency and fuzzing workers.
- Customer Local Agent for localhost, private networks and on-premises test systems.
- Egress gateway enforcing the approved destination list.

**Intelligence plane**
- Threat-feed ingestion and normalization.
- CVE/CWE/CVSS/EPSS/KEV correlation.
- Scanner ruleset and plugin catalog.
- Standards and control mappings.
- AI-assisted explanation, prioritization and remediation suggestions.

### 4.2 Recommended technology baseline

| Layer | Recommended technology | Notes |
|---|---|---|
| Backend API | Python + FastAPI | Typed REST API and async orchestration endpoints |
| MCP Server | Official MCP Python SDK | MCP tools, resources and prompts; use supported protocol revision |
| Validation | Pydantic v2 | Strict input/output models |
| ORM/Migrations | SQLAlchemy 2 + Alembic | PostgreSQL access and schema migrations |
| Dashboard | React + TypeScript + Vite | Tenant-aware responsive console |
| Database | PostgreSQL 18/19 compatibility target | Select a currently supported minor release at deployment freeze |
| Workflow | Temporal | Durable long-running assessment workflows and cancellation |
| Cache/limits | Redis | Cache, distributed locks and rate-limit counters; not the system of record |
| Object storage | S3-compatible storage | Encrypted artifacts and evidence; MinIO for self-hosted deployments |
| Local Agent | Go | Cross-platform service, signed jobs, outbound mTLS |
| Worker isolation | Rootless containers + seccomp; stronger isolation via gVisor/VMs where required | Disposable, non-privileged runners |
| Observability | OpenTelemetry + Prometheus/Grafana | Metrics, traces and operational dashboards |
| CI | GitHub Actions | Lint, tests, SBOM, image scanning and release signing |

**Version policy:** pin tested versions in lockfiles and container digests. Do not automatically pull `latest` scanner images into production. PostgreSQL 19 was released on 19 November 2026; keep PostgreSQL 18 compatibility until migration tests and extension compatibility are complete. [PostgreSQL release notes](https://www.postgresql.org/docs/release/)

---

## 5. Platform and Assessment Coverage

### 5.1 Web application security

**Assessment areas**
- Authentication, account recovery, MFA and session lifecycle.
- Authorization, object-level access control and tenant isolation.
- Input validation and injection classes: SQL/NoSQL, command, template, LDAP and XPath where applicable.
- XSS, CSRF, SSRF, XXE, path traversal and unsafe file handling.
- Security headers, TLS, CORS, CSP, cookie flags and cache controls.
- Business logic and workflow abuse, including race-condition review.
- Deserialization, prototype pollution, request parsing and HTTP behavior inconsistencies.
- Information disclosure, debug features and exposed administrative surfaces.

**Initial adapters**
- OWASP ZAP for DAST and automation framework workflows.
- Nuclei for reviewed, versioned templates with strict severity and request policies.
- testssl.sh and SSLyze for TLS analysis.
- Optional commercial adapter: Burp Suite, subject to customer-provided licensing and redistribution restrictions.

**Important:** crawling and DAST must be constrained to the approved host/path scope. Destructive checks, state-changing workflows and exploit verification require a separate safe-test policy and explicit approval.

### 5.2 API security

**Protocols and formats**
- REST/HTTP, OpenAPI, GraphQL, SOAP/WSDL and gRPC/protobuf.
- API gateway configuration and version inventory.
- OAuth 2.0/OIDC, JWT and service-to-service identity flows.

**Assessment areas**
- Object-level and function-level authorization.
- Authentication and token validation.
- Mass assignment and excessive data exposure.
- Rate limits, resource quotas and pagination behavior.
- Input/schema validation, GraphQL query complexity and introspection policy.
- CORS, TLS, error handling, inventory/version management and unsafe dependencies.

**Initial adapters**
- Schemathesis for schema-based property and negative testing.
- OWASP ZAP API workflows.
- Postman/Newman collection import as an optional customer-supplied test suite.
- mitmproxy for controlled traffic inspection in test environments.

### 5.3 WebSocket and real-time protocols

- Handshake and Origin validation.
- Authentication at connection and message level.
- Authorization of channels, topics, rooms and object identifiers.
- Message schema validation and size limits.
- Replay/idempotency behavior and token expiry.
- Connection quotas, heartbeat behavior and safe backpressure assessment.
- Sensitive data leakage and cross-tenant event isolation.

Testing requires a documented message contract or a customer-provided test account and test workflow. Automated discovery alone is not sufficient for business-level authorization testing.

### 5.4 Android application security

**Artifacts:** APK, AAB, APKS/XAPK where supported, DEX, native libraries, source bundles and supported hybrid app bundles.

**Assessment areas:** manifest and component exposure; exported activities/services/receivers; deep links and intents; WebView configuration; local storage and backup; SQLite/preferences; KeyStore usage; cryptography; TLS/certificate validation; hardcoded secrets; permissions and privacy; runtime tampering/integrity controls; logging; IPC; dependency inventory.

**Initial adapters:** MobSF, JADX, Apktool, Androguard, ADB, Frida and Objection. Dynamic tests require an emulator, test device or customer-supplied environment and signed test credentials.

### 5.5 iOS application security

**Artifacts:** IPA, app bundles, frameworks, static libraries and source bundles where available.

**Assessment areas:** Keychain and data protection; ATS/TLS; URL schemes and Universal Links; entitlements; app sandbox; IPC; local storage; privacy permissions; binary hardening; code signing; runtime integrity; sensitive logging; dependencies.

**Initial adapters:** MobSF, Frida, Objection, Ghidra and LLDB. Xcode tooling and a macOS runner are required for some build and dynamic workflows. iOS dynamic analysis must use an authorized simulator, physical device or approved device lab.

### 5.6 Windows desktop application security

**Artifacts:** EXE, DLL, MSI, MSIX/APPX, .NET assemblies and source bundles.

**Assessment areas:** code signing and integrity; unsafe DLL search/loading; named-pipe and IPC permissions; registry/file permissions; local privilege boundaries; update mechanisms; insecure deserialization; secrets and local data storage; network/TLS behavior; .NET configuration; dependency and binary hardening.

**Initial adapters:** Ghidra, BinSkim, Microsoft Sysinternals, WinDbg, Frida and platform-specific scripts. Dynamic testing requires a disposable Windows VM or dedicated test host. MobSF can analyze supported APPX/MSIX package types statically, but it is not a full dynamic analyzer for arbitrary EXE/MSI desktop applications.

### 5.7 macOS desktop application security

**Artifacts:** APP, DMG, PKG, Mach-O, frameworks and source bundles.

**Assessment areas:** signing/notarization status; hardened runtime; entitlements; app sandbox; helper tools and privileged components; XPC/IPC boundaries; Keychain use; unsafe library loading; updater integrity; local data and logs; network/TLS behavior.

**Initial adapters:** Ghidra, Frida, LLDB, `codesign`, `spctl`, `otool` and macOS-native inspection tools. Dynamic testing requires an isolated macOS runner or customer-provided Mac test system.

### 5.8 Network and infrastructure security

- Approved host and port inventory; DNS and certificate analysis.
- TLS and SSH configuration.
- Network service versions and exposure.
- Firewall and segmentation evidence from customer-provided configuration.
- Secure configuration benchmarks and exposed management interfaces.

**Initial adapters:** Nmap, Greenbone/OpenVAS, Wireshark (pcap analysis), testssl.sh and SSLyze. Nessus may be integrated only as a customer-licensed adapter. Network scans must be limited to explicit CIDRs, hostnames and ports.

### 5.9 Cloud, container and Kubernetes security

- IAM and least privilege review.
- Public storage and network exposure.
- Container image packages, secrets and misconfiguration.
- Kubernetes RBAC, admission controls, pod security and network policies.
- Infrastructure-as-Code policy checks.
- SBOM generation and dependency vulnerability matching.

**Initial adapters:** Trivy, Syft, Grype, Checkov, Prowler, Kubescape and kube-bench. Cloud connectors should begin with read-only permissions and customer-provided role assumptions; no destructive cloud changes are permitted.

### 5.10 Source code and software supply chain

- SAST and secure coding rules.
- Secrets and credential detection.
- Dependency and license inventory.
- SBOM generation, known-vulnerability matching and provenance.
- CI/CD workflow permissions, artifact signing and build integrity.

**Initial adapters:** Semgrep, CodeQL, Gitleaks, Trivy, Syft and Grype. Fuzzing adapters include AFL++ and libFuzzer, restricted to isolated test harnesses and non-production artifacts.

### 5.11 AI and LLM application security

- Direct and indirect prompt-injection resilience.
- System prompt and sensitive data exposure.
- RAG tenant isolation and retrieval authorization.
- Tool permission boundaries and agent identity.
- Unsafe output handling and downstream execution risk.
- Model/provider configuration, logging and retention.
- Resource exhaustion and excessive agent loop controls.

**Initial adapters:** Garak, Microsoft PyRIT and Promptfoo. Test payload libraries must be curated and run only against the customer's approved model endpoint and data boundary.

### 5.12 Availability and DDoS resilience

Sentriqon provides **controlled load, stress, spike, soak and resilience assessment**, not an unrestricted DDoS attack capability.

**Allowed test model**
- Customer-approved target, environment, time window and provider notification.
- Explicit maximum request rate, concurrency, duration and data-transfer budget.
- Gradual ramp-up, health checks and automatic stop conditions.
- Prefer staging or a dedicated test environment.
- Production testing requires written authorization from the asset owner and any affected hosting/CDN/network provider where their terms require it.

**Initial adapters:** k6, Locust and JMeter. The platform must not provide botnet control, reflection/amplification, spoofing, traffic flooding against arbitrary networks, or automated coordination of third-party machines.

---

## 6. Standards and Control Mapping

Sentriqon will maintain versioned mappings, not copy entire copyrighted standards into the product. Store requirement IDs, links, metadata and mapping notes; respect each standard's license and attribution terms.

| Domain | Primary reference | Use in Sentriqon |
|---|---|---|
| Web risk taxonomy | OWASP Top 10:2025 | Top-level web risk categories |
| Web verification | OWASP ASVS 5.0.0 | Verification requirements and coverage matrix |
| Web testing methodology | OWASP WSTG v4.2 stable; v5.0 development tracked separately | Test case references and methodology |
| API | OWASP API Security Top 10 | API risk mapping |
| Mobile | OWASP MASVS / MASTG / MASWE | Mobile control and test mapping |
| Weakness taxonomy | CWE | Weakness classification |
| Vulnerability scoring | CVSS 4.0 where supported | Technical severity and vector |
| Exploitation likelihood | EPSS | Prioritization signal, not a severity replacement |
| Known exploited vulnerabilities | CISA KEV | Known exploitation signal |
| Adversary techniques | MITRE ATT&CK | Contextual technique mapping, not proof of exploitability |
| Secure development | NIST SSDF | SDLC and governance guidance |

The current public references verified for this specification include OWASP Top 10:2025, ASVS 5.0.0 (released 30 May 2025), OWASP WSTG stable v4.2 with v5.0 in development, and the OWASP MASVS control groups. Re-check source versions before each major release.

---

## 7. MCP Server Specification

### 7.1 MCP responsibilities

The MCP server is a policy-aware interface into Sentriqon's API. It does not execute scanner binaries directly in the MCP process. All scans are submitted to the control plane and dispatched to isolated workers.

**Transport**
- `stdio` for local development and single-user desktop use.
- Streamable HTTP for remote and team deployments.
- HTTP authentication must use a supported OAuth-based authorization model or an equivalent approved enterprise identity gateway.
- Tool descriptions must state side effects, required approval and supported asset types.

The MCP protocol evolves. This specification uses the `2026-07-28` protocol documentation as the current research baseline. New implementations should not depend on deprecated sampling behavior; model analysis is performed through Sentriqon's provider adapter. Pin and test the exact MCP SDK and protocol version used in each release.

### 7.2 MCP tool catalog

Tool names below are proposed stable identifiers. Tools return structured JSON and an opaque resource/reference ID for large results. They must not return unredacted secrets.

| Tool | Purpose | Side effect / gate |
|---|---|---|
| `sentriqon_target_register` | Register URL, domain, IP, repository or application artifact | Creates target record |
| `sentriqon_target_verify` | Verify ownership/control using DNS, HTTP or agent challenge | Verification challenge |
| `sentriqon_scope_create` | Define exact hosts, paths, ports, environments and exclusions | Requires tenant admin/security lead |
| `sentriqon_authorization_attach` | Attach engagement approval or authorization evidence | Stores sensitive legal record |
| `sentriqon_scan_plan` | Build a scan plan from asset type, scope and profile | Read-only plan |
| `sentriqon_scan_approve` | Approve a proposed scan and test window | Human approval required |
| `sentriqon_scan_start` | Start an approved scan | Requires valid approval and policy pass |
| `sentriqon_scan_status` | Read job state, progress and tool execution summary | Read-only |
| `sentriqon_scan_cancel` | Cancel queued/running scan | Immediate cancellation request |
| `sentriqon_finding_list` | List findings with filters | Read-only |
| `sentriqon_finding_get` | Retrieve a finding and redacted evidence | Read-only |
| `sentriqon_finding_validate` | Run a safe, bounded validation procedure | Validation policy and approval |
| `sentriqon_remediation_generate` | Create evidence-linked remediation proposal | No deployment side effect |
| `sentriqon_retest_create` | Retest a finding after a customer fix | Scope and approval checks |
| `sentriqon_report_generate` | Create PDF/HTML/JSON report | Report access policy |
| `sentriqon_plugin_list` | List installed adapters and capabilities | Read-only |
| `sentriqon_plugin_health` | Show adapter health and version | Read-only |
| `sentriqon_threat_lookup` | Query CVE, KEV, EPSS and advisory data | Read-only |
| `sentriqon_artifact_analyze` | Analyze uploaded application or binary artifact | Isolated artifact worker |
| `sentriqon_local_agent_status` | Inspect enrolled Local Agent health | Read-only |
| `sentriqon_resilience_plan` | Plan controlled load/resilience assessment | Written approval and hard test budget |
| `sentriqon_audit_query` | Retrieve authorized audit events | Auditor/admin permission |

### 7.3 Example `sentriqon_scan_plan` input

```json
{
  "target_id": "tgt_01J...",
  "scope_id": "scp_01J...",
  "asset_types": ["web", "api", "websocket"],
  "profile": "safe_active",
  "environment": "staging",
  "auth_profile_ref": "auth_01J...",
  "include_plugins": ["zap", "nuclei", "schemathesis"],
  "exclude_plugins": [],
  "requested_window": {
    "start": "2026-12-12T20:00:00+05:30",
    "end": "2026-12-12T21:00:00+05:30"
  }
}
```

### 7.4 Example scan plan response

```json
{
  "plan_id": "pln_01J...",
  "status": "awaiting_approval",
  "target_id": "tgt_01J...",
  "scope_id": "scp_01J...",
  "policy_decision": "allowed_with_limits",
  "selected_plugins": ["zap", "nuclei", "schemathesis"],
  "excluded_tests": ["destructive_checks", "unbounded_load"],
  "limits": {
    "max_requests_per_second": 3,
    "max_concurrency": 2,
    "max_duration_seconds": 1800
  },
  "approval_required": true,
  "warnings": ["Authenticated test credentials are not configured for all endpoints."]
}
```

The limits above are illustrative defaults only; actual values come from tenant policy, target policy, plan and environment. The MCP client cannot override server-enforced maxima.

### 7.5 Example `sentriqon_scan_start` input

```json
{
  "plan_id": "pln_01J...",
  "approval_id": "apr_01J...",
  "idempotency_key": "customer-ticket-4821-scan-1"
}
```

The scan-start tool must not accept raw shell commands, arbitrary container images, arbitrary plugin paths, unrestricted URLs, custom scripts, or unvalidated network destinations.

### 7.6 MCP resources and prompts

**Resources**
- `sentriqon://targets/{target_id}` — target summary.
- `sentriqon://scans/{scan_id}` — scan status and summary.
- `sentriqon://findings/{finding_id}` — redacted finding detail.
- `sentriqon://standards/{standard}/{version}` — standard metadata and mappings.
- `sentriqon://plugins/catalog` — plugin capability manifest.

**Prompts**
- `sentriqon_assess_target` — guided assessment planning.
- `sentriqon_explain_finding` — evidence-based explanation.
- `sentriqon_prepare_remediation` — prepare a developer fix plan.
- `sentriqon_review_report` — summarize an approved report.

`/cyber-attack` is a client-specific slash-command alias, not a guaranteed MCP protocol command. It should be implemented in the chosen MCP client or chat integration as a wrapper around `sentriqon_scan_plan` and the approval/start workflow.

---

## 8. Authorization, Scope and Safety Policy

### 8.1 Target ownership and engagement authorization

Accept one or more of:
- DNS TXT challenge for domain control.
- HTTP well-known verification file or meta-token.
- Customer-approved cloud role or platform connector.
- Signed engagement authorization / statement of work attached by the tenant.
- Local Agent enrollment for private/local assets.
- Artifact ownership attestation for uploaded mobile/desktop builds.

**Ownership verification is not the same as authorization to test every associated system.** Every scan also needs a precise scope and engagement permission record. Third-party CDNs, SaaS providers, shared hosting, payment gateways and external identity providers may require separate authorization.

### 8.2 Scope model

A scope record must include:
- Explicit FQDNs, exact URL prefixes, IP addresses/CIDRs, ports and protocol types.
- Allowed environment and test window.
- Explicit exclusions and third-party service boundaries.
- Maximum crawl depth, request rate, concurrency, duration and data volume.
- Approved authentication profile references (never raw credentials in the job request).
- Allowed test categories and prohibited test categories.
- Approver identity, authorization evidence and expiration time.

Discovered subdomains, redirects, DNS aliases and IPs are **out of scope by default** until separately validated and approved.

### 8.3 Network egress protection

- Resolve and validate destinations immediately before connection; defend against DNS rebinding and time-of-check/time-of-use changes.
- Enforce allowlists at a dedicated egress proxy/firewall, not only in application code.
- Block cloud metadata endpoints, link-local addresses and unapproved private ranges by default.
- Permit localhost/private-network testing only through an enrolled Local Agent with explicit local scope and customer confirmation.
- Do not permit a cloud worker to use a user-supplied URL as a proxy into internal services.
- Re-check every redirect, new hostname, alternate port and protocol upgrade.
- Do not allow scanner plugins to bypass egress controls.

### 8.4 Profiles

| Profile | Behavior | Default |
|---|---|---|
| `passive` | Passive inspection, metadata and configuration review | Default |
| `safe_active` | Bounded, non-destructive active checks | Requires approval |
| `authenticated` | Safe checks using customer test credentials | Requires approval and secret reference |
| `artifact_static` | Static analysis of uploaded app/binary/source artifact | Isolated worker |
| `lab_fuzz` | Fuzzing in a disposable lab/harness | Isolated lab only |
| `availability_controlled` | Bounded load/resilience test | Separate written approval and test window |
| `manual_assisted` | Analyst-directed workflow with logged human steps | Analyst permission |

### 8.5 Stop conditions

A scan must automatically stop or pause on any of the following:
- Scope violation or unexpected redirect outside allowlist.
- Repeated target 5xx errors, health-check degradation or customer-defined latency threshold breach.
- Rate, concurrency, duration, bandwidth or cost budget exceeded.
- Scanner worker compromise signal or container policy violation.
- Credential lockout warning or excessive authentication failures.
- Customer/operator cancellation or expired authorization.
- Evidence of destructive side effects or unexpected data mutation.

---

## 9. Plugin System and Scanner Adapter Contract

### 9.1 Plugin lifecycle

1. Plugin is submitted with manifest, license, provenance and supported asset types.
2. Signature and checksum are verified.
3. Static review and sandbox compatibility tests run.
4. An administrator approves the plugin for a tenant/environment.
5. A version is pinned in the plugin catalog.
6. Runtime health, version and ruleset metadata are recorded per execution.
7. Updates are staged, tested and promoted; rollback remains available.

### 9.2 Plugin manifest (proposed)

```yaml
plugin_id: zap
name: OWASP ZAP Adapter
version: 1.0.0
adapter_api_version: v1
vendor_tool: "OWASP ZAP"
asset_types: [web, api]
capabilities: [passive_scan, bounded_active_scan, authenticated_scan]
execution_mode: container
network_profile: scoped_http_only
requires_secrets: true
supports_cancellation: true
license_review: required
output_schema: finding.v1
resource_limits:
  cpu: "2"
  memory: "2Gi"
  timeout_seconds: 1800
```

### 9.3 Adapter contract

Every adapter must implement:
- `validate_config()` — validate typed configuration without running tests.
- `capabilities()` — return supported checks, protocols, auth modes and limitations.
- `prepare_job()` — create an immutable, scoped job specification.
- `execute()` — run inside the assigned isolated worker.
- `collect_results()` — emit normalized structured results and evidence references.
- `cancel()` — stop work and clean up.
- `health()` — report readiness and tool version.

Adapter output must include tool name/version, ruleset version, target/scope IDs, timestamps, test category, result status, confidence, sanitized evidence, and raw-result object reference where retention is permitted.

### 9.4 Plugin security requirements

- No plugin executes in the API or MCP process.
- No shell interpolation of user-controlled values.
- Use argument arrays and fixed, reviewed entrypoints.
- Read-only root filesystem where possible; drop Linux capabilities; run non-root; apply seccomp/AppArmor/SELinux controls.
- No Docker socket mount and no host PID/network namespace by default.
- No outbound Internet access except explicitly approved feed/update channels.
- CPU, RAM, process, file-size, disk, network and runtime quotas.
- Per-job secrets are short-lived and mounted only for the minimum time.
- Plugin package and container digest are pinned and signed.

---

## 10. Finding Model, Validation and AI Analysis

### 10.1 Finding lifecycle

`new → triaged → validated → remediation_proposed → fix_in_progress → retest_pending → resolved`

Additional states: `false_positive`, `accepted_risk`, `duplicate`, `not_applicable`, `reopened`.

### 10.2 Finding fields

| Field | Description |
|---|---|
| `finding_id` | Stable opaque identifier |
| `tenant_id` | Tenant owner |
| `target_id` / `asset_id` | Affected asset |
| `title` / `summary` | Short human-readable description |
| `category` | Vulnerability family |
| `cwe_ids` | Weakness mapping |
| `standard_refs` | ASVS/WSTG/MASVS/API Top 10 references |
| `severity` | Critical/High/Medium/Low/Info |
| `cvss_vector` | CVSS vector when supported |
| `epss_score` | Optional exploitation-likelihood signal |
| `kev_status` | Known-exploited catalog match |
| `confidence` | Confirmed/High/Medium/Low |
| `validation_status` | Unverified/Validated/Not Reproduced/False Positive |
| `affected_location` | Sanitized route, package, class, file or component |
| `evidence_refs` | Encrypted evidence references |
| `tool_provenance` | Tool/version/ruleset/job IDs |
| `root_cause` | Evidence-supported explanation |
| `impact` | Technical and business impact |
| `remediation` | Fix guidance and priority |
| `first_seen` / `last_seen` | Detection timestamps |
| `status` | Lifecycle state |

### 10.3 Evidence requirements

- Store only the minimum necessary request/response or artifact excerpt.
- Redact tokens, passwords, cookies, personal data and customer secrets before display and AI processing.
- Encrypt raw evidence at rest with tenant-specific access control.
- Hash evidence objects and record immutable provenance metadata.
- Apply retention policies per tenant and data category.
- Do not save full customer databases, session stores or unrelated user data as proof.

### 10.4 AI analysis rules

AI is an analysis assistant, not the source of truth. It must:
- Cite finding IDs, evidence references and scanner provenance in its explanation.
- Distinguish confirmed, probable, suspected and informational results.
- Never mark a finding confirmed without validation evidence.
- Avoid inventing affected endpoints, code lines, CVEs or exploitability claims.
- Identify missing prerequisites (test accounts, source code, API schema, device, runtime access).
- Generate remediation snippets only in the detected language/framework and label assumptions.
- Recommend human review for authentication, authorization, cryptography and business logic fixes.
- Never deploy, commit or push a remediation automatically unless a separately approved integration and workflow explicitly grants that permission.

### 10.5 Retesting

Retesting must reference the original finding, new commit/build version or deployment identifier, the original approved scope and a bounded test plan. A resolved status requires a successful retest or a documented human disposition. A scanner's absence of a finding is not by itself proof that a fix is complete if the original test was not reproducible.

---

## 11. Threat Intelligence and New Vulnerability Coverage

### 11.1 Data sources

- NVD/CVE feeds and CVE Services.
- CISA Known Exploited Vulnerabilities (KEV) catalog.
- FIRST EPSS scores.
- OSV for open-source package advisories.
- GitHub Security Advisories where permitted.
- MITRE ATT&CK and CWE references.
- Vendor security advisories and trusted project release feeds.

### 11.2 Feed pipeline

`fetch → verify source → normalize → deduplicate → map product/version → score relevance → notify → update rules/plugins → regression test → promote`

Threat-feed ingestion must not automatically execute arbitrary exploit code. New scanner templates require review, signature/provenance checks, safe test classification and staged rollout.

### 11.3 Zero-day expectations

Sentriqon cannot promise universal zero-day detection. Unknown weaknesses may be discovered through code analysis, fuzzing, protocol validation, anomaly detection and manual researcher workflows. Such findings must be marked as suspected until safely reproduced and reviewed.

---

## 12. Data Architecture and Database Schema

PostgreSQL is the system of record. Every tenant-owned table carries `tenant_id` or is reachable only through a tenant-owned parent. Enforce row-level security where appropriate and include tenant filters in repository/service layers.

### 12.1 Core entities

| Table | Purpose | Important relations |
|---|---|---|
| `tenants` | Customer workspaces | Parent for tenant data |
| `users` | Identity profile | Memberships |
| `memberships` | User-to-tenant roles | Users, tenants, roles |
| `roles` / `permissions` | RBAC catalog | Memberships |
| `api_credentials` | API key metadata (hash only) | Tenant/user |
| `targets` | Registered target or artifact | Tenant |
| `target_assets` | Domains, IPs, endpoints, packages | Target |
| `scopes` | Explicit test boundaries | Target, approvals |
| `authorization_records` | Authorization evidence and expiry | Tenant, target, approver |
| `approvals` | Human approvals | Plan, scan, user |
| `auth_profiles` | Secret-manager references | Target/tenant |
| `agents` | Enrolled Local Agents | Tenant, agent keys |
| `plugins` / `plugin_versions` | Adapter catalog | Jobs |
| `scan_profiles` | Policy templates | Tenant/platform |
| `scan_plans` | Proposed test plans | Target/scope |
| `scans` | Executed assessment | Plan, tenant |
| `scan_steps` | Workflow progress | Scan |
| `tool_runs` | Adapter executions | Scan, plugin |
| `findings` | Normalized vulnerabilities | Target, scan |
| `finding_evidence` | Encrypted evidence metadata | Finding, object store |
| `remediations` | Suggested/approved fix records | Finding |
| `retests` | Post-fix validation | Finding, scan |
| `reports` | Generated report metadata | Scan/tenant |
| `audit_events` | Immutable business/security events | Tenant, actor |
| `threat_sources` / `threat_items` | Feed registry and items | Intelligence service |
| `quotas` / `usage_events` | Resource and cost controls | Tenant |

### 12.2 Data handling

- Store API keys as salted hashes; store external credentials in a dedicated secret manager or encrypted envelope storage.
- Separate metadata from evidence blobs.
- Use tenant-specific encryption context and short-lived download links.
- Restrict report access and watermark exports where required.
- Record all report downloads and evidence access.
- Support tenant-level export and deletion workflows subject to legal retention requirements.

---

## 13. REST API Surface

The dashboard and MCP server call the same versioned service API.

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/targets` | Register target |
| `POST` | `/api/v1/targets/{id}/verify` | Start/complete verification |
| `POST` | `/api/v1/scopes` | Create scope |
| `POST` | `/api/v1/authorizations` | Attach engagement authorization |
| `POST` | `/api/v1/scan-plans` | Generate plan |
| `POST` | `/api/v1/scan-plans/{id}/approve` | Approve plan |
| `POST` | `/api/v1/scans` | Start approved scan |
| `GET` | `/api/v1/scans/{id}` | Read scan status |
| `POST` | `/api/v1/scans/{id}/cancel` | Cancel scan |
| `GET` | `/api/v1/findings` | Search findings |
| `GET` | `/api/v1/findings/{id}` | Finding detail |
| `POST` | `/api/v1/findings/{id}/validate` | Validate finding |
| `POST` | `/api/v1/findings/{id}/remediations` | Create remediation proposal |
| `POST` | `/api/v1/findings/{id}/retests` | Request retest |
| `POST` | `/api/v1/reports` | Generate report |
| `GET` | `/api/v1/plugins` | Plugin catalog |
| `GET` | `/api/v1/audit-events` | Audit search |

All endpoints require tenant context and permission checks. Use idempotency keys for create/start operations. Apply request-size limits, schema validation, rate limits, pagination and consistent problem-details error responses.

---

## 14. Local Agent and Hybrid Deployment

### 14.1 Why the Local Agent is required

A cloud MCP server cannot reach a user's `localhost`, LAN-only service, private staging environment or local emulator by simply receiving a URL. A URL such as `http://localhost:8000` points to the machine executing the request. Therefore, local/private targets must be assessed through a customer-enrolled Local Agent or a customer-hosted worker.

### 14.2 Agent design

- Go-based service for Linux, Windows and macOS.
- Enroll using one-time tenant invitation and mutual TLS.
- Receive signed, short-lived job manifests over outbound HTTPS/WebSocket connection.
- Validate target, scope, expiry, plugin digest and job signature locally.
- Execute only approved plugins from a signed local catalog.
- Report structured results and sanitized evidence.
- Support remote cancellation, local stop switch, offline mode and audit logs.
- Never expose an inbound control port by default.

### 14.3 Mobile and desktop runtime dependencies

- Android dynamic analysis: Android emulator or physical test device, ADB and instrumentation tooling.
- iOS dynamic analysis: macOS runner with approved simulator/device setup; some tests require physical hardware or a managed device lab.
- Windows dynamic analysis: isolated Windows VM/test host.
- macOS dynamic analysis: isolated Mac runner or approved device lab.
- Static analysis can run on supported Linux workers for many formats, but platform-specific signing, runtime and debugging checks require the relevant operating system.

---

## 15. Dashboard Requirements

### 15.1 Main areas

1. Tenant overview and security posture trend.
2. Target and asset inventory.
3. Authorization, scope and test-window management.
4. Assessment planner and approval queue.
5. Live scan status and worker health.
6. Findings inbox with severity, confidence, evidence and owner.
7. Remediation workspace and retest history.
8. Plugin catalog, versions and health.
9. Threat intelligence and affected-asset correlation.
10. Reports, compliance mapping and exports.
11. Users, roles, API keys, integrations and audit history.
12. Usage, quotas and billing-ready metering.

### 15.2 Finding details view

Display: what was detected; where; evidence; confidence; affected asset; business impact; root cause; standard mapping; recommended fix; owner; due date; remediation status; retest result; first/last seen; scanner and ruleset version.

### 15.3 Report formats

- Executive PDF: risk summary and prioritized actions.
- Technical PDF/HTML: detailed findings and evidence references.
- JSON: machine-readable export and integrations.
- SARIF: source-code findings for supported CI/CD workflows.
- CSV: inventory and finding lists.

Reports must identify scan scope, dates, environment, exclusions, credentials/access limitations, tools and versions, test profiles, coverage gaps and disclaimer that a scan is not a guarantee of security.

---

## 16. Multi-Tenant Security and Platform Hardening

### 16.1 Tenant isolation

- Tenant-scoped database access and row-level security.
- Separate object-storage prefixes/buckets and encryption context.
- Per-tenant queues or enforced queue labels and worker identity.
- No cross-tenant cache keys or logs.
- Explicit tenant checks on every MCP/REST request and report link.
- Automated cross-tenant authorization tests.

### 16.2 Identity and secrets

- OIDC/SAML integration for enterprise deployments.
- MFA for administrators and security approvers.
- Short-lived tokens, refresh-token rotation and API key rotation.
- Secrets manager integration; no raw secrets in prompts, logs, environment dumps or reports.
- Per-customer test accounts and least-privilege authorization.

### 16.3 Worker and host security

- Ephemeral workers, non-root execution and read-only base image.
- No host Docker socket; no privileged container unless explicitly isolated and reviewed.
- Restrict Linux capabilities, syscalls, mounts, process count and resource usage.
- Use separate runner pools for web, mobile, Windows and macOS jobs.
- Malware-scan and sandbox uploaded artifacts before processing.
- Egress gateway applies DNS/IP/port restrictions.
- Sign worker images, plugin packages and Local Agent updates.

### 16.4 Audit and incident response

Audit events include actor, tenant, target, action, approval ID, scope ID, timestamp, source IP/agent, tool/plugin version, policy decision and outcome. Logs must be append-only or tamper-evident. Provide an incident procedure for worker compromise, credential exposure, cross-tenant data access and accidental scope violation.

---

## 17. Non-Functional Requirements

| Area | Initial target |
|---|---|
| API availability | 99.5% monthly for managed control plane MVP; raise after production evidence |
| Job durability | No silent job loss; persisted state and retry policy |
| Cancellation | Best-effort immediate cancellation; worker termination deadline configurable |
| Tenant isolation | No cross-tenant data access in security tests |
| Auditability | Every scan start, approval, cancellation, evidence access and report download logged |
| Scalability | Independent horizontal scaling of API, orchestrator and worker pools |
| Recovery | Documented backups, restore drills and disaster recovery objectives |
| Accessibility | WCAG 2.2 AA target for customer dashboard |
| Localization | English first; Bengali and Hindi can be added for analyst-facing explanations |
| Compatibility | Tested Linux workers; platform-specific Windows/macOS runners as separate pools |

SLOs are initial engineering targets and must be revised based on load tests and operational data. Scan duration is workload-dependent and must not be guaranteed by the UI.

---

## 18. Testing and Quality Strategy

### 18.1 Test layers

- Unit tests for policy, scope resolution, schemas, finding normalization and risk calculations.
- Contract tests for MCP tools, REST API and every plugin adapter.
- Integration tests with mock scanners and isolated lab targets.
- End-to-end tests for target registration → verification → plan → approval → scan → finding → report.
- Authorization tests for tenant isolation, scope boundaries, local/private address controls and permission enforcement.
- Chaos tests for worker loss, queue failure, network interruption and cancellation.
- Security tests for API, dashboard, MCP transport, agent enrollment, plugin supply chain and evidence storage.
- Regression suite using intentionally vulnerable lab applications and synthetic artifacts only.
- Load tests for the Sentriqon control plane separately from controlled customer-target resilience tests.

### 18.2 Required release gates

A release cannot ship unless:
- All required unit, integration and contract tests pass.
- Static analysis, dependency scan, secret scan and container scan pass or have reviewed exceptions.
- SBOM is generated and retained.
- Plugin allowlist and image digests are verified.
- Cross-tenant and scope-escape tests pass.
- MCP tool schemas are backward-compatibility checked.
- Database migrations are tested on supported versions.
- Backup and restore smoke test passes for release candidates.
- Security review approves any new active scanner capability.

### 18.3 Test environments

Use OWASP Juice Shop, WebGoat, crAPI, intentionally vulnerable API labs, Android/iOS sample apps, test binaries and local mock services. These are lab-only fixtures. Never point automated regression suites at public third-party targets.

---

## 19. Observability, Operations and Support

- OpenTelemetry traces from API → workflow → worker → plugin → findings.
- Metrics for queue depth, job outcomes, worker CPU/RAM, scan duration, cancellation, policy blocks, false-positive rate and plugin errors.
- Structured logs with secrets and sensitive request data redacted.
- Alerts for worker isolation violations, repeated target health failures, egress denials, tenant-boundary violations and feed ingestion failure.
- Operational dashboards by tenant and worker pool with privacy controls.
- Documented runbooks for scanner upgrade, emergency stop, credential rotation, data restore and incident response.

---

## 20. Licensing, Distribution and Third-Party Governance

Each adapter must record upstream license, version, source URL, attribution obligations, trademark requirements, redistribution rights and whether a commercial/customer license is required.

- Prefer open-source tools with clearly compatible licenses for the default bundle.
- Commercial products such as Burp Suite Professional and Nessus must be optional customer-managed integrations; do not redistribute binaries or licenses without permission.
- Keep a third-party notices file and Software Bill of Materials.
- Do not copy OWASP standard content into proprietary materials beyond permitted licensing; store requirement IDs and links with attribution.
- Review export controls, privacy obligations, customer contracts and local cyber laws before providing the service in each jurisdiction.

---

## 21. Repository Layout

```text
sentriqon/
├── README.md
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── THIRD_PARTY_NOTICES.md
├── pyproject.toml
├── uv.lock
├── .github/
│   ├── workflows/
│   ├── ISSUE_TEMPLATE/
│   └── pull_request_template.md
├── docs/
│   ├── MASTER_TECHNICAL_SPECIFICATION.md
│   ├── architecture/
│   ├── adr/
│   ├── threat-model/
│   ├── operations/
│   └── standards-mapping/
├── apps/
│   ├── api/
│   ├── mcp-server/
│   └── dashboard/
├── services/
│   ├── identity/
│   ├── orchestrator/
│   ├── policy-engine/
│   ├── findings/
│   ├── intelligence/
│   ├── ai-analysis/
│   └── reporting/
├── agents/
│   └── local-agent/
├── workers/
│   ├── base-images/
│   ├── web/
│   ├── api/
│   ├── mobile-android/
│   ├── mobile-ios/
│   ├── desktop-windows/
│   ├── desktop-macos/
│   ├── network/
│   ├── cloud/
│   ├── source-code/
│   ├── fuzzing/
│   ├── ai-security/
│   └── availability/
├── plugins/
│   ├── catalog/
│   ├── schemas/
│   └── adapters/
├── policies/
│   ├── profiles/
│   ├── egress/
│   └── approvals/
├── packages/
│   ├── common-schemas/
│   ├── client-sdk/
│   └── report-templates/
├── migrations/
├── deploy/
│   ├── docker/
│   ├── compose/
│   ├── helm/
│   └── terraform/
├── tests/
│   ├── unit/
│   ├── contract/
│   ├── integration/
│   ├── e2e/
│   ├── security/
│   └── fixtures-lab/
└── scripts/
```

The initial repository should be a modular monolith for the control plane with separately deployable worker pools. Split services only when operational boundaries or scale justify it; avoid premature microservice sprawl.

---

## 22. Phase-Wise Delivery Plan and Acceptance Criteria

| Phase | Scope | Exit / acceptance criteria |
|---|---|---|
| 0 — Foundation | Threat model, legal policy, ADRs, schemas, repo, CI | Approved architecture, abuse cases, data model, baseline CI and lab test plan |
| 1 — Core Platform | Identity, tenant, target, ownership, scope, approvals, audit, MCP foundation | No active scan possible without verified target + valid scope + approval; MCP contract tests pass |
| 2 — Web DAST | ZAP adapter, bounded Nuclei adapter, TLS checks, finding normalizer | Lab-based web scan end-to-end; scope and egress tests pass; report created |
| 3 — API & WebSocket | OpenAPI/GraphQL/gRPC inventory, Schemathesis, WS adapter | Authenticated test profile, schema checks, message-level test plan and evidence mapping pass |
| 4 — Android & iOS | Static artifact intake, MobSF/JADX/Apktool, dynamic device adapters | APK/IPA sample analysis, artifact isolation, capability and limitation reporting pass |
| 5 — Windows & macOS | Binary intake, Ghidra/BinSkim/native inspection, VM runner integration | Supported artifact types validated; OS-specific runner health and evidence provenance pass |
| 6 — Network & Availability | Nmap/Greenbone adapter, k6/Locust controlled load workflow | Explicit CIDR scope and load budgets enforced; auto-stop and provider approval checks pass |
| 7 — Cloud & Supply Chain | Trivy, Checkov, Prowler, SBOM, SAST, secrets | Read-only cloud posture, source/dependency findings and SBOM reports validated |
| 8 — Intelligence & AI | CVE/KEV/EPSS/OSV feeds, AI explanation and remediation drafts | Source-linked threat context; no AI-only confirmed findings; redaction tests pass |
| 9 — Remediation & Reporting | Assignment, retest, executive/technical reports, SARIF/JSON | Finding lifecycle and regression retest work end-to-end |
| 10 — Commercial Hardening | Local Agent, multi-tenant scale, billing-ready quotas, SSO, operations | Pen-test of Sentriqon itself, restore drills, tenant isolation and release gates pass |

**Build policy:** implement one phase at a time. Perform environment and repository audit before coding. Do not skip tests, security checks or documentation. Any Git commit/push must follow repository access and the owner's explicit authorization.

---

## 23. Initial MVP Definition

MVP is not “all engines at once.” It is a trustworthy vertical slice:

1. Tenant and user management for a single-tenant/self-hosted deployment.
2. Target registration, ownership challenge, written scope and approval.
3. MCP server with plan/start/status/cancel/findings/report tools.
4. Web DAST using OWASP ZAP with bounded, non-destructive profiles.
5. API schema assessment using Schemathesis.
6. WebSocket handshake and authorization test harness for customer-provided test workflows.
7. Finding normalization with evidence, confidence and CWE/OWASP mapping.
8. AI explanation and remediation proposal with evidence citations.
9. PDF/JSON report and retest workflow.
10. Isolated worker and strict egress enforcement.

Mobile/desktop artifact analysis, cloud, network, fuzzing, AI red-team and availability modules follow as separate phases. A “universal” product should be built through a stable plugin contract, not by pretending every scanner is ready on day one.

---

## 24. Domain, Brand and GitHub Setup

### 24.1 Recommended identity

- **Brand:** Sentriqon
- **Product descriptor:** Universal Security Intelligence & Testing Platform
- **Tagline:** One Platform. Every Attack Surface. Verified Security.
- **GitHub repository name:** `sentriqon`
- **Suggested repo:** `https://github.com/mrsandipmandal/sentriqon`
- **Primary domain candidate:** `sentriqon.com`
- **Developer/docs candidate:** `sentriqon.dev`
- **Alternative domain candidate:** `sentriqon.io`

These are proposed names/URLs, not registered assets. Confirm GitHub availability, domain availability, trademark conflicts and social handles before announcement or commercial use.

### 24.2 Suggested domain layout (after acquisition)

| Hostname | Purpose |
|---|---|
| `sentriqon.com` | Marketing website and product overview |
| `app.sentriqon.com` | Customer dashboard |
| `api.sentriqon.com` | REST API |
| `mcp.sentriqon.com` | Remote MCP endpoint |
| `docs.sentriqon.com` | Product and integration documentation |
| `status.sentriqon.com` | Service status |
| `security.sentriqon.com` | Security policy and vulnerability disclosure |

### 24.3 Suggested GitHub repository metadata

**Description:** `AI-assisted, MCP-first security assessment platform for authorized web, API, mobile, desktop, cloud and AI application testing.`

**Topics:** `cybersecurity`, `pentesting`, `mcp`, `model-context-protocol`, `appsec`, `dast`, `sast`, `api-security`, `mobile-security`, `devsecops`, `vulnerability-management`, `security-automation`.

**Recommended default branch:** `main`  
**Recommended development branch:** `develop` (optional)  
**Release tags:** Semantic Versioning (`v0.1.0`, `v0.2.0`, `v1.0.0`).

---

## 25. Open Decisions Before Implementation

The following are proposed defaults, not silently finalized choices:

1. **License:** choose after deciding whether the product is fully open source, source-available or commercial. Recommended starting point: Apache-2.0 for original code if permissive distribution is desired, with third-party notices and adapter-level license review.
2. **Deployment:** hybrid architecture; single-tenant Docker Compose for development and Kubernetes/VM worker pools for production.
3. **AI provider:** provider-neutral adapter; support local models and hosted APIs. Do not send secrets/raw evidence to an LLM without explicit tenant policy.
4. **Identity:** OIDC first; SAML for enterprise tier.
5. **Evidence retention:** configurable per tenant and engagement.
6. **Commercial integrations:** confirm licenses and API access before implementing Burp/Nessus adapters.
7. **Local Agent scope:** decide whether it runs only scanners or also manages device/emulator connections.
8. **MCP clients:** validate target clients (e.g., desktop IDE agents and supported MCP hosts) against the pinned MCP SDK/protocol revision.

---

## 26. Definition of Done for Production Release

Sentriqon is not production-ready until all of the following are complete:

- Threat model and security architecture review approved.
- Authorization, scope, egress and approval controls verified through adversarial tests.
- Cross-tenant isolation tested and independently reviewed.
- Worker sandboxing, plugin signing and supply-chain controls implemented.
- MCP and REST authentication/authorization tested.
- Secrets and evidence encrypted, redacted and retained under policy.
- Scanner adapters pinned, licensed, monitored and reproducibly deployable.
- All target-side tests default to passive or bounded safe profiles.
- Availability tests have hard limits and automatic stop conditions.
- Android/iOS/Windows/macOS OS-specific runtime prerequisites documented.
- Finding confidence and false-positive workflow implemented.
- AI output is evidence-grounded and cannot independently assert exploit confirmation.
- Reports include scope, exclusions, limitations, methodology and tool versions.
- Unit, contract, integration, E2E, regression and security suites pass.
- SBOM, vulnerability scanning, backup/restore and incident runbooks published.
- Privacy policy, terms, authorization agreement and vulnerability disclosure policy reviewed by qualified counsel.

---

## 27. Primary References

1. [Model Context Protocol — 2026-07-28 Specification](https://modelcontextprotocol.io/specification/2026-07-28) and [release notes](https://blog.modelcontextprotocol.io/posts/2026-07-28/).
2. [OWASP Top 10:2025](https://owasp.org/Top10/2025/).
3. [OWASP ASVS 5.0.0](https://asvs.owasp.org/).
4. [OWASP Web Security Testing Guide](https://wstg.owasp.org/) — v4.2 stable; v5.0 development.
5. [OWASP API Security Project](https://api-security.owasp.org/).
6. [OWASP MASVS](https://mas.owasp.org/MASVS/) and [MASTG](https://mas.owasp.org/MASTG/).
7. [OWASP ZAP](https://www.zaproxy.org/).
8. [ProjectDiscovery Nuclei](https://docs.projectdiscovery.io/tools/nuclei/overview).
9. [Schemathesis](https://schemathesis.readthedocs.io/).
10. [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF).
11. [Semgrep](https://semgrep.dev/), [CodeQL](https://codeql.github.com/), [Trivy](https://trivy.dev/), [Checkov](https://www.checkov.io/).
12. [Garak](https://github.com/NVIDIA/garak), [Microsoft PyRIT](https://github.com/Azure/PyRIT), [Promptfoo](https://www.promptfoo.dev/).
13. [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [NVD](https://nvd.nist.gov/), [FIRST EPSS](https://www.first.org/epss/), [OSV](https://osv.dev/).
14. [NIST Secure Software Development Framework (SSDF)](https://csrc.nist.gov/Projects/ssdf).
15. [PostgreSQL Release Notes](https://www.postgresql.org/docs/release/).

