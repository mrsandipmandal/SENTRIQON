# ADR-0010: Saved threat records and draft-only finding text

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 8 (Intelligence & AI)
- **Spec refs:** §6, §10.2, §10.3, §10.4, §11, §22

## Context

Phase 8 asks for CVE, KEV, EPSS, and OSV context, plus AI explanation and
remediation drafts. Exit needs source-linked context, no AI-only confirmed
findings, and redaction tests passing.

No feed is fetched here. A live fetch needs a source decision, a key rule,
a cache rule, and a worker egress rule. No outside model is called here.
The local model tool is present but has no model installed. Sending finding
text to an outside model also needs a provider decision (§25).

The safe slice follows Phases 4 to 7. The customer supplies a saved threat
file. The control plane stores it like other artifacts. A worker reads it
offline, checks its hash, and matches facts already stored. Draft text uses
stored facts only.

## Decision

1. **Saved threat file is a new artifact kind.** `threat-feed` needs a
   declared kind and a JSON object with a `records` list. The parser reads
   only named fields: id, source, title, severity, fixed score fields,
   KEV flags, OSV id, aliases, summary, and affected names. Caps stop
   large files. Text is cleaned and cut to a safe length.
2. **`threat-intel-static` is the worker adapter.** It re-checks each
   file hash. It parses the saved feed and a saved SBOM when given. It
   loads stored findings for the same tenant and target through a worker
   session. It opens no connection and runs no scan target.
3. **Match rules stay narrow.** A CVE id must appear in finding text. A
   component match needs the same name. Version counts only when both
   sides give one. A name-only match says version was not checked. A
   match is context. It never proves the weakness is present.
4. **Drafts stay drafts.** Draft text cites the finding id and the saved
   evidence hash. It lists missing proof. Severity and confidence stay as
   stored. Draft findings use low confidence. The worker does not change
   the stored finding status.
5. **Read-only API routes added.** `POST /api/v1/threat-lookup` and
   `POST /api/v1/finding-drafts` take a finding id and an optional saved
   file id. They filter by tenant. They store nothing. They confirm nothing.
6. **No config or model call in this phase.** Saved files come only from
   uploaded artifacts. A later feed or model phase adds its config rule
   and ADR update first.

## Consequences and known gaps

- No live NVD, KEV, EPSS, OSV, or GitHub Advisory fetch ran here. Saved
  records in tests are synthetic.
- No live AI model ran here. Draft text is templated from stored facts.
  It must not be read as a model result.
- EPSS stays a ranking signal. KEV stays a known-exploitation signal in
  the saved record. Neither replaces severity or proof.
- A match does not create a fixed version claim. Draft steps say to use
  the vendor advisory. No fix is deployed, committed, or pushed.
- The worker loads findings by target. Cross-target drafts need a later
  design rule before they are added.
