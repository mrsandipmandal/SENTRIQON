# ADR-0019: PDF report renderer — built-in Helvetica, no external binary

- **Status:** Implemented 2026-12-12
- **Date:** 2026-12-12
- **Phase:** Phase 9 report formats (§15.3)
- **Spec refs:** §15.3, ADR-0011

## Context

Phase 9 shipped json/html/sarif/csv. PDF stayed out because the plan
named the renderer choice a §25 decision. The remaining-work plan
(Phase 5 step 5) asks for PDF with the renderer as the decision.

## Decision

Render the PDF in-process with the PDF built-in Helvetica font
(``scanning/pdf.py``). No external renderer binary, no network, no
font file to ship.

- Non-ASCII text becomes ``?``. The authoritative formats remain
  json and html, which carry full Unicode.
- The PDF is written from the same stored document as the other
  formats. It adds no finding and no coverage claim.

## Consequences

- PDF works on any host with a plain Python install; there is no new
  deployment prerequisite.
- Customers who need Unicode-exact PDFs should use the html format
  or print from a browser until a richer renderer is chosen.
