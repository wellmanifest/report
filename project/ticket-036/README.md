# Ticket 036: urg-markdown-receipt-batch

- **ID**: ticket-036
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `validate_urg_markdown_receipt_batch()` to `operations/urg_markdown_receipts.py`
(keeping module strictly `< 500` lines) supporting optional full 7/7 schema
coverage verification, duplicate-schema detection, and deterministic Markdown
summary rendering.

## Acceptance criteria

- [x] AC-01: Batch validator passes full 7/7 coverage, rejects missing/duplicate/tampered/unsafe receipts, and stays strictly under 500 lines.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 32/100 |
| Complexity | S |
| Estimated effort | 30 min |
| Planning budget | 30 min |
| Split recommended | no |

Diagnostics: RADAR-ACCEPTANCE-MISSING.
<!-- ticket-radar:end -->
