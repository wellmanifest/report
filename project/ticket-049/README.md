# Ticket 049: prepare-dynamic-urg-schema-count-in-receipts-test

- **ID**: ticket-049
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Derive expected schema counts dynamically from `SUPPORTED_URG_MARKDOWN_SCHEMAS`
and populate `evidence_id` when required in
`operations/test_urg_markdown_receipts.py` ahead of `ticket-048` (11th URG
Markdown schema `wellmanifest.urg/evidence-record-markdown/v1alpha1`).

## Acceptance criteria

- [x] AC-01: `operations/test_urg_markdown_receipts.py` passes on current `main` (10 schemas) and stays compatible with 11+ schemas; `operations/*.py` files remain `< 500` lines; unit tests and `./project/governance-check.sh` pass.

## Authority boundary

- `authority`: `advisory_only`
- `execution_allowed`: `false`
- `auto_import`: `false`
- `acceptance_granted`: `false`
- `production_gate`: `HOLD`
