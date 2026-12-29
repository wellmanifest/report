# Ticket 027: Validate URG evidence-join Markdown receipt schema in return package validator

- **ID**: ticket-027
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Register `wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1` (shipped in `wellmanifest/urg#30/#31`) in `operations/return_package_validator.py`, preserving `< 500` lines and fail-closed rejection (`urg_unsupported_schema`) for unknown URG schemas.

## Changes

- `operations/return_package_validator.py`: added `URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA` to `URG_MARKDOWN_RECEIPT_SCHEMAS` and enforced `task_level_promotion_allowed: false`, `authority: advisory_only`, `production_gate: HOLD`, non-authority flags, and optional inline `markdown` SHA-256 verification. Module is `499` lines (`< 500`).
- `operations/test_return_package_validator.py`: added `test_urg_evidence_join_markdown_receipt_validation` covering valid inline receipt (`PASS`/`HOLD`), `task_level_promotion_allowed: true` (`urg_markdown_receipt_invalid`), and tampered inline `markdown` (`urg_markdown_digest_mismatch`).

## Acceptance criteria

- [x] AC-01: `wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1` validated fail-closed; unknown schemas remain `urg_unsupported_schema`; module remains under 500 lines.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'` → `Ran 119 tests in 2.182s, OK (skipped=3)`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh` → `GOV-PASS: passed (0 errors, 0 warnings)`
- `wellman check` → `0 error(s)` (pre-existing `ticket-010`, expected dirty `ticket-027`, host validator scanner notice)
