# Ticket 031: Validate URG `planfile-gap-priority` Markdown receipt schema

- **ID**: ticket-031
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Register the 4th URG Markdown receipt schema `wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1` (shipped in `wellmanifest/urg#32/#33`) in `operations/return_package_validator.py`, keeping `< 500` lines and fail-closed rejection (`urg_unsupported_schema`) for unknown URG schemas.

## Changes

- `operations/return_package_validator.py`: added `URG_GAP_PRIORITY_MARKDOWN_SCHEMA` to `URG_MARKDOWN_RECEIPT_SCHEMAS`, enforcing `blanket_import_allowed: false`, `criteria_promoted == 0`, `authority: advisory_only`, `production_gate: HOLD`, non-authority flags, and optional inline `markdown` SHA-256 verification.
- `operations/test_return_package_validator.py`: added `test_urg_planfile_gap_priority_markdown_receipt_validation` covering valid inline receipt (`PASS`/`HOLD`), `criteria_promoted: 1`, `blanket_import_allowed: true`, and tampered inline `markdown` (`urg_markdown_digest_mismatch`).

## Acceptance criteria

- [x] AC-01: All 4/4 URG Markdown receipt schemas validated fail-closed; unknown schemas remain `urg_unsupported_schema`; module remains under 500 lines.

## Verification

- `wc -l operations/return_package_validator.py operations/test_return_package_validator.py` → `493`, `485` (both `< 500`)
- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'` → `Ran 121 tests in 1.545s, OK (skipped=3)`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh` → `GOV-PASS: passed (0 errors, 0 warnings)`
- `wellman check` → `0 error(s)` (pre-existing warnings only)
