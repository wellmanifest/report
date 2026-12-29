# Ticket 032: Validate URG `evidence-gaps-readback` Markdown receipt schema

- **ID**: ticket-032
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Register the 5th URG Markdown receipt schema `wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1` (shipped in `wellmanifest/urg#34/#35`) in `operations/return_package_validator.py`, keeping both validator and test modules under 500 lines and preserving `urg_unsupported_schema` for unknown schemas.

## Changes

- `operations/return_package_validator.py`: added `URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA` to `URG_MARKDOWN_RECEIPT_SCHEMAS`, enforcing `readback_digest` (`sha256:64-hex`), `authority: false`, `execution_allowed: false`, `auto_import: false`, `acceptance_granted: false`, `production_gate: HOLD`, and optional inline `markdown` SHA-256 verification.
- `operations/test_return_package_validator.py`: added `test_urg_evidence_gaps_readback_markdown_receipt_validation` covering valid inline receipt (`PASS`/`HOLD`), `authority: true`, `execution_allowed: true`, and tampered inline `markdown` (`urg_markdown_digest_mismatch`).

## Acceptance criteria

- [x] AC-01: All 5/5 URG Markdown receipt schemas validated fail-closed; unknown schemas remain `urg_unsupported_schema`; both modules remain under 500 lines.

## Verification

- `wc -l operations/return_package_validator.py operations/test_return_package_validator.py` → `499`, `464` (both `< 500`)
- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'` → `Ran 126 tests in 1.403s, OK (skipped=3)`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh` → `GOV-PASS: passed (0 errors, 0 warnings)`
- `wellman check` → `0 error(s)` (pre-existing warnings only)
