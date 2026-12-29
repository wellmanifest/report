# Ticket 026: Validate URG Markdown receipt schemas in return package validator

- **ID**: ticket-026
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VERIFY
- **Created**: 2026-12-29

## Goal and scope

Close the cross-repo return-bundle validation gap found during Atlas `r6.63` (r3) readback: register `wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1` and `wellmanifest.urg/external-source-index-verification-markdown/v1alpha1` as fail-closed, non-authoritative schemas in `operations/return_package_validator.py` while keeping unknown future `wellmanifest.urg/*` schemas rejected with `urg_unsupported_schema`.

## Changes

- `operations/return_package_validator.py`: added stdlib-only `_validate_urg_markdown_receipt` enforcing `valid: true`, allowed statuses (`PASS`, `HOLD`, `UNKNOWN`, `QUALIFIED`; `FAIL` → `urg_markdown_receipt_failed`), `sha256:` digests, `authority: advisory_only`, `production_gate: HOLD`, non-promotion/non-authority flags, optional sidecar checks (`bytes`, `deterministic`), and inline `markdown` SHA-256 verification (`urg_markdown_digest_mismatch`). Module stays at `497` lines (`< 500`).
- `operations/test_return_package_validator.py`: added unit tests for inline + sidecar valid receipts, tampered inline Markdown, failed status, and authority/HOLD invariant violations.

## Acceptance criteria

- [x] AC-01: Both URG Markdown receipt schemas validated fail-closed; unknown schemas remain `urg_unsupported_schema`; module remains under 500 lines.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'` → `Ran 118 tests in 1.172s, OK (skipped=3)`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh` → `GOV-PASS: passed (0 errors, 0 warnings)`
- `wellman check` → `0 error(s), 3 warning(s)` (pre-existing `ticket-010`, expected dirty `ticket-026`, host validator scanner notice)
