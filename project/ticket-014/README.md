# Ticket 014: Support bounded multi-repo ZIP budgets in return bundle verifier

- **ID**: ticket-014
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Lift the whole-ZIP read limit in `operations/return_bundle.py` from `report_io.MAX_BYTES` (`2 MiB`) to explicit bounded multi-repo budgets (`MAX_BUNDLE_ZIP_BYTES = 32 MiB`, `MAX_BUNDLE_UNCOMPRESSED_BYTES = 64 MiB`) while preserving `report_io.MAX_BYTES` (`2 MiB`) for `manifest.json` and every individual artifact.

## Acceptance criteria

- [x] AC-01: `verify_return_bundle_zip` accepts keyword-only `max_zip_bytes` and `max_uncompressed_bytes` bounded to `1..MAX_BUNDLE_ZIP_BYTES` and `1..MAX_BUNDLE_UNCOMPRESSED_BYTES`, raising `ValueError` for invalid types/values.
- [x] AC-02: A valid multi-artifact bundle ZIP exceeding `report_io.MAX_BYTES` (`2 MiB`) verifies as `PASS`, while exceeding `max_zip_bytes` returns `FAIL` with `zip_exceeds_byte_budget` and exceeding `max_uncompressed_bytes` or per-entry `MAX_BYTES` returns `FAIL` with `zip_uncompressed_budget_exceeded` (keeping `symlink_or_io_error` for symlinks/IO errors).
- [x] AC-03: Full test suite passes (`pytest -p no:cacheprovider -q`: 62 passed, 3 skipped, 57 subtests passed), including the 500-line operations module guard.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
