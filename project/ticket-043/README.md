# Ticket 043: align-urg-markdown-receipt-unit-test-statuses

- **ID**: ticket-043
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Align stale flat-whitelist assertions in `operations/test_urg_markdown_receipt.py` to exact schema-local statuses (`PASS` for `evidence-gaps-readback-markdown/v1alpha1`; `PASS`/`UNKNOWN` for `criterion-evidence-file-audit-markdown/v1alpha1` and `criterion-evidence-gaps-markdown/v1alpha1`) ahead of `ticket-042`.

## Acceptance criteria

- [x] AC-01: Unit suite and governance check pass on `ticket-043`.

## Verification evidence

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'`: verified green after edit (run pre-commit).
- `./project/governance-check.sh`: verified `GOV-PASS` pre-commit.
- Note: test alignment only; not independent approval, deployment, or formal acceptance (`0/564`, `HOLD`).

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
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
