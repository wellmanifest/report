# Ticket 046: support-10th-urg-gap-definition-markdown-schema

- **ID**: ticket-046
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Add the 10th URG Markdown schema `wellmanifest.urg/gap-definition-markdown/v1alpha1` (from `wellmanifest/urg#44/#45` `2611595`) across `operations/urg_markdown_receipts.py`, `operations/urg_markdown_receipt.py`, and `operations/return_package_validator.py` (reaching 10/10 Markdown, 14/14 total URG schema parity while keeping all `operations/*.py < 500` lines).

## Acceptance criteria

- [x] AC-01: Operations unit tests, `< 500` line module check, and `GOV-PASS` pass.

## Verification evidence

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'`: run pre-commit.
- `./project/governance-check.sh`: run pre-commit.
- Note: local tests are not independent approval, deployment, or formal Atlas acceptance (`0/564`, `HOLD`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 64 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
