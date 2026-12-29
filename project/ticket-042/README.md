# Ticket 042: enforce-schema-local-urg-markdown-statuses

- **ID**: ticket-042
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Fix Atlas `r6.67` P0 cross-schema URG Markdown status validation in `operations/urg_markdown_receipt.py` by reusing `SUPPORTED_URG_MARKDOWN_SCHEMAS` from `operations/urg_markdown_receipts.py` to enforce exact schema-local status enums (`RESOLVED_ADVISORY`, `VERIFIED`, `QUALIFIED`, `READY_FOR_PROPOSAL`, `PASS`, `UNKNOWN`, lifecycle states, assessment states) with no broad cross-schema whitelist. Depends on `ticket-043` (`#43`, `14060e17a45cb62ca4d1df8fd4e40ca60e3b5b3c`), which aligned the 3 stale flat-whitelist assertions in `operations/test_urg_markdown_receipt.py`.

## Acceptance criteria

- [x] AC-01: Operations unit tests, `< 500` line module checks, and `GOV-PASS` pass on `ticket-042`.

## Verification evidence

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py'`: run pre-commit after fast-forward onto `14060e17a45cb62ca4d1df8fd4e40ca60e3b5b3c`.
- All `operations/*.py` strictly `< 500` lines.
- `./project/governance-check.sh`: `GOV-PASS` pre-commit.
- Note: local tests and governance checks are not independent Validator approval, deployment, or formal Atlas acceptance (`0/564`, `HOLD`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 58 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
