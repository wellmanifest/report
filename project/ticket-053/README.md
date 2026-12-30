# Ticket 053: Support not_run statuses in Atlas gate register verifier

- **ID**: ticket-053
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-30

## Goal and scope

Implement Fala 41 support for `NOT_RUN` / `NOT_RUN_*` statuses (such as
`NOT_RUN`, `NOT_RUN_REAL_HOST`, and `NOT_RUN_NATIVE` in Atlas `r6.82`) in
`operations/gate_register_report.py` under a dedicated `not_run` category while
tightening status matching to exact-or-underscore prefixes
(`_has_allowed_status_prefix`). `NOT_RUN*` remains non-passing so downstream
dependents are blocked and claiming `PASS`/`READY`/`ACCEPTED` over a direct or
transitive `NOT_RUN*` dependency fails closed with `RPT-GATE-001`.

`SESSION_EXECUTION_AUTHORIZATION`: authorized by the user's explicit
continuation request (`kontynuuj`). Publication proceeds only through the
declared promoted Local Validator (`autonomous-validator-proof`).

## Acceptance criteria

- [x] AC-01: `operations/gate_register_report.py` maps `NOT_RUN` / `NOT_RUN_*` to `counts_by_category["not_run"]`, rejects foreign and prefix-spoofed statuses (`BLOCKED`, `SKIPPED`, `OPEN`, `NOT_RUNNING`, `PASSABLE`, `HOLDING`, `UNKNOWNX`), and keeps `NOT_RUN*` non-passing blockers with `HOLD` authority boundaries.
- [x] AC-02: `operations/test_gate_register_report.py` verifies `NOT_RUN` variants, direct/transitive dependency blocking, foreign/spoofed status rejection, and a 26-gate `r6.82`-shaped distribution.
- [x] AC-03: Full `operations` unittest suite passes, live read-only checks on `r6.81` (`20` gates) and `r6.82` (`26` gates: `3/0/12/3/4/1/3`) return `valid=True` and `status=HOLD`, and `./project/governance-check.sh` plus `wellman check` pass with `0` errors.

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
