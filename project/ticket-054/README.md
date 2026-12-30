# Ticket 054: Add fail-closed PR Flow Health stage 1 verifier and Markdown renderer

- **ID**: ticket-054
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-30

## Goal and scope

Implement Fala 41 Part 2 (`G24`, PR Flow Health stage 1) in
`operations/pr_flow_health_report.py` as a pure-stdlib, read-only, fail-closed
verifier and deterministic Markdown renderer for
`atlas.pr-flow-health/v1-draft` and `atlas.pr-flow-health/v1` snapshots.
Enforce required `head_revision` (40-hex SHA), `observed_at`,
`source_identity`, queue-vs-failure separation, explicit `unknown_reason`,
duplicate detection, separate `ACCEPTED_INDEPENDENT` evidence + actor (never
inferred from `MERGED_SOURCE`), hygiene redaction via `_scan_payload`, and
non-authoritative `HOLD` boundaries.

`SESSION_EXECUTION_AUTHORIZATION`: authorized by the user's explicit
continuation request (`kontynuuj`). Publication proceeds only through the
declared promoted Local Validator (`autonomous-validator-proof`).

## Acceptance criteria

- [x] AC-01: `render_pr_flow_health_report()` validates envelope, required observation fields, SHA formats, duplicates, queue-vs-failure separation, `UNKNOWN` justification, and separate `ACCEPTED_INDEPENDENT` evidence + actor.
- [x] AC-02: Output preserves `status="HOLD"` when valid, all 6 non-authoritative boundary booleans `False`, deterministic ordering/Markdown/digests, and redacts hygiene findings with `<redacted>` and `source_snapshot_digest=None`.
- [x] AC-03: `operations/test_pr_flow_health_report.py` and the full `operations` unittest suite pass alongside `./project/governance-check.sh` and `wellman check`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
