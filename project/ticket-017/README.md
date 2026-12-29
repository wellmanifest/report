# Ticket 017: Add multi-agent consolidated readback receipt verifier and DockURI URI

- **ID**: ticket-017
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user request `Scope-Ecosystem-Atlas-r6.53-20261229-114457Z/development/PLAN.md kontynuuj`)

## Goal and scope

Implement a pure, fail-closed, non-authoritative multi-agent readback receipt
consolidator (`operations/multi_agent_readback.py`) for Scope Ecosystem Atlas
r6.53 P4 (`r6.52/MULTI-AGENT-READBACK.md`), register
`proc://wellmanifest-report/consolidate-multi-agent-readback/v1` in
`operations/dockuri.json`, and add unit tests in
`operations/test_multi_agent_readback.py` and
`operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [ ] AC-01: `consolidate_multi_agent_readback` validates closed receipt schema, cycle identity (`release`, `revision`, `deltaSha`), secret/host-path hygiene, `evidenceSha256` on `MERGED`/`TESTED`/`ACCEPTED`, and independent `verifierActor` on `ACCEPTED`.
- [ ] AC-02: Exact `eventId` duplicates are deduplicated; conflicting `eventId` or `(repo, ticketRef, head)` receipts preserve BOTH records in `conflicts` and fail closed (`receipt_conflict`); partial coverage returns `UNKNOWN` or `PARTIAL_READBACK` explicitly without fabricating completion.
- [ ] AC-03: `operations/dockuri.json` declares `proc://wellmanifest-report/consolidate-multi-agent-readback/v1` (`effects: ["pure"]`, closed schemas, `grants_execution_authority: false`) and all `operations/test_*.py` tests pass (including `< 500` line limit).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
