# Ticket 020: Preserve original and redacted derivative SHA-256 links in multi-agent readback

- **ID**: ticket-020
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (Atlas r6.55 `PILOT.md` Lane E `kontynuuj`)

## Goal and scope

Extend `operations/multi_agent_readback.py` and `operations/dockuri.json` so
multi-agent readback consolidation preserves explicit redacted-derivative vs
original artifact SHA-256 provenance links (`redactedEvidence`) and supports
optional fail-closed bundle artifact cross-checking (`bundle_artifacts`),
without equating redacted hashes to originals or altering receipt statuses.
Covers the Atlas r6.55 Lane E case (11/11 full readback vs 8 original + 3
redacted derivative compact bundle).

## Acceptance criteria

- [ ] AC-01: `consolidate_multi_agent_readback` validates optional `redactedEvidence` links fail-closed (`invalid_redacted_evidence_link`, `redacted_original_mismatch`, `redacted_hash_equals_original`, `host_path_leak_detected`), includes derivative identity in task-slot conflict checks, and exposes `redacted_derivatives` covered by `readback_digest`.
- [ ] AC-02: Optional `bundle_artifacts` cross-check distinguishes `EXACT_ORIGINAL`, `REDACTED_DERIVATIVE_LINKED`, `DERIVATIVE_HASH_MISMATCH`, `UNLINKED_HASH_MISMATCH`, and `MISSING_ARTIFACT` with `hashes_equated: false`, fails closed on unlinked/tampered/missing artifacts, never alters or promotes receipt statuses, and passes the full r6.55 11/11 vs 8+3 compact scenario.
- [ ] AC-03: `operations/dockuri.json` updates `consolidate_multi_agent_readback` schema with `bundle_artifacts`, `redacted_derivatives`, `artifact_cross_check`, and tag `r655-e` while preserving non-authority posture; all `operations/*.py` stay `< 500` lines, `ruff` passes, `unittest` passes with 0 new skips, and `./project/governance-check.sh` reports `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
