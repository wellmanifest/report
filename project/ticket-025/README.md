# Ticket 025: add-incremental-readback-lineage-qualifier

- **ID**: ticket-025
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `operations/incremental_readback.py` (`wellmanifest.report/incremental-readback-qualification/v1`) and `operations/test_incremental_readback.py` implementing Atlas r6.64 `READBACK-EFFICIENCY.md` without touching `operations/dockuri.json`, `operations/test_dockuri_manifest.py`, or leftover `ticket-024`.

## Acceptance criteria

- [x] AC-01: All 5 shadow cases (duplicate archive, recompressed equivalent, wrong base + `request_full_snapshot`, inherited vs fresh receipts, stale version) and separate-lineage rejection pass.
- [x] AC-02: Projection parity, unsafe paths, unverified accepted counts, security scans, and determinism pass with `production_gate: "HOLD"`.
