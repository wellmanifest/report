# Ticket 050: add-apifit-compat-gate-regression-matrix-renderer

- **ID**: ticket-050
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-30

## Goal and scope

Add `operations/compat_gate_report.py` implementing a pure stdlib, fail-closed validator and deterministic, hygiene-redacted Markdown regression matrix renderer (`wellmanifest.report/compat-gate-markdown/v1`) for `semcod.apifit.premerge-compat-gate/v1` reports, plus standalone unit tests in `operations/test_compat_gate_report.py`.

Scope is strictly disjoint from stale `ticket-024`: `operations/dockuri.json` and `operations/test_dockuri_manifest.py` are not modified.

All outputs preserve non-authoritative HOLD invariants: `authority: "advisory_only"`, `auto_apply_allowed: false`, `execution_allowed: false`, `auto_import: false`, `acceptance_granted: false`, `production_gate: "HOLD"`.

## Acceptance criteria

- [x] AC-01: `render_compat_gate_report` validates canonical SHA-256 digest, schema, authority invariants, endpoint metadata, matrix rows, summary counts, and gate decision consistency fail-closed; redacts metadata, matrix rows, and findings on hygiene hits (`RPT-HYGIENE-001`); passes all unit tests, `ruff`, `governance-check.sh`, and live cross-repo `semcod/apifit` piping checks.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
