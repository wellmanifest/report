# Ticket 016: Add composite return-package validator and DockURI URI for GAP-REG-VALIDATE-RETURN-008

- **ID**: ticket-016
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user request `kontynuuj` continuing Scope Ecosystem Atlas r6.50)

## Goal and scope

Implement a generic, read-only, fail-closed composite return-package validator
(`operations/return_package_validator.py`) for `GAP-REG-VALIDATE-RETURN-008`
that combines:

1. Return-bundle manifest and ZIP SHA-256 verification (`operations/return_bundle.py:verify_return_bundle_zip`).
2. Scope secret/host-path leak audit and `wellmanifest.scope/visibility/v1` / `wellmanifest.scope/export/v1` checks.
3. Report manifest conformance validation (`operations/conformance.py:validate`, covering Report v2 / v1 / acceptance).
4. URG `wellmanifest.urg/gap/v1alpha2` and `wellmanifest.urg/assessment/v1alpha1` structural validation.

Register `proc://wellmanifest-report/validate-return-package/v1` in
`operations/dockuri.json` with `grants_execution_authority: false` and add unit
tests in `operations/test_return_package_validator.py` and
`operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [ ] AC-01: `validate_return_package` validates bundle manifest/digests, Scope secret/visibility/export rules, Report v2 conformance, and URG v1alpha2/v1alpha1 records fail-closed with explicit `NOT_PRESENT` / `NOT_RUN` honesty and non-authoritative flags (`execution_allowed: false`, `auto_import: false`, `acceptance_granted: false`, `production_gate: HOLD`).
- [ ] AC-02: `operations/dockuri.json` declares `proc://wellmanifest-report/validate-return-package/v1` with `effects: ["read"]`, closed input/output schemas, and callable `runtimeRef`.
- [ ] AC-03: All tests under `operations/test_*.py` pass without modifying existing `report_io.py`, `return_bundle.py`, `conformance.py`, schemas, or `VERSION`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
