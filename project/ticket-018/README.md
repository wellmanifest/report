# Ticket 018: Disambiguate Report return-package DockURI ID and URI

- **ID**: ticket-018
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (Atlas r6.54 `PILOT.md` Lane C `kontynuuj`)

## Goal and scope

Resolve the bare logical-name collision on `validate_return_package` at the
Report source contract (`operations/dockuri.json`) by renaming the DockURI
operation ID/name to `validate_report_return_package` and URI to
`proc://wellmanifest-report/validate-report-return-package/v1`, keeping the
Python `runtimeRef` unchanged (`operations/return_package_validator.py:validate_return_package`)
and explicitly stating non-equivalence with
`wellmanifest-validation-attestation:validate_attestation_return_package`.
Update `operations/test_dockuri_manifest.py` with collision-removal assertions
and a synthetic smoke invocation.

## Acceptance criteria

- [ ] AC-01: `operations/dockuri.json` declares `id`/`name` `validate_report_return_package` and URI `proc://wellmanifest-report/validate-report-return-package/v1`, removes bare `validate_return_package`, preserves `runtimeRef`, `effects: ["read"]`, closed schemas, `grants_execution_authority: false`, and `production_gate: "HOLD"`.
- [ ] AC-02: `operations/test_dockuri_manifest.py` asserts absence of `validate_return_package`, verifies the new contract metadata and `canonical-provider-report` tag, and executes a zero-skip synthetic smoke invocation via the resolved `runtimeRef`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
