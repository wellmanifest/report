# Ticket 015: Add read-only DockURI operations manifest for Report v2 and return bundles

- **ID**: ticket-015
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

`SESSION_EXECUTION_AUTHORIZATION`: User requested continuation from Atlas
r6.48 (`readback/registry-gaps.json`: `GAP-REG-BUNDLE-007`,
`GAP-REG-VALIDATE-RETURN-008`, `integration` workstream).

Scope (repo-relative):
- `operations/dockuri.json`: closed read-only DockURI manifest (`wellmanifest.dockuri/manifest/v1`, `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`) declaring 3 pure/read operations (`validate_report_v2`, `build_return_bundle_manifest`, `verify_return_bundle_zip`) bound to existing callables under `operations/`.
- `operations/test_dockuri_manifest.py`: strict JSON (`report_io.decode`), secret-free, schema/authority, bounded ZIP budget fields, and dynamic `runtimeRef` callable tests.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares 3 unique `proc://wellmanifest-report/.../v1` pure/read operations with closed input/output schemas and `grants_execution_authority: false`.
- [x] AC-02: `verify_return_bundle_zip` exposes bounded `max_zip_bytes` and `max_uncompressed_bytes` integer inputs.
- [x] AC-03: Every `runtimeRef` resolves to a live callable under `operations/`.
- [x] AC-04: `pytest`, `./project/governance-check.sh`, and `wellman check` pass.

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
