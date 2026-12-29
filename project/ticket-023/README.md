# Ticket 023: Return the declared DockURI findings object for criterion reports

- **ID**: ticket-023
- **Owner**: codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-29

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the request to continue Atlas r6.56. Correct the read-only Report operation used by CoTutorial and URIProcess. Keep the existing URI and package validation behavior.

## Acceptance criteria

- [x] AC-01: The declared runtime returns exactly one findings array for valid and invalid payloads.
- [x] AC-02: Existing direct Python callers retain the list result. A digest mismatch is preserved through DockURI.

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
| Estimated effort | 50 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
