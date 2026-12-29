# Ticket 019: Validate URG criterion gap and file audit reports in return bundles

- **ID**: ticket-019
- **Owner**: codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-29

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the user request to continue Atlas r6.54, priorities A and E. Validate embedded URG criterion reports offline inside the existing Report return-package validator. Preserve the source verdict and the separation between package checks and independent acceptance.

## Acceptance criteria

- [x] AC-01: Check both v1alpha1 shapes, canonical digests, counts, identity, statuses and non-authority. Reject malformed or inconsistent data.
- [x] AC-02: Exercise intact and altered ZIP payloads, incomplete coverage and the existing package contracts without executing referenced artifacts.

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
