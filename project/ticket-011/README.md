# Ticket 011: Report manifest v2 bound to the Docs delivery plan (WDR-02)

- **ID**: ticket-011
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-27

## Goal and scope

Requested on 2026-12-27 as WDR-02: new reports must not depend on the embedded
Docs 0.1.1 policy, historical manifests must keep their result, and Docs stays
the only owner of placement rules.

## Acceptance criteria

- [x] AC-01: Manifest v2 carries the Docs plan and has no policy copy.
- [x] AC-02: The real Docs 0.7.0 checker accepts a compact report and refuses a forged plan.
- [x] AC-03: The result for all 111 tracked `*.report.json` files in the local fleet is unchanged.
- [x] AC-04: PASS, FAIL, SKIP, NOT_RUN, real, simulated and blocked are distinct.
- [ ] AC-05: Independent review of the exact head.
- [ ] AC-06: This repository adopts a Docs revision newer than 0.1.1 (governance workstream).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 80 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
