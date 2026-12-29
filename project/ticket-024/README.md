# Ticket 024: Add read-only Markdown artifact receipt validator and DockURI entry

- **ID**: ticket-024
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user requested continuing Atlas r6.57 deliverables with `cotutorial` for decisions and operations)

## Goal and scope

Implement Atlas r6.56/r6.57 `MARKDOWN-ARTIFACTS.md` (*"Report validate receipt"*): add pure
read-only `operations/markdown_artifact_receipt.py:validate_markdown_artifact_receipt`, unit
tests in `operations/test_markdown_artifact_receipt.py`, and register the 8th catalog entry
`proc://wellmanifest-report/validate-markdown-artifact-receipt/v1` in `operations/dockuri.json`.

## Acceptance criteria

- [x] AC-01: `operations/markdown_artifact_receipt.py` independently validates `markdown-artifact-index/v1` receipts (canonical `index_digest`, HOLD invariants, `executed: false`, byte spans, SHA-256 hashes, duplicate IDs, optional bindings/allowlist, secret/host-path/PAN scans), with all tests in `operations/test_markdown_artifact_receipt.py` passing.
- [x] AC-02: `ruff check`, full `operations/` test suite, `wellman check`, and `./project/governance-check.sh` pass with 0 errors.
