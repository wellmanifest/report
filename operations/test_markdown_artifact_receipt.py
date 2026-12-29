# SPDX-License-Identifier: Apache-2.0
"""Unit tests for read-only Markdown artifact receipt validator (Atlas r6.57)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from typing import Any

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from markdown_artifact_receipt import (
    INPUT_RECEIPT_SCHEMA,
    MARKDOWN_RECEIPT_VERDICT_SCHEMA,
    validate_markdown_artifact_receipt,
)
from return_bundle import canonical_sha256

SHA_DOC = "a" * 64
SHA_SEC = "b" * 64
SHA_BLK = "c" * 64
SHA_SEM = "d" * 64


def _make_receipt(
    *,
    status: str = "INDEXED",
    valid: bool = True,
    findings: list[str] | None = None,
    block_executed: bool = False,
    reg_ref: str | None = "proc://wellmanifest-scope/criterion-readback/v1",
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": INPUT_RECEIPT_SCHEMA,
        "valid": valid,
        "status": status,
        "doc_id": "doc-r657",
        "revision": "rev-1",
        "source_ref": "urn:doc:r657:demo",
        "doc_raw_sha256": f"sha256:{SHA_DOC}",
        "byte_length": 120,
        "line_count": 6,
        "sections": [
            {
                "source_order": 1,
                "level": 1,
                "label": "Overview",
                "artifact_id": "sec-overview",
                "id_source": "trailing_anchor",
                "parent_id": "doc-r657",
                "line_start": 1,
                "line_end": 1,
                "byte_start": 0,
                "byte_end": 26,
                "raw_sha256": f"sha256:{SHA_SEC}",
            }
        ],
        "blocks": [
            {
                "source_order": 2,
                "artifact_id": "blk-spec",
                "id_source": "info_string",
                "parent_id": "sec-overview",
                "kind": "markpact:spec",
                "media": "application/json",
                "line_start": 2,
                "line_end": 4,
                "byte_start": 26,
                "byte_end": 120,
                "raw_sha256": f"sha256:{SHA_BLK}",
                "semantic_sha256": f"sha256:{SHA_SEM}",
                "registry_ref": reg_ref,
                "registry_ref_status": "VALID" if reg_ref else None,
                "metadata": {},
                "executed": block_executed,
            }
        ],
        "registry_refs": (
            [
                {
                    "ref": reg_ref,
                    "artifact_id": "blk-spec",
                    "source_order": 2,
                    "status": "VALID",
                }
            ]
            if reg_ref
            else []
        ),
        "findings": list(findings) if findings is not None else [],
    }
    return {
        **body,
        "index_digest": "sha256:" + canonical_sha256(body),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "auto_execute": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _assert_hold(test: unittest.TestCase, verdict: dict[str, Any]) -> None:
    test.assertEqual(verdict["schema"], MARKDOWN_RECEIPT_VERDICT_SCHEMA)
    test.assertEqual(verdict["authority"], "advisory_only")
    test.assertIs(verdict["execution_allowed"], False)
    test.assertIs(verdict["auto_import"], False)
    test.assertIs(verdict["acceptance_granted"], False)
    test.assertEqual(verdict["production_gate"], "HOLD")
    test.assertEqual(len(verdict["verdict_digest"]), 64)


class MarkdownArtifactReceiptValidatorTests(unittest.TestCase):
    def test_valid_indexed_receipt_passes_with_deterministic_digest(self) -> None:
        rec = _make_receipt()
        v1 = validate_markdown_artifact_receipt(
            rec,
            expected_doc_id="doc-r657",
            expected_doc_raw_sha256=SHA_DOC,
            expected_revision="rev-1",
            allowed_registry_refs=["proc://wellmanifest-scope/criterion-readback/v1"],
            require_indexed=True,
        )
        v2 = validate_markdown_artifact_receipt(
            copy.deepcopy(rec),
            expected_doc_id="doc-r657",
            expected_doc_raw_sha256=f"sha256:{SHA_DOC}",
            expected_revision="rev-1",
            allowed_registry_refs=["proc://wellmanifest-scope/criterion-readback/v1"],
            require_indexed=True,
        )
        self.assertTrue(v1["valid"])
        self.assertEqual(v1["status"], "PASS")
        self.assertEqual(v1["findings"], [])
        self.assertEqual(v1["verdict_digest"], v2["verdict_digest"])
        _assert_hold(self, v1)

    def test_valid_hold_receipt_and_require_indexed_enforcement(self) -> None:
        rec = _make_receipt(status="HOLD", valid=False, findings=["unresolved_registry_ref"])
        soft = validate_markdown_artifact_receipt(rec, require_indexed=False)
        self.assertTrue(soft["valid"])
        self.assertEqual(soft["status"], "HOLD")
        _assert_hold(self, soft)

        strict = validate_markdown_artifact_receipt(rec, require_indexed=True)
        self.assertFalse(strict["valid"])
        self.assertEqual(strict["status"], "FAIL")
        self.assertIn("receipt_not_indexed", strict["findings"])
        _assert_hold(self, strict)

    def test_tampered_index_digest_fails_closed(self) -> None:
        rec = _make_receipt()
        rec["byte_length"] = 121
        verdict = validate_markdown_artifact_receipt(rec)
        self.assertFalse(verdict["valid"])
        self.assertEqual(verdict["status"], "FAIL")
        self.assertIn("index_digest_mismatch", verdict["findings"])
        _assert_hold(self, verdict)

    def test_authority_escalation_and_block_execution_fail_closed(self) -> None:
        rec_auth = _make_receipt()
        rec_auth["grants_execution_authority"] = True
        rec_auth["production_gate"] = "RELEASE"
        v_auth = validate_markdown_artifact_receipt(rec_auth)
        self.assertFalse(v_auth["valid"])
        self.assertIn("authority_escalation_detected", v_auth["findings"])

        rec_exec = _make_receipt(block_executed=True)
        v_exec = validate_markdown_artifact_receipt(rec_exec)
        self.assertFalse(v_exec["valid"])
        self.assertIn("block_execution_detected", v_exec["findings"])
        _assert_hold(self, v_exec)

    def test_out_of_bounds_span_and_duplicate_id_fail_closed(self) -> None:
        rec = _make_receipt()
        rec["blocks"][0]["byte_end"] = 999
        rec["blocks"][0]["artifact_id"] = "sec-overview"
        verdict = validate_markdown_artifact_receipt(rec)
        self.assertFalse(verdict["valid"])
        self.assertIn("invalid_span_or_hash", verdict["findings"])
        self.assertIn("duplicate_artifact_id", verdict["findings"])
        _assert_hold(self, verdict)

    def test_expected_bindings_and_registry_allowlist_fail_closed(self) -> None:
        rec = _make_receipt()
        verdict = validate_markdown_artifact_receipt(
            rec,
            expected_doc_id="other-doc",
            expected_doc_raw_sha256="f" * 64,
            expected_revision="rev-2",
            allowed_registry_refs=["proc://example/only-allowed/v1"],
        )
        self.assertFalse(verdict["valid"])
        self.assertIn("doc_id_mismatch", verdict["findings"])
        self.assertIn("doc_raw_sha256_mismatch", verdict["findings"])
        self.assertIn("revision_mismatch", verdict["findings"])
        self.assertIn("disallowed_registry_ref", verdict["findings"])
        _assert_hold(self, verdict)

    def test_secret_and_host_path_leak_fail_closed(self) -> None:
        rec = _make_receipt()
        rec["source_ref"] = "s" + "k-" + ("z" * 24)
        rec["sections"][0]["label"] = "/" + "home" + "/alice/secret.md"
        verdict = validate_markdown_artifact_receipt(rec)
        self.assertFalse(verdict["valid"])
        self.assertIn("secret_pattern_detected", verdict["findings"])
        self.assertIn("host_path_leak", verdict["findings"])
        _assert_hold(self, verdict)

    def test_non_mapping_receipt_fails_closed(self) -> None:
        verdict = validate_markdown_artifact_receipt("not-a-dict")  # type: ignore[arg-type]
        self.assertFalse(verdict["valid"])
        self.assertEqual(verdict["status"], "FAIL")
        self.assertIn("invalid_receipt_schema", verdict["findings"])
        _assert_hold(self, verdict)


if __name__ == "__main__":
    unittest.main()
