# SPDX-License-Identifier: Apache-2.0
"""Unit tests for operations/urg_markdown_receipt.py (all 6 URG Markdown schemas)."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from urg_markdown_receipt import (  # noqa: E402
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_EXT_INDEX_MARKDOWN_SCHEMA,
    URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
    URG_MARKDOWN_RECEIPT_SCHEMAS,
    URG_TEXT_GAP_MARKDOWN_SCHEMA,
    validate_urg_markdown_receipt,
)


def _md_sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _base_criterion_audit(status: str = "PASS", md: str = "# Criterion Evidence File Audit\n") -> dict:
    return {
        "schema": URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
        "valid": True,
        "status": status,
        "report_digest": "sha256:" + "1" * 64,
        "markdown_digest": _md_sha(md),
        "markdown": md,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


class UrgMarkdownReceiptTests(unittest.TestCase):
    def test_schema_registry_contains_six_schemas(self) -> None:
        self.assertEqual(len(URG_MARKDOWN_RECEIPT_SCHEMAS), 6)
        self.assertIn(URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)

    def test_all_five_prior_schemas_accept_valid_hold_receipts(self) -> None:
        rep = "sha256:" + "a" * 64
        md = "# Read-Only Report\n"
        md_sha = _md_sha(md)
        receipts = [
            {
                "schema": URG_TEXT_GAP_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": "advisory_only", "grants_execution_authority": False,
                "auto_reopen_done_cards": False, "blanket_import_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
                "promotes_criteria": 0,
            },
            {
                "schema": URG_EXT_INDEX_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": "advisory_only", "grants_execution_authority": False,
                "self_authenticating_accepted": False, "task_level_promotion_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
            },
            {
                "schema": URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": "advisory_only", "grants_execution_authority": False,
                "task_level_promotion_allowed": False, "auto_import": False,
                "acceptance_granted": False, "production_gate": "HOLD",
            },
            {
                "schema": URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "criteria_promoted": 0, "authority": "advisory_only",
                "grants_execution_authority": False, "blanket_import_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
            },
            {
                "schema": URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "readback_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": False, "execution_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
            },
        ]
        for receipt in receipts:
            with self.subTest(schema=receipt["schema"]):
                self.assertEqual(validate_urg_markdown_receipt(receipt), [])

    def test_criterion_file_audit_accepts_pass_and_unknown(self) -> None:
        for status in ("PASS", "UNKNOWN", "HOLD", "QUALIFIED"):
            with self.subTest(status=status):
                self.assertEqual(validate_urg_markdown_receipt(_base_criterion_audit(status=status)), [])

    def test_criterion_file_audit_fail_and_tamper_rejected(self) -> None:
        self.assertEqual(
            validate_urg_markdown_receipt(_base_criterion_audit(status="FAIL")),
            ["urg_markdown_receipt_failed"],
        )
        tampered = _base_criterion_audit()
        tampered["markdown"] = "# Tampered\n"
        self.assertEqual(
            validate_urg_markdown_receipt(tampered),
            ["urg_markdown_digest_mismatch"],
        )

    def test_criterion_file_audit_invalid_invariants_rejected(self) -> None:
        bad_cases = [
            ("authority_true", {"authority": True}),
            ("authority_str", {"authority": "advisory_only"}),
            ("execution_allowed_true", {"execution_allowed": True}),
            ("auto_import_true", {"auto_import": True}),
            ("acceptance_granted_true", {"acceptance_granted": True}),
            ("gate_pass", {"production_gate": "PASS"}),
            ("missing_report_digest", {"report_digest": None}),
            ("bad_report_digest", {"report_digest": "sha256:bad"}),
            ("uses_readback_digest_only", {"report_digest": None, "readback_digest": "sha256:" + "1" * 64}),
            ("bad_markdown_digest", {"markdown_digest": "sha256:nothex"}),
            ("non_str_markdown", {"markdown": 123}),
            ("valid_false", {"valid": False}),
            ("bad_bytes", {"bytes": -1}),
            ("bad_deterministic", {"deterministic": False}),
            ("unknown_status", {"status": "MAYBE"}),
        ]
        for label, overrides in bad_cases:
            with self.subTest(case=label):
                payload = dict(_base_criterion_audit(), **overrides)
                self.assertEqual(
                    validate_urg_markdown_receipt(payload),
                    ["urg_markdown_receipt_invalid"],
                )

    def test_unknown_schema_rejected(self) -> None:
        self.assertEqual(
            validate_urg_markdown_receipt({"schema": "wellmanifest.urg/unknown/v1", "valid": True}),
            ["urg_markdown_receipt_invalid"],
        )


if __name__ == "__main__":
    unittest.main()
