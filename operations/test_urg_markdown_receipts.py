# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/urg_markdown_receipts.py (all 7/7 URG Markdown schemas)."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from urg_markdown_receipts import (
    SUPPORTED_URG_MARKDOWN_SCHEMAS,
    URG_MARKDOWN_RECEIPT_VALIDATION_SCHEMA,
    validate_urg_markdown_receipt,
)

SHA_A = "sha256:" + ("a" * 64)


def _sample_receipt(schema: str, *, markdown: str = "# Sample\n") -> dict:
    spec = SUPPORTED_URG_MARKDOWN_SCHEMAS[schema]
    md_sha = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": schema,
        "valid": True,
        "status": sorted(spec["statuses"])[0],
        spec["digest_key"]: SHA_A,
        "markdown_digest": md_sha,
        "markdown": markdown,
        **spec["constants"],
    }


class UrgMarkdownReceiptsTests(unittest.TestCase):
    def test_all_seven_schemas_pass_and_report_is_deterministic(self) -> None:
        self.assertEqual(len(SUPPORTED_URG_MARKDOWN_SCHEMAS), 7)
        for schema in sorted(SUPPORTED_URG_MARKDOWN_SCHEMAS):
            rec = _sample_receipt(schema)
            res1 = validate_urg_markdown_receipt(rec)
            res2 = validate_urg_markdown_receipt(rec)
            self.assertEqual(res1, res2)
            self.assertEqual(res1["schema"], URG_MARKDOWN_RECEIPT_VALIDATION_SCHEMA)
            self.assertTrue(res1["valid"], f"{schema}: {res1['findings']}")
            self.assertEqual(res1["status"], "PASS")
            self.assertTrue(res1["markdown_verified"])
            self.assertEqual(res1["authority"], "advisory_only")
            self.assertIs(res1["execution_allowed"], False)
            self.assertIs(res1["auto_import"], False)
            self.assertIs(res1["acceptance_granted"], False)
            self.assertEqual(res1["production_gate"], "HOLD")

    def test_tampered_markdown_unknown_schema_and_authority_violation(self) -> None:
        schema = "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1"
        rec = _sample_receipt(schema)

        tampered = validate_urg_markdown_receipt({**rec, "markdown": "# Tampered\n"})
        self.assertFalse(tampered["valid"])
        self.assertIn("markdown_digest_mismatch", tampered["findings"])

        unknown = validate_urg_markdown_receipt({"schema": "wellmanifest.urg/unknown/v1"})
        self.assertFalse(unknown["valid"])
        self.assertIn("urg_unsupported_schema", unknown["findings"])

        elevated = validate_urg_markdown_receipt(
            {**rec, "acceptance_granted": True, "production_gate": "GO"}
        )
        self.assertFalse(elevated["valid"])
        self.assertIn("authority_violation", elevated["findings"])

        promoted = validate_urg_markdown_receipt({**rec, "criteria_promoted": 1})
        self.assertFalse(promoted["valid"])
        self.assertIn("authority_violation", promoted["findings"])

    def test_security_scans_fail_closed(self) -> None:
        schema = "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1"
        for unsafe, code in (
            ("s" + "k-" + ("Z" * 24), "secret_pattern_detected"),
            ("/h" + "ome/alice/urg", "host_path_leak"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            rec = _sample_receipt(schema, markdown=f"# Doc\n{unsafe}\n")
            res = validate_urg_markdown_receipt(rec)
            self.assertFalse(res["valid"])
            self.assertIn(code, res["findings"])


if __name__ == "__main__":
    unittest.main()
