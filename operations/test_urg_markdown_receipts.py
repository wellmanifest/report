# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/urg_markdown_receipts.py (all 8/8 URG Markdown schemas)."""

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
    URG_MARKDOWN_RECEIPT_BATCH_SCHEMA,
    URG_MARKDOWN_RECEIPT_VALIDATION_SCHEMA,
    validate_urg_markdown_receipt,
    validate_urg_markdown_receipt_batch,
)

SHA_A = "sha256:" + ("a" * 64)


def _sample_receipt(schema: str, *, markdown: str = "# Sample\n") -> dict:
    spec = SUPPORTED_URG_MARKDOWN_SCHEMAS[schema]
    md_sha = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    status_key = spec.get("status_key", "status")
    return {
        "schema": schema,
        "valid": True,
        status_key: sorted(spec["statuses"])[0],
        spec["digest_key"]: SHA_A,
        "markdown_digest": md_sha,
        "markdown": markdown,
        **spec["constants"],
    }


class UrgMarkdownReceiptsTests(unittest.TestCase):
    def test_all_eight_schemas_pass_and_report_is_deterministic(self) -> None:
        self.assertEqual(len(SUPPORTED_URG_MARKDOWN_SCHEMAS), 8)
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

    def test_batch_validation_full_coverage_and_determinism(self) -> None:
        all_receipts = [_sample_receipt(s) for s in sorted(SUPPORTED_URG_MARKDOWN_SCHEMAS)]
        res1 = validate_urg_markdown_receipt_batch(all_receipts, require_all_supported=True)
        res2 = validate_urg_markdown_receipt_batch(all_receipts, require_all_supported=True)
        self.assertEqual(res1, res2)
        self.assertEqual(res1["schema"], URG_MARKDOWN_RECEIPT_BATCH_SCHEMA)
        self.assertTrue(res1["valid"])
        self.assertEqual(res1["status"], "PASS")
        self.assertEqual(res1["total"], 8)
        self.assertEqual(res1["passed"], 8)
        self.assertEqual(res1["failed"], 0)
        self.assertEqual(res1["missing_schemas"], [])
        self.assertEqual(res1["authority"], "advisory_only")
        self.assertIs(res1["execution_allowed"], False)
        self.assertIs(res1["auto_import"], False)
        self.assertIs(res1["acceptance_granted"], False)
        self.assertEqual(res1["production_gate"], "HOLD")
        self.assertIn("# URG Markdown Receipts Batch Validation", res1["markdown"])
        self.assertTrue(res1["markdown_digest"].startswith("sha256:"))

        no_md = validate_urg_markdown_receipt_batch(all_receipts, include_markdown=False)
        self.assertNotIn("markdown", no_md)

    def test_batch_validation_fail_closed_cases(self) -> None:
        schemas = sorted(SUPPORTED_URG_MARKDOWN_SCHEMAS)
        partial = [_sample_receipt(schemas[0])]
        missing = validate_urg_markdown_receipt_batch(partial, require_all_supported=True)
        self.assertFalse(missing["valid"])
        self.assertIn("missing_supported_urg_schemas", missing["findings"])
        self.assertEqual(len(missing["missing_schemas"]), 7)

        dup = validate_urg_markdown_receipt_batch([_sample_receipt(schemas[0]), _sample_receipt(schemas[0])])
        self.assertFalse(dup["valid"])
        self.assertIn("duplicate_receipt_schema", dup["findings"])

        tampered = _sample_receipt(schemas[0])
        tampered["markdown"] = "# Tampered\n"
        bad_item = validate_urg_markdown_receipt_batch([tampered])
        self.assertFalse(bad_item["valid"])
        self.assertEqual(bad_item["failed"], 1)

        empty = validate_urg_markdown_receipt_batch([])
        self.assertFalse(empty["valid"])
        self.assertIn("invalid_receipt_batch", empty["findings"])

        bad_sec = _sample_receipt(schemas[0], markdown="# Doc\n" + "/h" + "ome/alice/urg\n")
        sec_res = validate_urg_markdown_receipt_batch([bad_sec])
        self.assertFalse(sec_res["valid"])
        self.assertEqual(sec_res["failed"], 1)


if __name__ == "__main__":
    unittest.main()
