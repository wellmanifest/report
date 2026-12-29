# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/urg_markdown_receipts.py (all 9/9 URG Markdown schemas)."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from urg_markdown_receipt import (
    URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA,
    validate_urg_markdown_receipt as validate_return_urg_markdown_receipt,
)
from urg_markdown_receipts import (
    SUPPORTED_URG_MARKDOWN_SCHEMAS,
    URG_MARKDOWN_RECEIPT_BATCH_SCHEMA,
    URG_MARKDOWN_RECEIPT_VALIDATION_SCHEMA,
    validate_urg_markdown_receipt,
    validate_urg_markdown_receipt_batch,
)
from return_package_validator import validate_return_package
from test_return_package_validator import SCOPE, _json_bytes, _write_bundle
import tempfile

SHA_A = "sha256:" + ("a" * 64)


def _sample_receipt(schema: str, *, markdown: str = "# Sample\n") -> dict:
    spec = SUPPORTED_URG_MARKDOWN_SCHEMAS[schema]
    md_sha = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    doc = {
        "schema": schema,
        "valid": True,
        spec["digest_key"]: SHA_A,
        "markdown_digest": md_sha,
        "markdown": markdown,
        **spec["constants"],
    }
    if spec.get("gap_id_required"):
        doc["gap_id"] = "urn:uritime:gap:sample-001"
    else:
        if spec.get("evidence_id_required"):
            doc["evidence_id"] = "urn:example:observation:1"
        status_key = spec.get("status_key", "status")
        doc[status_key] = sorted(spec["statuses"])[0]
    return doc


class UrgMarkdownReceiptsTests(unittest.TestCase):
    def test_all_nine_schemas_pass_and_report_is_deterministic(self) -> None:
        self.assertGreaterEqual(len(SUPPORTED_URG_MARKDOWN_SCHEMAS), 10)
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
        expected_total = len(SUPPORTED_URG_MARKDOWN_SCHEMAS)
        res1 = validate_urg_markdown_receipt_batch(all_receipts, require_all_supported=True)
        res2 = validate_urg_markdown_receipt_batch(all_receipts, require_all_supported=True)
        self.assertEqual(res1, res2)
        self.assertEqual(res1["schema"], URG_MARKDOWN_RECEIPT_BATCH_SCHEMA)
        self.assertTrue(res1["valid"])
        self.assertEqual(res1["status"], "PASS")
        self.assertEqual(res1["total"], expected_total)
        self.assertEqual(res1["passed"], expected_total)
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
        self.assertEqual(len(missing["missing_schemas"]), len(schemas) - 1)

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


class TestSchemaLocalStatusParity(unittest.TestCase):
    """Verify exact schema-local status parity across single, batch, and return validators."""

    def _make_receipt(self, schema: str, status: str) -> dict:
        spec = SUPPORTED_URG_MARKDOWN_SCHEMAS[schema]
        md = f"# {schema}\n\n- status: `{status}`\n"
        md_sha = "sha256:" + hashlib.sha256(md.encode("utf-8")).hexdigest()
        status_key = spec.get("status_key", "status")
        return {
            "schema": schema,
            "valid": True,
            status_key: status,
            spec["digest_key"]: SHA_A,
            "markdown_digest": md_sha,
            "markdown": md,
            **spec["constants"],
        }

    def test_positive_schema_local_statuses_parity(self) -> None:
        positive_cases = [
            ("wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1", "RESOLVED_ADVISORY"),
            ("wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1", "HOLD"),
            ("wellmanifest.urg/external-source-index-verification-markdown/v1alpha1", "VERIFIED"),
            ("wellmanifest.urg/external-source-index-verification-markdown/v1alpha1", "HOLD"),
            ("wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1", "QUALIFIED"),
            ("wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1", "HOLD"),
            ("wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1", "READY_FOR_PROPOSAL"),
            ("wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1", "HOLD"),
            ("wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1", "PASS"),
            ("wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1", "UNKNOWN"),
            ("wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1", "PASS"),
            ("wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1", "UNKNOWN"),
            ("wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1", "PASS"),
            ("wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1", "UNKNOWN"),
            ("wellmanifest.urg/lifecycle-summary-markdown/v1alpha1", "opened"),
            ("wellmanifest.urg/lifecycle-summary-markdown/v1alpha1", "resolved"),
            ("wellmanifest.urg/lifecycle-summary-markdown/v1alpha1", "reopened"),
            ("wellmanifest.urg/assessment-markdown/v1alpha1", "unknown"),
            ("wellmanifest.urg/assessment-markdown/v1alpha1", "access_denied"),
            ("wellmanifest.urg/assessment-markdown/v1alpha1", "partial"),
            ("wellmanifest.urg/assessment-markdown/v1alpha1", "resolved"),
            ("wellmanifest.urg/assessment-markdown/v1alpha1", "contradicted"),
        ]
        self.assertEqual(
            set(URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA),
            {s for s, sp in SUPPORTED_URG_MARKDOWN_SCHEMAS.items() if sp["statuses"]},
        )
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            for idx, (schema, status) in enumerate(positive_cases):
                with self.subTest(schema=schema, status=status):
                    rec = self._make_receipt(schema, status)
                    self.assertTrue(validate_urg_markdown_receipt(rec)["valid"])
                    self.assertTrue(validate_urg_markdown_receipt_batch([rec])["valid"])
                    self.assertEqual(validate_return_urg_markdown_receipt(rec), [])
                    zpath = _write_bundle(
                        tp,
                        {f"urg/ok-{idx}.json": _json_bytes(rec)},
                        name=f"ok-{idx}.zip",
                    )
                    res = validate_return_package(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual((res["status"], res["findings"]), ("PASS", []))
                    self.assertEqual(
                        res["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"],
                        status,
                    )

    def test_cross_schema_status_leakage_rejected(self) -> None:
        negative_cases = [
            ("wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1", "READY_FOR_PROPOSAL"),
            ("wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1", "RESOLVED_ADVISORY"),
            ("wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1", "VERIFIED"),
            ("wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1", "HOLD"),
            ("wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1", "PASS"),
            ("wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1", "FAIL"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            for idx, (schema, bad_status) in enumerate(negative_cases):
                with self.subTest(schema=schema, bad_status=bad_status):
                    rec = self._make_receipt(schema, bad_status)
                    sres = validate_urg_markdown_receipt(rec)
                    self.assertFalse(sres["valid"])
                    self.assertIn("invalid_receipt_status", sres["findings"])
                    bres = validate_urg_markdown_receipt_batch([rec])
                    self.assertFalse(bres["valid"])
                    self.assertIn("invalid_receipt_status", bres["results"][0]["findings"])
                    self.assertEqual(
                        validate_return_urg_markdown_receipt(rec),
                        ["urg_markdown_receipt_invalid"],
                    )
                    zpath = _write_bundle(
                        tp,
                        {f"urg/bad-{idx}.json": _json_bytes(rec)},
                        name=f"bad-{idx}.zip",
                    )
                    res = validate_return_package(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual(res["status"], "FAIL")
                    self.assertIn("urg_markdown_receipt_invalid", res["findings"])

    def test_source_fail_blocked_on_readback_and_criterion_schemas(self) -> None:
        fail_schemas = (
            "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1",
            "wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1",
            "wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1",
        )
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            for idx, schema in enumerate(fail_schemas):
                with self.subTest(schema=schema):
                    rec = self._make_receipt(schema, "FAIL")
                    sres = validate_urg_markdown_receipt(rec)
                    self.assertTrue(sres["valid"])
                    self.assertEqual(sres["receipt_status"], "FAIL")
                    bres = validate_urg_markdown_receipt_batch([rec])
                    self.assertTrue(bres["valid"])
                    self.assertEqual(bres["results"][0]["receipt_status"], "FAIL")
                    self.assertEqual(
                        validate_return_urg_markdown_receipt(rec),
                        ["urg_markdown_receipt_failed"],
                    )
                    zpath = _write_bundle(
                        tp,
                        {f"urg/fail-{idx}.json": _json_bytes(rec)},
                        name=f"fail-{idx}.zip",
                    )
                    res = validate_return_package(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual(res["status"], "FAIL")
                    self.assertIn("urg_markdown_receipt_failed", res["findings"])


if __name__ == "__main__":
    unittest.main()
