# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.acceptance_conformance.render_acceptance_validation_markdown."""

from __future__ import annotations

import copy
import unittest
from datetime import date

import acceptance_conformance as ac
import conformance as c

DAY = date(2026, 9, 14)


class AcceptanceConformanceMarkdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = copy.deepcopy(
            c.load(c.ROOT / "models/acceptance.schema.json")["examples"][0]
        )

    def test_valid_manifest_renders_deterministic_pass_markdown(self) -> None:
        res = ac.render_acceptance_validation_markdown(self.manifest, today=DAY)
        self.assertEqual(
            res, ac.render_acceptance_validation_markdown(self.manifest, today=DAY)
        )
        self.assertEqual(res["schema"], ac.ACCEPTANCE_CONFORMANCE_MARKDOWN_SCHEMA)
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["valid"])
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["findings"], [])
        self.assertTrue(res["markdown_digest"].startswith("sha256:"))
        self.assertIn("# Report Acceptance Conformance Validation", res["markdown"])
        self.assertIn("`production_gate`: `HOLD`", res["markdown"])
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_invalid_schema_and_non_mapping_fail_closed(self) -> None:
        bad = ac.render_acceptance_validation_markdown({"schema": "other"}, today=DAY)
        self.assertEqual(bad["status"], "FAIL")
        self.assertFalse(bad["valid"])
        self.assertIn(
            "RPT-ACCEPTANCE-SCHEMA-001", {item["code"] for item in bad["findings"]}
        )

        with self.assertRaisesRegex(ValueError, "invalid_acceptance_payload"):
            ac.render_acceptance_validation_markdown(["not-a-map"])  # type: ignore[arg-type]

    def test_hygiene_findings_redact_metadata_and_messages(self) -> None:
        cases = (
            "/h" + "ome/alice/private/report.md",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        )
        for unsafe in cases:
            bad = copy.deepcopy(self.manifest)
            bad["id"] = unsafe
            res = ac.render_acceptance_validation_markdown(bad, today=DAY)
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["valid"])
            self.assertIn(
                "RPT-HYGIENE-001", {item["code"] for item in res["findings"]}
            )
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
