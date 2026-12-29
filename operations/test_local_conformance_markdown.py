# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.local_conformance.render_local_validation_markdown."""

from __future__ import annotations

import unittest

import local_conformance as lc


class LocalConformanceMarkdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = {
            "owner": "wellmanifest/report",
            "id": "demo-local",
            "document": {"path": "docs/ANALYSIS/DEMO.md"},
        }

    def test_pass_and_fail_deterministic(self) -> None:
        ok = lc.render_local_validation_markdown(self.manifest, [])
        self.assertEqual(ok, lc.render_local_validation_markdown(self.manifest, []))
        self.assertEqual(ok["schema"], lc.LOCAL_CONFORMANCE_MARKDOWN_SCHEMA)
        self.assertEqual(ok["status"], "PASS")
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["finding_count"], 0)
        self.assertIn("# Report Local Artifact Validation", ok["markdown"])
        self.assertIn("`production_gate`: `HOLD`", ok["markdown"])
        self.assertIs(ok["authority"], False)
        self.assertIs(ok["auto_import"], False)
        self.assertIs(ok["execution_allowed"], False)
        self.assertIs(ok["acceptance_granted"], False)
        self.assertEqual(ok["production_gate"], "HOLD")

        fail = lc.render_local_validation_markdown(
            self.manifest, [{"code": "RPT-LOCAL-001", "message": "digest mismatch"}]
        )
        self.assertEqual(fail["status"], "FAIL")
        self.assertFalse(fail["valid"])
        self.assertEqual(fail["finding_count"], 1)
        self.assertIn("RPT-LOCAL-001", fail["markdown"])

    def test_invalid_payloads_and_hygiene_redaction(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_local_manifest_payload"):
            lc.render_local_validation_markdown(["bad"], [])  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "invalid_local_findings_payload"):
            lc.render_local_validation_markdown(self.manifest, "bad")  # type: ignore[arg-type]

        for unsafe in (
            "/h" + "ome/alice/private/report.md",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        ):
            bad_m = {**self.manifest, "id": unsafe}
            res = lc.render_local_validation_markdown(
                bad_m, [{"code": "RPT-LOCAL-001", "message": unsafe}]
            )
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("RPT-HYGIENE-001", {r["code"] for r in res["findings"]})
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
