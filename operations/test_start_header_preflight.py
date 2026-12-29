# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/start_header_preflight.py (Atlas r6.65)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from start_header_preflight import (
    START_HEADER_PREFLIGHT_SCHEMA,
    render_start_header_preflight_markdown,
    validate_start_header_consistency,
)

H1 = "1" * 64
H2 = "2" * 64
H3 = "3" * 64


class StartHeaderPreflightTests(unittest.TestCase):
    def _manifest(self, **overrides: object) -> dict:
        doc: dict = {
            "target_release": "r6.65",
            "revision_timestamp_utc": "20261229-175237Z",
            "base_release": "r6.64",
            "base_revision_timestamp_utc": "20261229-171633Z",
            "base_sha256": H1,
            "full_target_sha256": H2,
        }
        doc.update(overrides)
        return doc

    def test_compact_and_full_base_headers_qualify(self) -> None:
        manifest = self._manifest()
        start_compact = (
            "# r6.65 20261229-175237Z\n"
            "Only base r6.64-171633Z exactly; readback confirmed.\n"
        )
        ok_compact = validate_start_header_consistency(
            manifest=manifest,
            start_text=start_compact,
            expected_base_release="r6.64",
            expected_base_revision="20261229-171633Z",
        )
        self.assertEqual(ok_compact["schema"], START_HEADER_PREFLIGHT_SCHEMA)
        self.assertTrue(ok_compact["valid"])
        self.assertEqual(ok_compact["status"], "QUALIFIED")
        self.assertEqual(ok_compact["lineage_classification"], "FRESH_RELEASE")
        self.assertIs(ok_compact["refuse_missing_base"], False)
        self.assertEqual(ok_compact["production_gate"], "HOLD")
        self.assertEqual(
            ok_compact["report_digest"],
            validate_start_header_consistency(
                manifest=manifest,
                start_text=start_compact,
                expected_base_release="r6.64",
                expected_base_revision="20261229-171633Z",
            )["report_digest"],
        )

        start_full = "# r6.65 20261229-175237Z\nBase r6.64-20261229-171633Z.\n"
        ok_full = validate_start_header_consistency(manifest=manifest, start_text=start_full)
        self.assertTrue(ok_full["valid"])
        self.assertEqual(ok_full["status"], "QUALIFIED")

    def test_catches_r664_typo_and_title_mismatch(self) -> None:
        m64 = self._manifest(
            target_release="r6.64",
            revision_timestamp_utc="20261229-171633Z",
            base_release="r6.63",
            base_revision_timestamp_utc="20261229-165608Z",
        )
        typo = validate_start_header_consistency(
            manifest=m64,
            start_text="# r6.64 20261229-171633Z\nOnly base r6.63-161415Z.\n",
        )
        self.assertFalse(typo["valid"])
        self.assertEqual(typo["status"], "HOLD")
        self.assertIn("start_base_header_mismatch", typo["findings"])

        bad_title = validate_start_header_consistency(
            manifest=self._manifest(),
            start_text="# r6.64 20261229-171633Z\nOnly base r6.64-171633Z.\n",
        )
        self.assertFalse(bad_title["valid"])
        self.assertIn("start_title_revision_mismatch", bad_title["findings"])

    def test_duplicate_separate_lineage_and_missing_base(self) -> None:
        manifest = self._manifest()
        start_compact = "# r6.65 20261229-175237Z\nOnly base r6.64-171633Z.\n"
        dup = validate_start_header_consistency(
            manifest=manifest,
            start_text=start_compact,
            archive_sha256=H3,
            acknowledged_archives=[{"archive_sha256": H3, "target_release": "r6.65"}],
        )
        self.assertTrue(dup["valid"])
        self.assertEqual(dup["status"], "DUPLICATE")
        self.assertEqual(dup["lineage_classification"], "DUPLICATE_ARCHIVE")

        sep = validate_start_header_consistency(
            manifest=manifest,
            start_text=start_compact,
            acknowledged_archives=[
                {"target_release": "r6.65", "revision_timestamp_utc": "20261229-175136Z"}
            ],
        )
        self.assertFalse(sep["valid"])
        self.assertEqual(sep["lineage_classification"], "SEPARATE_LINEAGE_DO_NOT_STACK")
        self.assertIn("independent_delta_lineage_cannot_stack", sep["findings"])

        missing_base = validate_start_header_consistency(
            manifest={
                "target_release": "r6.65",
                "revision_timestamp_utc": "20261229-175237Z",
                "full_target_sha256": H2,
            },
            start_text=start_compact,
        )
        self.assertFalse(missing_base["valid"])
        self.assertIs(missing_base["refuse_missing_base"], True)
        self.assertIn("missing_base_metadata", missing_base["findings"])

    def test_security_scans_fail_closed(self) -> None:
        manifest = self._manifest()
        start_compact = "# r6.65 20261229-175237Z\nOnly base r6.64-171633Z.\n"
        for bad_line, code in (
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("/h" + "ome/alice/atlas", "host_path_leak"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            bad = validate_start_header_consistency(
                manifest=manifest,
                start_text=start_compact + bad_line + "\n",
            )
            self.assertFalse(bad["valid"])
            self.assertIn(code, bad["findings"])

    def test_render_start_header_preflight_markdown_deterministic_and_fail_closed(self) -> None:
        manifest = self._manifest()
        ok = validate_start_header_consistency(
            manifest=manifest,
            start_text="# r6.65 20261229-175237Z\nOnly base r6.64-171633Z.\n",
        )
        md = render_start_header_preflight_markdown(ok)
        self.assertEqual(md, render_start_header_preflight_markdown(ok))
        self.assertIn("# START Header Consistency Preflight", md)
        self.assertIn("## Release & Base Lineage", md)
        self.assertIn(ok["report_digest"], md)
        self.assertIn("_none_", md)
        self.assertIn("`production_gate`: `HOLD`", md)

        hold = validate_start_header_consistency(
            manifest=manifest,
            start_text="# r6.64|pipe\nline\nOnly base r6.63-161415Z.\n",
        )
        hold_md = render_start_header_preflight_markdown(hold)
        self.assertIn("- `status`: `HOLD`", hold_md)
        self.assertIn("start_title_revision_mismatch", hold_md)
        self.assertIn("start_base_header_mismatch", hold_md)
        self.assertIn(r"# r6.64\|pipe", hold_md)

        dup = validate_start_header_consistency(
            manifest=manifest,
            start_text="# r6.65 20261229-175237Z\nOnly base r6.64-171633Z.\n",
            archive_sha256=H3,
            acknowledged_archives=[{"archive_sha256": H3, "target_release": "r6.65"}],
        )
        dup_md = render_start_header_preflight_markdown(dup)
        self.assertIn("- `status`: `DUPLICATE`", dup_md)
        self.assertIn("duplicate_archive_sha", dup_md)

        for bad in (
            {**ok, "schema": "wrong/v1"},
            {**ok, "report_digest": "0" * 64},
            {**ok, "production_gate": "GO"},
            {**ok, "extra": "s" + "k-" + ("A" * 24)},
            {**ok, "extra": "/h" + "ome/alice/atlas"},
            {**ok, "extra": "4111" + (" 1111" * 3)},
        ):
            with self.assertRaises(ValueError):
                render_start_header_preflight_markdown(bad)


if __name__ == "__main__":
    unittest.main()
