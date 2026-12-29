# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/incremental_readback.py (Atlas r6.64 READBACK-EFFICIENCY.md)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from incremental_readback import (
    INCREMENTAL_READBACK_SCHEMA,
    qualify_incremental_readback,
    render_incremental_readback_markdown,
)

H1 = "1" * 64
H2 = "2" * 64
H3 = "3" * 64
H4 = "4" * 64
H5 = "5" * 64


def _base(**overrides: object) -> dict:
    item: dict = {
        "release": "r6.63",
        "revision": "20261229-165608Z",
        "inventory_sha256": H1,
        "inventory_count": 7804,
    }
    item.update(overrides)
    return item


def _cand(**overrides: object) -> dict:
    item: dict = {
        "release": "r6.64",
        "revision": "20261229-171633Z",
        "delta_sha256": H2,
        "archive_sha256": H3,
        "observed_at": "2026-12-29T17:20:00Z",
        "scope": "scope://atlas/ecosystem",
        "base_release": "r6.63",
        "base_revision": "20261229-165608Z",
        "base_inventory_sha256": H1,
        "base_inventory_count": 7804,
        "added_files": {"development/walidacja/r664/CURRENT-PLAN.md": H4},
        "full_bytes": 1000000,
        "delta_bytes": 100000,
        "safe_paths_verified": True,
        "receipts": [
            {
                "receipt_id": "rcpt-r664-1",
                "release": "r6.64",
                "artifact_sha256": H4,
                "source_kind": "fresh",
            },
            {
                "receipt_id": "rcpt-r660-1",
                "release": "r6.60",
                "artifact_sha256": H5,
                "source_kind": "inherited",
            },
        ],
        "counts": {"canonical": 27, "expanded": 79, "priority": 15, "accepted": 0},
        "merge_to_accepted_seconds": None,
    }
    item.update(overrides)
    return item


class IncrementalReadbackTests(unittest.TestCase):
    def test_fresh_delta_qualified_with_savings_and_receipt_separation(self) -> None:
        res = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(),
            expected_target_release="r6.64",
            full_projection={"counts": {"expanded": 79, "accepted": 0}},
            incremental_projection={"counts": {"expanded": 79, "accepted": 0}},
        )
        self.assertEqual(res["schema"], INCREMENTAL_READBACK_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["lineage_classification"], "FRESH_DELTA")
        self.assertIs(res["request_full_snapshot"], False)
        self.assertEqual(res["receipts_summary"]["fresh_count"], 1)
        self.assertEqual(res["receipts_summary"]["inherited_count"], 1)
        self.assertEqual(res["receipts_summary"]["invalid_count"], 0)
        self.assertEqual(res["efficiency_metrics"]["bytes_saved"], 900000)
        self.assertEqual(res["efficiency_metrics"]["savings_ratio"], 0.9)
        self.assertIsNone(res["efficiency_metrics"]["merge_to_accepted_seconds"])
        self.assertIs(res["full_vs_incremental_exact_match"], True)
        self.assertEqual(res["counts_summary"]["canonical"], 27)
        self.assertEqual(res["counts_summary"]["expanded"], 79)
        self.assertEqual(res["counts_summary"]["priority"], 15)
        self.assertEqual(res["counts_summary"]["accepted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_shadow_cases_duplicate_recompressed_wrong_base_stale_and_separate_lineage(
        self,
    ) -> None:
        # 1) Exact duplicate archive ZIP.
        dup = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(),
            acknowledged_packages=[
                {
                    "release": "r6.64",
                    "revision": "20261229-171633Z",
                    "delta_sha256": H2,
                    "archive_sha256": H3,
                }
            ],
        )
        self.assertTrue(dup["valid"])
        self.assertEqual(dup["status"], "DUPLICATE")
        self.assertEqual(dup["lineage_classification"], "DUPLICATE_ARCHIVE")
        self.assertEqual(dup["efficiency_metrics"]["duplicate_upload_count"], 1)

        # 2) Same revision, different archive envelope (recompressed equivalent).
        recomp = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(archive_sha256="9" * 64),
            acknowledged_packages=[
                {
                    "release": "r6.64",
                    "revision": "20261229-171633Z",
                    "delta_sha256": H2,
                    "archive_sha256": H3,
                }
            ],
        )
        self.assertTrue(recomp["valid"])
        self.assertEqual(recomp["status"], "QUALIFIED")
        self.assertEqual(
            recomp["lineage_classification"], "RECOMPRESSED_EQUIVALENT_ARCHIVE"
        )

        # 3) Same release, different revision -> do not stack.
        sep = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(revision="20261229-179999Z", archive_sha256="8" * 64),
            acknowledged_packages=[
                {
                    "release": "r6.64",
                    "revision": "20261229-171633Z",
                    "delta_sha256": H2,
                    "archive_sha256": H3,
                }
            ],
        )
        self.assertFalse(sep["valid"])
        self.assertEqual(sep["status"], "HOLD")
        self.assertEqual(
            sep["lineage_classification"], "SEPARATE_LINEAGE_DO_NOT_STACK"
        )
        self.assertIn("independent_delta_lineage_cannot_stack", sep["findings"])

        # 4) Wrong base -> HOLD + request_full_snapshot.
        wrong_base = qualify_incremental_readback(
            expected_base=_base(inventory_sha256="f" * 64),
            candidate=_cand(),
        )
        self.assertFalse(wrong_base["valid"])
        self.assertEqual(wrong_base["status"], "HOLD")
        self.assertIs(wrong_base["request_full_snapshot"], True)
        self.assertIn("wrong_or_missing_base", wrong_base["findings"])

        # 5) Stale target release.
        stale = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(),
            expected_target_release="r6.65",
        )
        self.assertFalse(stale["valid"])
        self.assertIn("stale_version", stale["findings"])

    def test_projection_mismatch_unverified_accepted_and_misclassified_receipt(
        self,
    ) -> None:
        res = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(
                receipts=[
                    {
                        "receipt_id": "bad-1",
                        "release": "r6.60",
                        "artifact_sha256": H5,
                        "source_kind": "fresh",
                    }
                ],
                counts={"canonical": 27, "expanded": 79, "priority": 15, "accepted": 1},
            ),
            full_projection={"a": 1},
            incremental_projection={"a": 2},
        )
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIs(res["full_vs_incremental_exact_match"], False)
        self.assertIn("invalid_or_misclassified_receipt", res["findings"])
        self.assertIn("unverified_accepted_count", res["findings"])
        self.assertIn("full_vs_incremental_projection_mismatch", res["findings"])

    def test_unsafe_paths_security_scans_non_luhn_and_determinism(self) -> None:
        bad_path = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(added_files={"../escape.txt": H4}),
        )
        self.assertFalse(bad_path["valid"])
        self.assertIn("unsafe_archive_paths", bad_path["findings"])

        secret_val = "s" + "k-" + ("A" * 24)
        host_val = "/h" + "ome/alice/data"
        pan_val = "4111" + (" 1111" * 3)
        for bad_scope, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            res = qualify_incremental_readback(
                expected_base=_base(),
                candidate=_cand(scope=bad_scope),
            )
            self.assertFalse(res["valid"])
            self.assertIn(expected, res["findings"])

        ok1 = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(scope="scope://atlas/12345678901234"),
        )
        ok2 = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(scope="scope://atlas/12345678901234"),
        )
        self.assertTrue(ok1["valid"])
        self.assertEqual(ok1["report_digest"], ok2["report_digest"])

    def test_render_markdown_deterministic_and_fail_closed(self) -> None:
        qualified = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(
                counts={"canonical": 27, "expanded": 83, "priority": 17, "accepted": 0},
                merge_to_accepted_seconds=None,
            ),
            full_projection={"a": 1},
            incremental_projection={"a": 1},
        )
        self.assertTrue(qualified["valid"])
        md1 = render_incremental_readback_markdown(qualified)
        md2 = render_incremental_readback_markdown(qualified)
        self.assertEqual(md1, md2)
        self.assertIn("# Incremental Readback Qualification", md1)
        self.assertIn(qualified["report_digest"], md1)
        self.assertIn("| `merge_to_accepted_seconds` | null |", md1)
        self.assertIn("| `canonical` | 27 |", md1)
        self.assertIn("- none", md1)
        self.assertIn("`production_gate`: `HOLD`", md1)

        hold_report = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(base_revision="wrong-rev"),
        )
        hold_md = render_incremental_readback_markdown(hold_report)
        self.assertIn("- `status`: `HOLD`", hold_md)
        self.assertIn("- `wrong_or_missing_base`", hold_md)

        dup_report = qualify_incremental_readback(
            expected_base=_base(),
            candidate=_cand(archive_sha256=H3),
            acknowledged_packages=[{"archive_sha256": H3, "release": "r6.64", "revision": "r2", "delta_sha256": H2}],
        )
        dup_md = render_incremental_readback_markdown(dup_report)
        self.assertIn("- `status`: `DUPLICATE`", dup_md)
        self.assertIn("- `duplicate_archive_detected`", dup_md)

        # Fail-closed validation checks.
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "schema": "wrong/v1"})
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "report_digest": "0" * 64})
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "production_gate": "GO"})
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "acceptance_granted": True})
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "note": "s" + "k-" + ("Z" * 24)})
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "note": "/h" + "ome/bob/file"})
        with self.assertRaises(ValueError):
            render_incremental_readback_markdown({**qualified, "note": "4111" + (" 1111" * 3)})


if __name__ == "__main__":
    unittest.main()
