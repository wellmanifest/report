# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.compat_gate_report.render_compat_gate_report."""

from __future__ import annotations

import hashlib
import json
import unittest
from typing import Any

import compat_gate_report as cgr


def _seal(body: dict[str, Any]) -> dict[str, Any]:
    unsigned = {key: value for key, value in body.items() if key != "report_digest"}
    encoded = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**unsigned, "report_digest": "sha256:" + hashlib.sha256(encoded).hexdigest()}


def _base_report(
    *,
    gate_decision: str = "pass",
    producer_rev: str | None = "abcdef1234",
    consumer_rev: str | None = "1234567890",
    findings: list[str] | None = None,
    matrix: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rows = (
        matrix
        if matrix is not None
        else [
            {
                "contract_id": "status.enum",
                "decision": "mapped",
                "reason": None,
                "difference_count": 0,
                "unjustified_material_count": 0,
                "differences": [],
                "auto_apply_allowed": False,
            }
        ]
    )
    counts = {
        "total": len(rows),
        "mapped": sum(1 for row in rows if row["decision"] == "mapped"),
        "no_fit": sum(1 for row in rows if row["decision"] == "no_fit"),
        "unknown": sum(1 for row in rows if row["decision"] == "unknown"),
        "review_required": sum(1 for row in rows if row["decision"] == "review_required"),
    }
    counts["mismatches_caught"] = counts["no_fit"] + counts["review_required"]
    body: dict[str, Any] = {
        "schema": cgr.APIFIT_COMPAT_GATE_SCHEMA,
        "gate_decision": gate_decision,
        "producer": {
            "repository": "semcod/apifit",
            "revision": producer_rev,
            "contract_count": len(rows),
        },
        "consumer": {
            "repository": "wellmanifest/report",
            "revision": consumer_rev,
            "contract_count": len(rows),
        },
        "findings": list(findings) if findings is not None else [],
        "summary": counts,
        "matrix": rows,
        "auto_apply_allowed": False,
        "grants_authority": False,
        "advisory_only": True,
    }
    return _seal(body)


class CompatGateReportTests(unittest.TestCase):
    def test_pass_deterministic_and_non_authoritative(self) -> None:
        report = _base_report()
        first = cgr.render_compat_gate_report(report)
        second = cgr.render_compat_gate_report(report)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], cgr.COMPAT_GATE_REPORT_SCHEMA)
        self.assertTrue(first["valid"])
        self.assertEqual(first["status"], "PASS")
        self.assertEqual(first["gate_decision"], "pass")
        self.assertEqual(first["source_report_digest"], report["report_digest"])
        self.assertEqual(first["validation_findings"], [])
        self.assertEqual(first["authority"], "advisory_only")
        self.assertIs(first["auto_apply_allowed"], False)
        self.assertIs(first["execution_allowed"], False)
        self.assertIs(first["auto_import"], False)
        self.assertIs(first["acceptance_granted"], False)
        self.assertEqual(first["production_gate"], "HOLD")
        self.assertIn("# ApiFit Pre-Merge Compatibility Gate Report", first["markdown"])
        self.assertIn("`production_gate`: `HOLD`", first["markdown"])
        expected_md_digest = (
            "sha256:" + hashlib.sha256(first["markdown"].encode("utf-8")).hexdigest()
        )
        self.assertEqual(first["markdown_digest"], expected_md_digest)

    def test_block_and_hold_unknown_verdicts(self) -> None:
        blocked = _base_report(
            gate_decision="block",
            matrix=[
                {
                    "contract_id": "status.enum",
                    "decision": "no_fit",
                    "reason": "contract_comparison_drift",
                    "difference_count": 1,
                    "unjustified_material_count": 1,
                    "differences": [],
                    "auto_apply_allowed": False,
                }
            ],
        )
        block_res = cgr.render_compat_gate_report(blocked)
        self.assertTrue(block_res["valid"])
        self.assertEqual(block_res["status"], "BLOCK")
        self.assertEqual(block_res["gate_decision"], "block")
        self.assertEqual(block_res["summary"]["mismatches_caught"], 1)
        self.assertEqual(block_res["summary"]["no_fit"], 1)
        self.assertIn("| `status.enum` | `no_fit` | 1 | 1 | contract_comparison_drift |", block_res["markdown"])

        hold = _base_report(
            gate_decision="hold_unknown",
            consumer_rev=None,
            findings=["consumer_invalid_or_missing_revision"],
        )
        hold_res = cgr.render_compat_gate_report(hold)
        self.assertTrue(hold_res["valid"])
        self.assertEqual(hold_res["status"], "HOLD")
        self.assertEqual(hold_res["gate_decision"], "hold_unknown")
        self.assertIn("consumer_invalid_or_missing_revision", hold_res["markdown"])

    def test_fail_closed_validation_errors(self) -> None:
        non_map = cgr.render_compat_gate_report(["bad"])  # type: ignore[arg-type]
        self.assertFalse(non_map["valid"])
        self.assertEqual(non_map["status"], "FAIL")
        self.assertEqual(non_map["gate_decision"], "invalid")

        tampered = _base_report()
        tampered["gate_decision"] = "block"
        tampered_res = cgr.render_compat_gate_report(tampered)
        self.assertFalse(tampered_res["valid"])
        self.assertEqual(tampered_res["status"], "FAIL")
        self.assertEqual(tampered_res["gate_decision"], "invalid")
        self.assertTrue(
            any("report_digest does not match" in f for f in tampered_res["validation_findings"])
        )

        wrong_schema = _base_report()
        wrong_schema["schema"] = "other.schema/v1"
        wrong_schema = _seal(wrong_schema)
        self.assertEqual(cgr.render_compat_gate_report(wrong_schema)["status"], "FAIL")

        for field, bad_val in (
            ("auto_apply_allowed", True),
            ("grants_authority", True),
            ("advisory_only", False),
        ):
            escalated = _base_report()
            escalated[field] = bad_val
            escalated = _seal(escalated)
            res = cgr.render_compat_gate_report(escalated)
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")
            self.assertEqual(res["gate_decision"], "invalid")

        pass_with_mismatch = _base_report(
            gate_decision="pass",
            matrix=[
                {
                    "contract_id": "status.enum",
                    "decision": "no_fit",
                    "reason": "drift",
                    "difference_count": 1,
                    "unjustified_material_count": 1,
                    "differences": [],
                    "auto_apply_allowed": False,
                }
            ],
        )
        self.assertEqual(cgr.render_compat_gate_report(pass_with_mismatch)["status"], "FAIL")

        pass_missing_rev = _base_report(gate_decision="pass", consumer_rev=None)
        self.assertEqual(cgr.render_compat_gate_report(pass_missing_rev)["status"], "FAIL")

        pass_with_findings = _base_report(gate_decision="pass", findings=["unexpected_finding"])
        self.assertEqual(cgr.render_compat_gate_report(pass_with_findings)["status"], "FAIL")

        bad_summary = _base_report()
        bad_summary["summary"] = {**bad_summary["summary"], "mapped": 99}
        bad_summary = _seal(bad_summary)
        res_sum = cgr.render_compat_gate_report(bad_summary)
        self.assertEqual(res_sum["status"], "FAIL")
        self.assertTrue(
            any("summary.mapped mismatches" in f for f in res_sum["validation_findings"])
        )

        unknown_gate = _base_report(gate_decision="allow_all")
        self.assertEqual(cgr.render_compat_gate_report(unknown_gate)["status"], "FAIL")

        unknown_row = _base_report(
            matrix=[
                {
                    "contract_id": "status.enum",
                    "decision": "mystery",
                    "reason": None,
                    "difference_count": 0,
                    "unjustified_material_count": 0,
                    "differences": [],
                    "auto_apply_allowed": False,
                }
            ]
        )
        self.assertEqual(cgr.render_compat_gate_report(unknown_row)["status"], "FAIL")

    def test_hygiene_redaction(self) -> None:
        for unsafe in (
            "/h" + "ome/alice/private/report.md",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        ):
            dirty = _base_report(
                gate_decision="hold_unknown",
                findings=[unsafe],
                matrix=[
                    {
                        "contract_id": unsafe,
                        "decision": "unknown",
                        "reason": unsafe,
                        "difference_count": 0,
                        "unjustified_material_count": 0,
                        "differences": [],
                        "auto_apply_allowed": False,
                    }
                ],
            )
            dirty["producer"] = {**dirty["producer"], "repository": unsafe}
            dirty = _seal(dirty)
            res = cgr.render_compat_gate_report(dirty)
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")
            self.assertEqual(res["gate_decision"], "invalid")
            self.assertIsNone(res["source_report_digest"])
            self.assertTrue(
                any(f.startswith("RPT-HYGIENE-001:") for f in res["validation_findings"])
            )
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
