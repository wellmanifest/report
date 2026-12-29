# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/bottleneck_report.py (Atlas r6.56 read-only experiment)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from bottleneck_report import BOTTLENECK_REPORT_SCHEMA, build_bottleneck_report
from report_io import ContractError

EXCHANGE = {"release": "r6.56", "revision": "20261229-131347Z", "deltaSha": "a" * 64}
AS_OF = "2026-12-29T14:00:00Z"


def _rec(event_id: str, **overrides) -> dict:
    base = {
        "eventId": event_id,
        "repo": "uritime/urireactor",
        "taskRef": "ticket-068",
        "stage": "MERGED",
        "actor": "agent:gemini",
        "sourceHash": "b" * 64,
        "exchange": EXCHANGE,
        "startedAt": "2026-12-29T13:00:00Z",
        "endedAt": "2026-12-29T13:10:00Z",
    }
    base.update(overrides)
    return base


class BottleneckReportTests(unittest.TestCase):
    def test_multi_stage_percentiles_and_no_imputation(self) -> None:
        records = [
            _rec("e1", startedAt="2026-12-29T13:00:00Z", endedAt="2026-12-29T13:01:00Z"),
            _rec("e2", startedAt="2026-12-29T13:00:00Z", endedAt="2026-12-29T13:02:00Z"),
            _rec("e3", startedAt="2026-12-29T13:00:00Z", endedAt="2026-12-29T13:05:00Z", attempt=2),
            _rec("e4", stage="BLOCKED", startedAt=None, endedAt=None, blockedSince="2026-12-29T12:00:00Z", blockerCode="missing_evidence_ref"),
            _rec("e5", stage="CLAIMED", startedAt=None, endedAt=None, operationUri="proc://wellmanifest-report/validate-report-return-package/v1"),
            _rec(
                "e6",
                repo="wellmanifest/report",
                stage="ACCEPTED",
                criterionId="C-1",
                criterionVersion=1,
                evidenceSha256="c" * 64,
                verifierActor="app/ifuri-validator-agent",
                operationUri="proc://wellmanifest-validation-attestation/validate-return-package/v1",
                startedAt="2026-12-29T13:00:00Z",
                endedAt="2026-12-29T13:10:00Z",
            ),
        ]
        res = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor", "wellmanifest/report"],
            records=records,
            as_of=AS_OF,
            window_hours=2.0,
        )
        self.assertEqual(res["schema"], BOTTLENECK_REPORT_SCHEMA)
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["valid"])
        self.assertEqual(res["overall"]["elapsed_n"], 4)
        self.assertEqual(res["overall"]["missing_timestamp_count"], 2)
        self.assertEqual(res["overall"]["p50_seconds"], 120.0)
        self.assertEqual(res["overall"]["p90_seconds"], 600.0)
        self.assertEqual(res["overall"]["oldest_blocked_age_seconds"], 7200.0)
        self.assertEqual(res["overall"]["rework_count"], 1)
        self.assertEqual(res["overall"]["wip_count"], 1)
        self.assertEqual(res["overall"]["accepted_unique_criteria"], 1)
        self.assertEqual(res["overall"]["accepted_per_hour"], 0.5)
        self.assertEqual(res["blocker_counts"], {"missing_evidence_ref": 1})
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_missing_timestamps_stay_null(self) -> None:
        res = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[_rec("e1", startedAt=None, endedAt=None)],
            as_of=AS_OF,
        )
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["overall"]["elapsed_n"], 0)
        self.assertIsNone(res["overall"]["p50_seconds"])
        self.assertIsNone(res["overall"]["p90_seconds"])
        self.assertIsNone(res["overall"]["accepted_per_hour"])

    def test_dedup_and_conflict(self) -> None:
        dup = _rec("e-dup")
        res_dedup = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[dup, dict(dup)],
            as_of=AS_OF,
        )
        self.assertEqual(res_dedup["status"], "PASS")
        self.assertEqual(res_dedup["deduplicated_count"], 1)
        self.assertEqual(res_dedup["overall"]["record_count"], 1)

        res_conflict = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[dup, _rec("e-dup", stage="TESTED")],
            as_of=AS_OF,
        )
        self.assertEqual(res_conflict["status"], "FAIL")
        self.assertIn("record_conflict", res_conflict["findings"])
        self.assertEqual(len(res_conflict["conflicts"]), 1)

    def test_self_verification_missing_evidence_and_version_separation(self) -> None:
        r_self = _rec("e-self", stage="ACCEPTED", criterionId="C-1", criterionVersion=1, evidenceSha256="c" * 64, verifierActor="agent:gemini")
        res_self = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[r_self],
            as_of=AS_OF,
        )
        self.assertEqual(res_self["status"], "FAIL")
        self.assertIn("self_verification_forbidden", res_self["findings"])

        r_no_ev = _rec("e-noev", stage="EVIDENCE_BOUND")
        res_no_ev = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[r_no_ev],
            as_of=AS_OF,
        )
        self.assertEqual(res_no_ev["status"], "FAIL")
        self.assertIn("missing_evidence_digest", res_no_ev["findings"])

        r_v1 = _rec("e-v1", stage="ACCEPTED", criterionId="C-1", criterionVersion=1, evidenceSha256="c" * 64, verifierActor="app/verifier")
        r_v2 = _rec("e-v2", stage="ACCEPTED", criterionId="C-1", criterionVersion=2, evidenceSha256="d" * 64, verifierActor="app/verifier")
        res_vers = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[r_v1, r_v2],
            as_of=AS_OF,
        )
        self.assertEqual(res_vers["overall"]["accepted_unique_criteria"], 2)

    def test_window_comparison_and_scope_mismatch(self) -> None:
        res_ok = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[_rec("e1", stage="BLOCKED", blockerCode="missing_text")],
            as_of=AS_OF,
            previous_summary={
                "expected_repos": ["uritime/urireactor"],
                "accepted_unique_criteria": 0,
                "blocked_count": 3,
                "rework_count": 2,
            },
        )
        self.assertEqual(res_ok["status"], "PASS")
        self.assertEqual(
            res_ok["window_comparison"],
            {
                "denominator_repos": ["uritime/urireactor"],
                "accepted_delta": 0,
                "blocked_delta": -2,
                "rework_delta": -2,
            },
        )

        res_bad = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[_rec("e1")],
            as_of=AS_OF,
            previous_summary={
                "expected_repos": ["wellmanifest/report"],
                "accepted_unique_criteria": 0,
                "blocked_count": 0,
                "rework_count": 0,
            },
        )
        self.assertEqual(res_bad["status"], "FAIL")
        self.assertIn("comparison_scope_mismatch", res_bad["findings"])

    def test_hygiene_leaks_and_timestamp_order_fail_closed(self) -> None:
        host_path = "/" + "home/alice/work"
        fake_secret = "gh" + "p_" + "A" * 24
        res = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor"],
            records=[
                _rec("e-leak", evidenceRef=host_path, taskRef=fake_secret),
                _rec("e-order", startedAt="2026-12-29T13:20:00Z", endedAt="2026-12-29T13:10:00Z"),
            ],
            as_of=AS_OF,
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("host_path_leak_detected", res["findings"])
        self.assertIn("secret_leak_detected", res["findings"])
        self.assertIn("invalid_timestamp_order", res["findings"])

    def test_partial_coverage_and_invalid_window_hours(self) -> None:
        res = build_bottleneck_report(
            expected_exchange=EXCHANGE,
            expected_repos=["uritime/urireactor", "wellmanifest/report"],
            records=[_rec("e1")],
            as_of=AS_OF,
        )
        self.assertEqual(res["status"], "PARTIAL")
        self.assertFalse(res["valid"])
        self.assertEqual(res["coverage"]["missing_repos"], ["wellmanifest/report"])

        with self.assertRaises(ContractError):
            build_bottleneck_report(
                expected_exchange=EXCHANGE,
                expected_repos=["uritime/urireactor"],
                records=[],
                as_of=AS_OF,
                window_hours=True,
            )


if __name__ == "__main__":
    unittest.main()
