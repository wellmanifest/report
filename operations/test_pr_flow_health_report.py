# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.pr_flow_health_report.render_pr_flow_health_report."""

from __future__ import annotations

import hashlib
import unittest
from typing import Any

import pr_flow_health_report as pfhr


def _sha(char: str) -> str:
    return char * 40


def _obs(
    repo: str = "wellmanifest/report",
    pr: int | str = 54,
    *,
    head: str = "a" * 40,
    base: str | None = "b" * 40,
    ticket: str | None = "ticket-054",
    observed_at: str = "2026-12-30T11:00:00Z",
    source: str = "github-api:pr-view",
    check_status: str = "PASSED",
    review_status: str = "REVIEW_PENDING",
    flow_state: str = "REVIEW_PENDING",
    evidence: str | None = "github-pr:evidence",
    unknown_reason: str | None = None,
    acceptance_actor: str | None = None,
) -> dict[str, Any]:
    return {
        "repository": repo,
        "pr_reference": pr,
        "ticket_reference": ticket,
        "observed_at": observed_at,
        "source_identity": source,
        "head_revision": head,
        "base_revision": base,
        "check_status": check_status,
        "review_status": review_status,
        "flow_state": flow_state,
        "evidence_reference": evidence,
        "unknown_reason": unknown_reason,
        "acceptance_actor": acceptance_actor,
    }


def _snapshot(
    observations: list[dict[str, Any]] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": "atlas.pr-flow-health/v1-draft",
        "purpose": "observation_and_review_only",
        "authority": False,
        "auto_import": False,
        "production_gate": "HOLD",
        "observations": (
            observations
            if observations is not None
            else [
                _obs(pr=1, head=_sha("1"), check_status="QUEUED", review_status="REVIEW_PENDING", flow_state="QUEUED"),
                _obs(pr=2, head=_sha("2"), check_status="RUNNING", review_status="REVIEW_PENDING", flow_state="RUNNING"),
                _obs(pr=3, head=_sha("3"), check_status="FAILED", review_status="REVIEW_PENDING", flow_state="FAILED"),
                _obs(pr=4, head=_sha("4"), check_status="PASSED", review_status="REVIEW_PENDING", flow_state="REVIEW_PENDING"),
                _obs(pr=5, head=_sha("5"), check_status="PASSED", review_status="OWNER_DECISION", flow_state="OWNER_DECISION"),
                _obs(pr=6, head=_sha("6"), check_status="UNKNOWN", review_status="UNKNOWN", flow_state="UNKNOWN", unknown_reason="missing check log"),
                _obs(pr=7, head=_sha("7"), check_status="PASSED", review_status="MERGED_SOURCE", flow_state="MERGED_SOURCE"),
                _obs(
                    pr=8,
                    head=_sha("8"),
                    check_status="PASSED",
                    review_status="ACCEPTED_INDEPENDENT",
                    flow_state="ACCEPTED_INDEPENDENT",
                    evidence="attestation:ur-01:sha256:abc",
                    acceptance_actor="reviewer:independent-alice",
                ),
            ]
        ),
    }
    body.update(overrides)
    return body


class PrFlowHealthReportTests(unittest.TestCase):
    def test_valid_snapshot_all_eight_states_determinism_and_boundaries(self) -> None:
        snap = _snapshot()
        first = pfhr.render_pr_flow_health_report(snap)
        second = pfhr.render_pr_flow_health_report(snap)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], pfhr.PR_FLOW_HEALTH_REPORT_SCHEMA)
        self.assertTrue(first["valid"])
        self.assertEqual(first["status"], "HOLD")
        self.assertEqual(first["observation_count"], 8)
        self.assertEqual(first["counts_by_state"], {state: 1 for state in pfhr.OBSERVED_STATES})
        self.assertEqual(first["queued_vs_failed"], {"queued": 1, "failed": 1, "unknown": 1})
        self.assertEqual(first["accepted_independent_count"], 1)
        self.assertTrue(first["source_snapshot_digest"].startswith("sha256:"))
        self.assertEqual(first["validation_findings"], [])
        self.assertEqual(first["authority"], pfhr.AUTHORITY)
        for flag in (
            "grants_execution_authority",
            "execution_allowed",
            "auto_import",
            "acceptance_granted",
            "can_dispatch_or_retry",
            "can_merge_or_approve",
        ):
            self.assertIs(first[flag], False, msg=flag)
        self.assertEqual(first["production_gate"], "HOLD")
        for heading in (
            "# PR Flow Health Report",
            "## Observations",
            "## Findings",
            "## Authority Boundaries",
        ):
            self.assertIn(heading, first["markdown"])
        expected_md_digest = (
            "sha256:" + hashlib.sha256(first["markdown"].encode("utf-8")).hexdigest()
        )
        self.assertEqual(first["markdown_digest"], expected_md_digest)

    def test_fail_closed_envelope_errors(self) -> None:
        self.assertFalse(pfhr.render_pr_flow_health_report(["bad"])["valid"])  # type: ignore[arg-type]
        self.assertFalse(pfhr.render_pr_flow_health_report(_snapshot(schema="other/v9"))["valid"])
        for field, bad_val in (
            ("authority", True),
            ("auto_import", True),
            ("production_gate", "OPEN"),
            ("grants_execution_authority", True),
            ("execution_allowed", True),
            ("purpose", ""),
        ):
            res = pfhr.render_pr_flow_health_report(_snapshot(**{field: bad_val}))
            self.assertFalse(res["valid"], msg=field)
            self.assertEqual(res["status"], "FAIL", msg=field)
        self.assertFalse(pfhr.render_pr_flow_health_report(_snapshot(observations=[]))["valid"])

    def test_provenance_and_duplicate_validation(self) -> None:
        missing_head = pfhr.render_pr_flow_health_report(_snapshot([_obs(head="")]))
        self.assertFalse(missing_head["valid"])
        self.assertTrue(any("head_revision" in f for f in missing_head["validation_findings"]))

        short_head = pfhr.render_pr_flow_health_report(_snapshot([_obs(head="deadbeef")]))
        self.assertFalse(short_head["valid"])

        bad_base = pfhr.render_pr_flow_health_report(_snapshot([_obs(base="1234")]))
        self.assertFalse(bad_base["valid"])

        missing_ts = pfhr.render_pr_flow_health_report(_snapshot([_obs(observed_at="10:44 CET")]))
        self.assertFalse(missing_ts["valid"])

        missing_src = pfhr.render_pr_flow_health_report(_snapshot([_obs(source="   ")]))
        self.assertFalse(missing_src["valid"])

        dup = pfhr.render_pr_flow_health_report(
            _snapshot([_obs(pr=10, head=_sha("c")), _obs(pr="10", head=_sha("c"))])
        )
        self.assertFalse(dup["valid"])
        self.assertTrue(any("duplicates" in f for f in dup["validation_findings"]))

    def test_accepted_independent_unknown_and_queue_vs_failure_rules(self) -> None:
        merged_only = pfhr.render_pr_flow_health_report(
            _snapshot([_obs(check_status="PASSED", review_status="MERGED_SOURCE", flow_state="MERGED_SOURCE")])
        )
        self.assertTrue(merged_only["valid"])
        self.assertEqual(merged_only["accepted_independent_count"], 0)

        no_evidence = pfhr.render_pr_flow_health_report(
            _snapshot([
                _obs(
                    review_status="ACCEPTED_INDEPENDENT",
                    flow_state="ACCEPTED_INDEPENDENT",
                    evidence=None,
                    acceptance_actor="reviewer:alice",
                )
            ])
        )
        self.assertFalse(no_evidence["valid"])
        self.assertTrue(any("evidence_reference" in f for f in no_evidence["validation_findings"]))

        no_actor = pfhr.render_pr_flow_health_report(
            _snapshot([
                _obs(
                    review_status="ACCEPTED_INDEPENDENT",
                    flow_state="ACCEPTED_INDEPENDENT",
                    evidence="attestation:1",
                    acceptance_actor=None,
                )
            ])
        )
        self.assertFalse(no_actor["valid"])
        self.assertTrue(any("acceptance_actor" in f for f in no_actor["validation_findings"]))

        for field in ("flow_state", "check_status", "review_status"):
            res = pfhr.render_pr_flow_health_report(
                _snapshot([_obs(**{field: "UNKNOWN"}, unknown_reason=None)])
            )
            self.assertFalse(res["valid"], msg=field)
            self.assertTrue(any("unknown_reason" in f for f in res["validation_findings"]), msg=field)

        queued_failed = pfhr.render_pr_flow_health_report(
            _snapshot([_obs(flow_state="QUEUED", check_status="FAILED")])
        )
        self.assertFalse(queued_failed["valid"])
        self.assertTrue(any("QUEUED while check_status is FAILED" in f for f in queued_failed["validation_findings"]))

        failed_queued = pfhr.render_pr_flow_health_report(
            _snapshot([_obs(flow_state="FAILED", check_status="QUEUED", review_status="REVIEW_PENDING")])
        )
        self.assertFalse(failed_queued["valid"])
        self.assertTrue(any("FAILED while check_status is QUEUED" in f for f in failed_queued["validation_findings"]))

        # CHANGES_REQUESTED can legitimately mark flow_state FAILED even while checks are queued.
        changes_req = pfhr.render_pr_flow_health_report(
            _snapshot([_obs(flow_state="FAILED", check_status="QUEUED", review_status="CHANGES_REQUESTED")])
        )
        self.assertTrue(changes_req["valid"])

    def test_hygiene_redaction(self) -> None:
        for unsafe in (
            "/h" + "ome/alice/private/flow.json",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        ):
            res = pfhr.render_pr_flow_health_report(
                _snapshot([_obs(source=unsafe, evidence=unsafe)])
            )
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")
            self.assertIsNone(res["source_snapshot_digest"])
            self.assertTrue(
                any(f.startswith("RPT-HYGIENE-001:") for f in res["validation_findings"])
            )
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
