# SPDX-License-Identifier: Apache-2.0
"""Unit tests for operations/multi_agent_readback.py (Atlas r6.53 P4)."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from multi_agent_readback import (  # noqa: E402
    MULTI_AGENT_READBACK_SCHEMA,
    consolidate_multi_agent_readback,
)
from return_bundle import build_return_bundle_manifest, write_return_bundle_zip  # noqa: E402
from return_package_validator import validate_return_package  # noqa: E402

EXCHANGE = {
    "release": "r6.53",
    "revision": "20261229-114457Z",
    "deltaSha": "a" * 64,
}


def _receipt(
    *,
    event_id: str = "evt-001",
    repo: str = "wellmanifest/report",
    ticket: str = "ticket-016",
    head: str = "1" * 40,
    agent: str = "agent:antigravity",
    worktree: str = ".worktrees/ticket-016",
    status: str = "ACCEPTED",
    evidence_ref: str = "receipt:github-pr:wellmanifest/report:18",
    evidence_sha: str | None = "b" * 64,
    verifier: str | None = "ifuri-validator-agent[bot]",
    exchange: dict | None = None,
    gaps: list[str] | None = None,
) -> dict:
    doc = {
        "eventId": event_id,
        "ticketRef": ticket,
        "repo": repo,
        "head": head,
        "agentRef": agent,
        "worktreeRef": worktree,
        "exchange": dict(EXCHANGE) if exchange is None else exchange,
        "timestamp": "2026-12-29T12:00:00Z",
        "status": status,
        "evidenceRef": evidence_ref,
        "evidenceSha256": evidence_sha,
        "gaps": [] if gaps is None else gaps,
    }
    if verifier is not None:
        doc["verifierActor"] = verifier
    return doc


class MultiAgentReadbackTests(unittest.TestCase):
    def test_complete_consolidation_with_dedupe_and_bundle_integration(self) -> None:
        r1 = _receipt(event_id="evt-1", repo="wellmanifest/report", ticket="ticket-016", status="ACCEPTED")
        r1_dup = copy.deepcopy(r1)
        r2 = _receipt(
            event_id="evt-2",
            repo="tellmesh/tellmesh",
            ticket="ticket-009",
            head="2" * 40,
            status="MERGED",
            evidence_ref="receipt:github-pr:tellmesh/tellmesh:9",
            evidence_sha="c" * 64,
        )
        res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report", "tellmesh/tellmesh"],
            receipts=[r1, r1_dup, r2],
        )
        self.assertEqual(res["schema"], MULTI_AGENT_READBACK_SCHEMA)
        self.assertEqual(res["status"], "PASS")
        self.assertIs(res["valid"], True)
        self.assertEqual(res["deduplicated_count"], 1)
        self.assertEqual(len(res["receipts"]), 2)
        self.assertEqual(res["conflicts"], [])
        self.assertEqual(res["coverage"]["state"], "complete")
        self.assertEqual(res["acceptance_summary"]["accepted_with_independent_verifier"], 1)
        self.assertEqual(res["acceptance_summary"]["unaccepted_or_pending"], 1)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")
        self.assertEqual(len(res["readback_digest"]), 64)

        payload = (json.dumps(res, sort_keys=True, indent=2) + "\n").encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            manifest = build_return_bundle_manifest(
                bundle_id="bundle-r653-readback",
                scope="scope://wellmanifest/report/multi-agent-readback",
                audience="owner",
                created="2026-12-29",
                source_revision="3" * 40,
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                artifacts=[{"path": "readback.json", "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}],
            )
            zpath = write_return_bundle_zip(Path(tmp) / "rb.zip", manifest=manifest, artifact_bytes={"readback.json": payload})
            val = validate_return_package(
                zpath,
                expected_scope="scope://wellmanifest/report/multi-agent-readback",
                expected_audience="owner",
            )
            self.assertEqual(val["status"], "PASS")

    def test_conflicting_event_id_and_task_slot_preserve_both_receipts(self) -> None:
        r1 = _receipt(event_id="evt-same", status="MERGED")
        r1_conflict = _receipt(event_id="evt-same", status="BLOCKED", evidence_sha=None)
        res_eid = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report"],
            receipts=[r1, r1_conflict],
        )
        self.assertEqual(res_eid["status"], "FAIL")
        self.assertIn("receipt_conflict", res_eid["findings"])
        self.assertEqual(res_eid["conflicts"][0]["kind"], "event_id_conflict")
        self.assertEqual(len(res_eid["conflicts"][0]["receipts"]), 2)

        s1 = _receipt(event_id="evt-a", status="TESTED")
        s2 = _receipt(event_id="evt-b", status="BLOCKED", evidence_sha=None)
        res_slot = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report"],
            receipts=[s1, s2],
        )
        self.assertEqual(res_slot["status"], "FAIL")
        self.assertIn("receipt_conflict", res_slot["findings"])
        self.assertEqual(res_slot["conflicts"][0]["kind"], "task_slot_conflict")
        self.assertEqual(len(res_slot["conflicts"][0]["receipts"]), 2)

    def test_independent_verifier_enforced_for_accepted(self) -> None:
        missing = _receipt(event_id="evt-m", status="ACCEPTED", verifier=None)
        self_ver = _receipt(event_id="evt-s", status="ACCEPTED", agent="agent:a", verifier="agent:a")
        res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report"],
            receipts=[missing, self_ver],
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("missing_independent_verifier", res["findings"])
        self.assertIn("self_verification_forbidden", res["findings"])

    def test_cycle_mismatch_fails_closed(self) -> None:
        stale = _receipt(exchange={"release": "r6.52", "revision": "20261229-112346Z", "deltaSha": "d" * 64})
        res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report"],
            receipts=[stale],
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("cycle_mismatch", res["findings"])

    def test_partial_coverage_explicit_unknown_vs_partial_readback(self) -> None:
        r1 = _receipt(repo="wellmanifest/report")
        res_strict = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report", "tellmesh/tellmesh"],
            receipts=[r1],
            allow_partial=False,
        )
        self.assertEqual(res_strict["status"], "UNKNOWN")
        self.assertEqual(res_strict["coverage"]["missing_repos"], ["tellmesh/tellmesh"])
        self.assertIn("partial_readback_coverage", res_strict["findings"])

        res_partial = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report", "tellmesh/tellmesh"],
            receipts=[r1],
            allow_partial=True,
        )
        self.assertEqual(res_partial["status"], "PARTIAL_READBACK")
        self.assertIs(res_partial["valid"], False)

    def test_secret_and_host_path_leaks_rejected(self) -> None:
        fake_secret = "s" + "k-" + ("e" * 24)
        fake_path = "/ho" + "me/exampleuser/wt"
        bad = _receipt(worktree=fake_path, gaps=[f"note {fake_secret}"])
        res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE,
            expected_repos=["wellmanifest/report"],
            receipts=[bad],
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("secret_leak_detected", res["findings"])
        self.assertIn("host_path_leak_detected", res["findings"])


if __name__ == "__main__":
    unittest.main()
