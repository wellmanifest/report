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

from multi_agent_readback import (
    MULTI_AGENT_READBACK_SCHEMA,
    consolidate_multi_agent_readback,
)
from return_bundle import build_return_bundle_manifest, write_return_bundle_zip
from return_package_validator import validate_return_package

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


def _redacted_link(
    orig_ref: str,
    orig_sha: str,
    deriv_sha: str,
    *,
    deriv_ref: str | None = None,
    transforms: list[str] | None = None,
) -> dict:
    link: dict = {
        "originalEvidenceRef": orig_ref,
        "originalSha256": orig_sha,
        "derivativeRef": orig_ref if deriv_ref is None else deriv_ref,
        "derivativeSha256": deriv_sha,
        "redactionReason": "planfile_pytest_output_home_path_redaction",
        "redactedBy": "agent:atlas-assembler",
        "redactedAt": "2026-12-29T12:43:29Z",
    }
    if transforms is not None:
        link["transforms"] = transforms
    return link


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

    def test_r655_eleven_receipts_full_vs_compact_redacted_bundle(self) -> None:
        receipts = []
        full_bundle: dict[str, str] = {}
        compact_bundle: dict[str, str] = {}
        for i in range(11):
            orig_ref = f"lane/artifact-{i:02d}.json"
            orig_sha = f"{i:02x}" * 32
            rec = _receipt(
                event_id=f"evt-{i:02d}", repo="prototypowanie/fabless" if i >= 8 else "wellmanifest/report",
                ticket=f"ticket-{i:03d}", head=f"{i:01x}" * 40, status="TESTED",
                evidence_ref=orig_ref, evidence_sha=orig_sha, verifier=None,
            )
            full_bundle[orig_ref] = orig_sha
            if i >= 8:
                deriv_sha = f"{i + 0x10:02x}" * 32
                rec["redactedEvidence"] = _redacted_link(
                    orig_ref, orig_sha, deriv_sha, transforms=["replace_home_with_tilde"],
                )
                compact_bundle[orig_ref] = deriv_sha
            else:
                compact_bundle[orig_ref] = orig_sha
            receipts.append(rec)

        repos = ["wellmanifest/report", "prototypowanie/fabless"]
        full_res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=repos, receipts=receipts, bundle_artifacts=full_bundle,
        )
        self.assertEqual(full_res["status"], "PASS")
        self.assertEqual(full_res["artifact_cross_check"]["exact_original_matches"], 11)
        self.assertEqual(full_res["artifact_cross_check"]["redacted_derivative_matches"], 0)
        self.assertIs(full_res["artifact_cross_check"]["hashes_equated"], False)
        self.assertEqual(len(full_res["redacted_derivatives"]), 3)
        self.assertEqual(full_res["status_counts"]["TESTED"], 11)
        self.assertIs(full_res["acceptance_granted"], False)
        self.assertEqual(full_res["production_gate"], "HOLD")

        compact_res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=repos, receipts=receipts, bundle_artifacts=compact_bundle,
        )
        self.assertEqual(compact_res["status"], "PASS")
        xc = compact_res["artifact_cross_check"]
        self.assertEqual(xc["exact_original_matches"], 8)
        self.assertEqual(xc["redacted_derivative_matches"], 3)
        self.assertEqual(xc["unlinked_mismatches"], 0)
        self.assertIs(xc["hashes_equated"], False)
        for item in compact_res["redacted_derivatives"]:
            self.assertNotEqual(item["original_sha256"], item["derivative_sha256"])
            self.assertEqual(item["receipt_status"], "TESTED")
        self.assertEqual(compact_res["acceptance_summary"]["accepted_with_independent_verifier"], 0)
        self.assertEqual(compact_res["acceptance_summary"]["unaccepted_or_pending"], 11)
        self.assertIs(compact_res["acceptance_granted"], False)
        self.assertEqual(compact_res["production_gate"], "HOLD")

    def test_distinct_derivative_path_linked_cleanly(self) -> None:
        orig_sha, deriv_sha = "1" * 64, "2" * 64
        rec = _receipt(status="TESTED", evidence_ref="raw/out.json", evidence_sha=orig_sha, verifier=None)
        rec["redactedEvidence"] = _redacted_link(
            "raw/out.json", orig_sha, deriv_sha, deriv_ref="compact/out.redacted.json",
        )
        res = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[rec],
            bundle_artifacts={"compact/out.redacted.json": deriv_sha},
        )
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["artifact_cross_check"]["entries"][0]["match_kind"], "REDACTED_DERIVATIVE_LINKED")
        self.assertEqual(res["artifact_cross_check"]["entries"][0]["derivative_ref"], "compact/out.redacted.json")

    def test_unlinked_tampered_and_missing_bundle_artifacts_fail_closed(self) -> None:
        orig_sha, bad_sha = "3" * 64, "4" * 64
        r_unlinked = _receipt(event_id="e1", status="TESTED", evidence_ref="a.json", evidence_sha=orig_sha, verifier=None)
        res_u = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_unlinked],
            bundle_artifacts={"a.json": bad_sha},
        )
        self.assertEqual(res_u["status"], "FAIL")
        self.assertIn("unlinked_artifact_hash_mismatch", res_u["findings"])
        self.assertEqual(res_u["artifact_cross_check"]["unlinked_mismatches"], 1)

        r_tampered = _receipt(event_id="e2", status="TESTED", evidence_ref="b.json", evidence_sha=orig_sha, verifier=None)
        r_tampered["redactedEvidence"] = _redacted_link("b.json", orig_sha, "5" * 64)
        res_t = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_tampered],
            bundle_artifacts={"b.json": bad_sha},
        )
        self.assertEqual(res_t["status"], "FAIL")
        self.assertIn("redacted_derivative_hash_mismatch", res_t["findings"])
        self.assertEqual(res_t["artifact_cross_check"]["derivative_mismatches"], 1)

        res_m = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_unlinked],
            bundle_artifacts={},
        )
        self.assertEqual(res_m["status"], "FAIL")
        self.assertIn("missing_bundle_artifact", res_m["findings"])
        self.assertEqual(res_m["artifact_cross_check"]["missing_artifacts"], 1)

    def test_invalid_redacted_evidence_rules_and_slot_conflict(self) -> None:
        orig_sha, deriv_sha = "6" * 64, "7" * 64
        r_eq = _receipt(event_id="eq", status="TESTED", evidence_ref="r.json", evidence_sha=orig_sha, verifier=None)
        r_eq["redactedEvidence"] = _redacted_link("r.json", orig_sha, orig_sha)
        res_eq = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_eq],
        )
        self.assertEqual(res_eq["status"], "FAIL")
        self.assertIn("redacted_hash_equals_original", res_eq["findings"])

        r_mm = _receipt(event_id="mm", status="TESTED", evidence_ref="r.json", evidence_sha=orig_sha, verifier=None)
        r_mm["redactedEvidence"] = _redacted_link("other.json", "8" * 64, deriv_sha)
        res_mm = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_mm],
        )
        self.assertEqual(res_mm["status"], "FAIL")
        self.assertIn("redacted_original_mismatch", res_mm["findings"])

        fake_path = "/ho" + "me/exampleuser/redacted.json"
        r_bad = _receipt(event_id="bd", status="TESTED", evidence_ref="r.json", evidence_sha=orig_sha, verifier=None)
        r_bad["redactedEvidence"] = _redacted_link("r.json", orig_sha, deriv_sha, deriv_ref=fake_path)
        res_bad = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_bad],
        )
        self.assertEqual(res_bad["status"], "FAIL")
        self.assertIn("invalid_redacted_evidence_link", res_bad["findings"])
        self.assertIn("host_path_leak_detected", res_bad["findings"])

        s1 = _receipt(event_id="s1", status="TESTED", evidence_ref="r.json", evidence_sha=orig_sha, verifier=None)
        s1["redactedEvidence"] = _redacted_link("r.json", orig_sha, "9" * 64)
        s2 = _receipt(event_id="s2", status="TESTED", evidence_ref="r.json", evidence_sha=orig_sha, verifier=None)
        s2["redactedEvidence"] = _redacted_link("r.json", orig_sha, "a" * 64)
        res_sc = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[s1, s2],
        )
        self.assertEqual(res_sc["status"], "FAIL")
        self.assertIn("receipt_conflict", res_sc["findings"])
        self.assertEqual(len(res_sc["conflicts"][0]["receipts"]), 2)

        r_unver = _receipt(event_id="uv", status="ACCEPTED", evidence_ref="r.json", evidence_sha=orig_sha, verifier=None)
        r_unver["redactedEvidence"] = _redacted_link("r.json", orig_sha, deriv_sha)
        res_uv = consolidate_multi_agent_readback(
            expected_exchange=EXCHANGE, expected_repos=["wellmanifest/report"], receipts=[r_unver],
        )
        self.assertEqual(res_uv["status"], "FAIL")
        self.assertIn("missing_independent_verifier", res_uv["findings"])


if __name__ == "__main__":
    unittest.main()
