# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.evidence_view_report.render_evidence_view_report."""

from __future__ import annotations

import hashlib
import json
import unittest
from typing import Any

import evidence_view_report as evr

_REV_A = "a" * 40
_REV_B = "b" * 40
_DIGEST_A = "sha256:" + ("1" * 64)
_DIGEST_B = "sha256:" + ("2" * 64)


def _seal(body: dict[str, Any]) -> dict[str, Any]:
    unsigned = {key: value for key, value in body.items() if key != "view_digest"}
    encoded = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**unsigned, "view_digest": "sha256:" + hashlib.sha256(encoded).hexdigest()}


def _entry(
    *,
    source_identity: str = "uritime/urtlog",
    schema_version: str = "urtlog.ticket-evidence/v1",
    uri_namespace: str = "urtlog://event/evt-0001",
    observed_revision: str | None = _REV_A,
    scope: str = "ticket:PLF-100",
    qualification_state: str = "source_tested",
    freshness: str = "fresh",
    missing_capabilities: list[str] | None = None,
    evidence_digest: str | None = _DIGEST_A,
) -> dict[str, Any]:
    return {
        "source_identity": source_identity,
        "schema_version": schema_version,
        "uri_namespace": uri_namespace,
        "observed_revision": observed_revision,
        "scope": scope,
        "qualification_state": qualification_state,
        "freshness": freshness,
        "missing_capabilities": sorted(missing_capabilities or []),
        "evidence_digest": evidence_digest,
    }


def _build_view(
    *,
    entries: list[dict[str, Any]] | None = None,
    status: str | None = None,
    valid: bool | None = None,
    findings: list[str] | None = None,
    excluded_scope_count: int = 0,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rows = [_entry()] if entries is None else entries
    counts_by_state = {state: 0 for state in evr.QUALIFICATION_STATES}
    counts_by_freshness = {state: 0 for state in evr.FRESHNESS_STATES}
    by_key: dict[tuple[str, str], set[tuple[str | None, str]]] = {}
    caps: set[str] = set()
    for row in rows:
        counts_by_state[row["qualification_state"]] += 1
        counts_by_freshness[row["freshness"]] += 1
        by_key.setdefault((row["source_identity"], row["uri_namespace"]), set()).add(
            (row["observed_revision"], row["schema_version"])
        )
        caps.update(row["missing_capabilities"])
    ambiguous = sorted(
        f"{src}::{ns}" for (src, ns), variants in by_key.items() if len(variants) > 1
    )
    f_list = list(findings) if findings is not None else []
    if status is None:
        if (
            not rows
            or f_list
            or counts_by_state["unknown_or_not_run"] > 0
            or counts_by_freshness["stale"] > 0
            or ambiguous
            or caps
        ):
            status = "HOLD"
        else:
            status = "READY"
    if valid is None:
        valid = (not f_list) and bool(rows)
    body: dict[str, Any] = {
        "schema": evr.URIBUS_EVIDENCE_VIEW_SCHEMA,
        "authority": evr.AUTHORITY,
        "grants_execution_authority": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "valid": valid,
        "status": status,
        "entry_count": len(rows),
        "excluded_scope_count": excluded_scope_count,
        "counts_by_state": counts_by_state,
        "counts_by_freshness": counts_by_freshness,
        "ambiguous_mappings": ambiguous,
        "missing_capabilities": sorted(caps),
        "findings": f_list,
        "entries": rows,
    }
    if overrides:
        body.update(overrides)
    return _seal(body)


class EvidenceViewReportTests(unittest.TestCase):
    def test_ready_deterministic_and_non_authoritative(self) -> None:
        view = _build_view(excluded_scope_count=2)
        first = evr.render_evidence_view_report(view)
        second = evr.render_evidence_view_report(view)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], evr.EVIDENCE_VIEW_REPORT_SCHEMA)
        self.assertTrue(first["valid"])
        self.assertIs(first["upstream_valid"], True)
        self.assertEqual(first["status"], "READY")
        self.assertEqual(first["view_status"], "READY")
        self.assertEqual(first["source_view_digest"], view["view_digest"])
        self.assertEqual(first["entry_count"], 1)
        self.assertEqual(first["excluded_scope_count"], 2)
        self.assertEqual(first["validation_findings"], [])
        self.assertEqual(first["authority"], evr.AUTHORITY)
        self.assertIs(first["grants_execution_authority"], False)
        self.assertIs(first["execution_allowed"], False)
        self.assertIs(first["auto_import"], False)
        self.assertIs(first["acceptance_granted"], False)
        self.assertEqual(first["production_gate"], "HOLD")
        for heading in (
            "# URI Bus Evidence Metadata View Report",
            "## Entries",
            "## Ambiguous Mappings",
            "## Missing Capabilities",
            "## Findings",
            "## Authority Boundaries",
        ):
            self.assertIn(heading, first["markdown"])
        expected_md_digest = (
            "sha256:" + hashlib.sha256(first["markdown"].encode("utf-8")).hexdigest()
        )
        self.assertEqual(first["markdown_digest"], expected_md_digest)

    def test_hold_variants_and_valid_upstream_fail(self) -> None:
        empty_res = evr.render_evidence_view_report(_build_view(entries=[]))
        self.assertTrue(empty_res["valid"])
        self.assertIs(empty_res["upstream_valid"], False)
        self.assertEqual(empty_res["status"], "HOLD")
        self.assertEqual(empty_res["view_status"], "HOLD")

        stale_res = evr.render_evidence_view_report(
            _build_view(
                entries=[_entry(freshness="stale")],
                findings=["STALE_EVIDENCE"],
            )
        )
        self.assertTrue(stale_res["valid"])
        self.assertIs(stale_res["upstream_valid"], False)
        self.assertEqual(stale_res["status"], "HOLD")
        self.assertIn("STALE_EVIDENCE", stale_res["markdown"])

        unknown_res = evr.render_evidence_view_report(
            _build_view(entries=[_entry(qualification_state="unknown_or_not_run")])
        )
        self.assertTrue(unknown_res["valid"])
        self.assertIs(unknown_res["upstream_valid"], True)
        self.assertEqual(unknown_res["status"], "HOLD")

        ambig_res = evr.render_evidence_view_report(
            _build_view(
                entries=[
                    _entry(observed_revision=_REV_A, evidence_digest=_DIGEST_A),
                    _entry(observed_revision=_REV_B, evidence_digest=_DIGEST_B),
                ],
                findings=["AMBIGUOUS_MAPPING"],
            )
        )
        self.assertTrue(ambig_res["valid"])
        self.assertEqual(ambig_res["status"], "HOLD")
        self.assertEqual(ambig_res["ambiguous_mappings"], ["uritime/urtlog::urtlog://event/evt-0001"])
        self.assertIn("AMBIGUOUS_MAPPING", ambig_res["markdown"])

        caps_res = evr.render_evidence_view_report(
            _build_view(entries=[_entry(missing_capabilities=["ticket_attribution"])])
        )
        self.assertTrue(caps_res["valid"])
        self.assertIs(caps_res["upstream_valid"], True)
        self.assertEqual(caps_res["status"], "HOLD")
        self.assertEqual(caps_res["missing_capabilities"], ["ticket_attribution"])
        self.assertIn("ticket_attribution", caps_res["markdown"])

        upstream_fail = evr.render_evidence_view_report(
            _build_view(
                entries=[_entry()],
                status="FAIL",
                valid=False,
                findings=["UNVERIFIED_ACCEPTANCE_CLAIM"],
            )
        )
        self.assertTrue(upstream_fail["valid"])
        self.assertIs(upstream_fail["upstream_valid"], False)
        self.assertEqual(upstream_fail["status"], "FAIL")
        self.assertEqual(upstream_fail["view_status"], "FAIL")
        self.assertEqual(upstream_fail["validation_findings"], [])
        self.assertIn("UNVERIFIED_ACCEPTANCE_CLAIM", upstream_fail["markdown"])

    def test_fail_closed_validation_errors(self) -> None:
        non_map = evr.render_evidence_view_report(["bad"])  # type: ignore[arg-type]
        self.assertFalse(non_map["valid"])
        self.assertEqual(non_map["status"], "FAIL")
        self.assertEqual(non_map["view_status"], "invalid")

        tampered = _build_view()
        tampered["status"] = "HOLD"
        tampered_res = evr.render_evidence_view_report(tampered)
        self.assertFalse(tampered_res["valid"])
        self.assertEqual(tampered_res["view_status"], "invalid")
        self.assertTrue(
            any("view_digest does not match" in f for f in tampered_res["validation_findings"])
        )

        wrong_schema = _build_view(overrides={"schema": "other.schema/v1"})
        self.assertEqual(evr.render_evidence_view_report(wrong_schema)["view_status"], "invalid")

        for field, bad_val in (
            ("authority", "admin"),
            ("grants_execution_authority", True),
            ("execution_allowed", True),
            ("auto_import", True),
            ("acceptance_granted", True),
            ("production_gate", "OPEN"),
        ):
            escalated = _build_view(overrides={field: bad_val})
            res = evr.render_evidence_view_report(escalated)
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")
            self.assertEqual(res["view_status"], "invalid")

        bad_entry_count = _build_view(overrides={"entry_count": 5})
        self.assertEqual(evr.render_evidence_view_report(bad_entry_count)["view_status"], "invalid")

        bad_state_counts = _build_view(
            overrides={
                "counts_by_state": {
                    **{s: 0 for s in evr.QUALIFICATION_STATES},
                    "declared": 3,
                }
            }
        )
        self.assertEqual(
            evr.render_evidence_view_report(bad_state_counts)["view_status"], "invalid"
        )

        bad_fresh_counts = _build_view(
            overrides={"counts_by_freshness": {"fresh": 0, "stale": 1, "unknown": 0}}
        )
        self.assertEqual(
            evr.render_evidence_view_report(bad_fresh_counts)["view_status"], "invalid"
        )

        bad_ambig = _build_view(overrides={"ambiguous_mappings": ["ghost::ns"]})
        self.assertEqual(evr.render_evidence_view_report(bad_ambig)["view_status"], "invalid")

        bad_caps = _build_view(overrides={"missing_capabilities": ["ghost_cap"]})
        self.assertEqual(evr.render_evidence_view_report(bad_caps)["view_status"], "invalid")

        bad_uri = _build_view(entries=[_entry(uri_namespace="not a uri")])
        self.assertEqual(evr.render_evidence_view_report(bad_uri)["view_status"], "invalid")

        bad_ready = _build_view(
            entries=[_entry(qualification_state="unknown_or_not_run")],
            status="READY",
            valid=True,
        )
        self.assertEqual(evr.render_evidence_view_report(bad_ready)["view_status"], "invalid")

        bad_hold_no_reason = _build_view(entries=[_entry()], status="HOLD", valid=True)
        self.assertEqual(
            evr.render_evidence_view_report(bad_hold_no_reason)["view_status"], "invalid"
        )

        bad_fail_empty_findings = _build_view(
            entries=[_entry()], status="FAIL", valid=False, findings=[]
        )
        self.assertEqual(
            evr.render_evidence_view_report(bad_fail_empty_findings)["view_status"], "invalid"
        )

    def test_hygiene_redaction(self) -> None:
        for unsafe in (
            "/h" + "ome/alice/private/evidence.json",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        ):
            dirty = _build_view(
                entries=[
                    _entry(
                        source_identity=unsafe,
                        scope=unsafe,
                        missing_capabilities=[unsafe],
                    )
                ],
                findings=[unsafe],
                status="HOLD",
                valid=False,
            )
            res = evr.render_evidence_view_report(dirty)
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")
            self.assertEqual(res["view_status"], "invalid")
            self.assertIsNone(res["source_view_digest"])
            self.assertEqual(res["ambiguous_mappings"], [])
            self.assertEqual(res["missing_capabilities"], [])
            self.assertTrue(
                any(f.startswith("RPT-HYGIENE-001:") for f in res["validation_findings"])
            )
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
