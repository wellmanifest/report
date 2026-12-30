# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.gate_register_report.render_gate_register_report."""

from __future__ import annotations

import hashlib
import unittest
from typing import Any

import gate_register_report as grr


def _gate(
    gid: str,
    *,
    title: str = "Sample Gate",
    repo: str = "wellmanifest/report",
    status: str = "HOLD_REVIEW",
    deps: list[str] | None = None,
    evidence: str = "observed readback",
    cond: str = "independent acceptance",
) -> dict[str, Any]:
    return {
        "id": gid,
        "title": title,
        "responsible_repo": repo,
        "status": status,
        "dependencies": list(deps or []),
        "observed_evidence": evidence,
        "acceptance_condition": cond,
    }


def _register(
    gates: list[dict[str, Any]] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": "atlas.gate-register/v1-draft",
        "as_of": "2026-12-30 10:38 CET",
        "purpose": "read-only qualification review",
        "execution_authority": False,
        "auto_import": False,
        "production_gate": "HOLD",
        "gates": (
            gates
            if gates is not None
            else [
                _gate("G01", status="PASS_SOURCE_REPORTED"),
                _gate("G02", status="ACCEPTED"),
                _gate("G03", status="HOLD_REVIEW", deps=["G01"]),
                _gate("G04", status="FAIL_REPORTED", deps=["G03"]),
                _gate("G05", status="UNKNOWN_NATIVE"),
                _gate("G06", status="DEFERRED"),
            ]
        ),
    }
    body.update(overrides)
    return body


class GateRegisterReportTests(unittest.TestCase):
    def test_valid_register_determinism_and_counts(self) -> None:
        reg = _register()
        first = grr.render_gate_register_report(reg)
        second = grr.render_gate_register_report(reg)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], grr.GATE_REGISTER_REPORT_SCHEMA)
        self.assertTrue(first["valid"])
        self.assertEqual(first["status"], "HOLD")
        self.assertEqual(first["gate_count"], 6)
        self.assertEqual(
            first["counts_by_category"],
            {
                "pass_source": 1,
                "pass_accepted": 1,
                "hold": 1,
                "fail": 1,
                "unknown": 1,
                "deferred": 1,
            },
        )
        self.assertEqual(first["blocked_gate_ids"], ["G03", "G04"])
        self.assertTrue(first["source_register_digest"].startswith("sha256:"))
        self.assertEqual(first["validation_findings"], [])
        self.assertEqual(first["authority"], grr.AUTHORITY)
        self.assertIs(first["grants_execution_authority"], False)
        self.assertIs(first["execution_allowed"], False)
        self.assertIs(first["auto_import"], False)
        self.assertIs(first["acceptance_granted"], False)
        self.assertEqual(first["production_gate"], "HOLD")
        for heading in (
            "# Atlas Gate Register Report",
            "## Gates",
            "## Findings",
            "## Authority Boundaries",
        ):
            self.assertIn(heading, first["markdown"])
        expected_md_digest = (
            "sha256:" + hashlib.sha256(first["markdown"].encode("utf-8")).hexdigest()
        )
        self.assertEqual(first["markdown_digest"], expected_md_digest)

    def test_fail_closed_envelope_and_graph_errors(self) -> None:
        non_map = grr.render_gate_register_report(["bad"])  # type: ignore[arg-type]
        self.assertFalse(non_map["valid"])
        self.assertEqual(non_map["status"], "FAIL")

        wrong_schema = grr.render_gate_register_report(_register(schema="other/v9"))
        self.assertFalse(wrong_schema["valid"])
        self.assertEqual(wrong_schema["status"], "FAIL")

        for field, bad_val in (
            ("execution_authority", True),
            ("auto_import", True),
            ("production_gate", "OPEN"),
        ):
            res = grr.render_gate_register_report(_register(**{field: bad_val}))
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")

        self.assertFalse(grr.render_gate_register_report(_register(gates=[]))["valid"])

        dup = grr.render_gate_register_report(_register([_gate("G01"), _gate("G01")]))
        self.assertFalse(dup["valid"])
        self.assertTrue(any("duplicate gate id G01" in f for f in dup["validation_findings"]))

        bad_id = grr.render_gate_register_report(_register([_gate("BAD")]))
        self.assertFalse(bad_id["valid"])

        dangling = grr.render_gate_register_report(_register([_gate("G01", deps=["G99"])]))
        self.assertFalse(dangling["valid"])
        self.assertTrue(any("unknown dependency G99" in f for f in dangling["validation_findings"]))

        self_dep = grr.render_gate_register_report(_register([_gate("G01", deps=["G01"])]))
        self.assertFalse(self_dep["valid"])

        cycle = grr.render_gate_register_report(
            _register(
                [
                    _gate("G01", deps=["G03"]),
                    _gate("G02", deps=["G01"]),
                    _gate("G03", deps=["G02"]),
                ]
            )
        )
        self.assertFalse(cycle["valid"])
        self.assertTrue(any("dependency cycle" in f for f in cycle["validation_findings"]))

        transitive_violation = grr.render_gate_register_report(
            _register(
                [
                    _gate("G01", status="HOLD_REVIEW"),
                    _gate("G02", status="PASS", deps=["G01"]),
                    _gate("G03", status="ACCEPTED", deps=["G02"]),
                ]
            )
        )
        self.assertFalse(transitive_violation["valid"])
        self.assertTrue(
            any("gate G03 claims ACCEPTED while dependency G01" in f for f in transitive_violation["validation_findings"])
        )

    def test_hygiene_redaction(self) -> None:
        for unsafe in (
            "/h" + "ome/alice/private/gates.json",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        ):
            res = grr.render_gate_register_report(
                _register([_gate("G01", title=unsafe, evidence=unsafe)])
            )
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "FAIL")
            self.assertIsNone(res["source_register_digest"])
            self.assertEqual(res["blocked_gate_ids"], [])
            self.assertTrue(
                any(f.startswith("RPT-HYGIENE-001:") for f in res["validation_findings"])
            )
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
