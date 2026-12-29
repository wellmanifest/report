# SPDX-License-Identifier: Apache-2.0
"""Unit tests for operations/urg_markdown_receipt.py (all 9 URG Markdown schemas)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from return_bundle import build_return_bundle_manifest, write_return_bundle_zip  # noqa: E402
from return_package_validator import validate_return_package  # noqa: E402
from urg_markdown_receipt import (  # noqa: E402
    URG_ASSESSMENT_MARKDOWN_SCHEMA,
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
    URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
    URG_EXT_INDEX_MARKDOWN_SCHEMA,
    URG_GAP_DEFINITION_MARKDOWN_SCHEMA,
    URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
    URG_MARKDOWN_RECEIPT_SCHEMAS,
    URG_TEXT_GAP_MARKDOWN_SCHEMA,
    validate_urg_markdown_receipt,
)
from urg_markdown_receipts import SUPPORTED_URG_MARKDOWN_SCHEMAS  # noqa: E402


def _md_sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _base_criterion_audit(status: str = "PASS", md: str = "# Criterion Evidence File Audit\n") -> dict:
    return {
        "schema": URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
        "valid": True,
        "status": status,
        "report_digest": "sha256:" + "1" * 64,
        "markdown_digest": _md_sha(md),
        "markdown": md,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


class UrgMarkdownReceiptTests(unittest.TestCase):
    def test_schema_registry_contains_nine_schemas_with_parity(self) -> None:
        self.assertEqual(len(URG_MARKDOWN_RECEIPT_SCHEMAS), 11)
        self.assertIn(URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)
        self.assertIn(URG_CRITERION_GAPS_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)
        self.assertIn(URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)
        self.assertIn(URG_ASSESSMENT_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)
        self.assertIn(URG_GAP_DEFINITION_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)
        self.assertIn(URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA, URG_MARKDOWN_RECEIPT_SCHEMAS)
        self.assertEqual(set(URG_MARKDOWN_RECEIPT_SCHEMAS), set(SUPPORTED_URG_MARKDOWN_SCHEMAS))

    def test_all_five_prior_schemas_accept_valid_hold_receipts(self) -> None:
        rep = "sha256:" + "a" * 64
        md = "# Read-Only Report\n"
        md_sha = _md_sha(md)
        receipts = [
            {
                "schema": URG_TEXT_GAP_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": "advisory_only", "grants_execution_authority": False,
                "auto_reopen_done_cards": False, "blanket_import_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
                "promotes_criteria": 0,
            },
            {
                "schema": URG_EXT_INDEX_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": "advisory_only", "grants_execution_authority": False,
                "self_authenticating_accepted": False, "task_level_promotion_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
            },
            {
                "schema": URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": "advisory_only", "grants_execution_authority": False,
                "task_level_promotion_allowed": False, "auto_import": False,
                "acceptance_granted": False, "production_gate": "HOLD",
            },
            {
                "schema": URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
                "valid": True, "status": "HOLD", "report_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "criteria_promoted": 0, "authority": "advisory_only",
                "grants_execution_authority": False, "blanket_import_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
            },
            {
                "schema": URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
                "valid": True, "status": "PASS", "readback_digest": rep, "markdown_digest": md_sha,
                "markdown": md, "authority": False, "execution_allowed": False,
                "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
            },
        ]
        for receipt in receipts:
            with self.subTest(schema=receipt["schema"]):
                self.assertEqual(validate_urg_markdown_receipt(receipt), [])

    def test_criterion_file_audit_accepts_pass_and_unknown(self) -> None:
        for status in ("PASS", "UNKNOWN"):
            with self.subTest(status=status):
                self.assertEqual(validate_urg_markdown_receipt(_base_criterion_audit(status=status)), [])

    def test_criterion_file_audit_fail_and_tamper_rejected(self) -> None:
        self.assertEqual(
            validate_urg_markdown_receipt(_base_criterion_audit(status="FAIL")),
            ["urg_markdown_receipt_failed"],
        )
        tampered = _base_criterion_audit()
        tampered["markdown"] = "# Tampered\n"
        self.assertEqual(
            validate_urg_markdown_receipt(tampered),
            ["urg_markdown_digest_mismatch"],
        )

    def test_criterion_file_audit_invalid_invariants_rejected(self) -> None:
        bad_cases = [
            ("authority_true", {"authority": True}),
            ("authority_str", {"authority": "advisory_only"}),
            ("execution_allowed_true", {"execution_allowed": True}),
            ("auto_import_true", {"auto_import": True}),
            ("acceptance_granted_true", {"acceptance_granted": True}),
            ("gate_pass", {"production_gate": "PASS"}),
            ("missing_report_digest", {"report_digest": None}),
            ("bad_report_digest", {"report_digest": "sha256:bad"}),
            ("uses_readback_digest_only", {"report_digest": None, "readback_digest": "sha256:" + "1" * 64}),
            ("bad_markdown_digest", {"markdown_digest": "sha256:nothex"}),
            ("non_str_markdown", {"markdown": 123}),
            ("valid_false", {"valid": False}),
            ("bad_bytes", {"bytes": -1}),
            ("bad_deterministic", {"deterministic": False}),
            ("unknown_status", {"status": "MAYBE"}),
        ]
        for label, overrides in bad_cases:
            with self.subTest(case=label):
                payload = dict(_base_criterion_audit(), **overrides)
                self.assertEqual(
                    validate_urg_markdown_receipt(payload),
                    ["urg_markdown_receipt_invalid"],
                )

    def test_unknown_schema_rejected(self) -> None:
        self.assertEqual(
            validate_urg_markdown_receipt({"schema": "wellmanifest.urg/unknown/v1", "valid": True}),
            ["urg_markdown_receipt_invalid"],
        )

    def test_criterion_gaps_markdown_receipt_unit_and_bundle_e2e(self) -> None:
        md_text = "# Criterion Evidence Gaps\n\n- status: `UNKNOWN`\n"
        base = {
            "schema": URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "UNKNOWN",
            "report_digest": "sha256:" + "2" * 64,
            "markdown_digest": _md_sha(md_text),
            "markdown": md_text,
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        for st in ("PASS", "UNKNOWN"):
            with self.subTest(status=st):
                self.assertEqual(validate_urg_markdown_receipt(dict(base, status=st)), [])
        self.assertEqual(validate_urg_markdown_receipt(dict(base, status="FAIL")), ["urg_markdown_receipt_failed"])
        self.assertEqual(validate_urg_markdown_receipt(dict(base, markdown="# Tampered\n")), ["urg_markdown_digest_mismatch"])
        for label, overrides in (
            ("authority_true", {"authority": True}),
            ("execution_allowed_true", {"execution_allowed": True}),
            ("auto_import_true", {"auto_import": True}),
            ("acceptance_granted_true", {"acceptance_granted": True}),
            ("gate_pass", {"production_gate": "PASS"}),
            ("missing_report_digest", {"report_digest": None}),
        ):
            with self.subTest(case=label):
                self.assertEqual(validate_urg_markdown_receipt(dict(base, **overrides)), ["urg_markdown_receipt_invalid"])

        scope = "scope://wellmanifest/report/urg-7th-schema"
        def _bundle(tmp_dir: Path, name: str, payload: dict) -> Path:
            raw = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
            mf = build_return_bundle_manifest(
                bundle_id=f"bundle-{name}",
                scope=scope,
                audience="client",
                created="2026-12-29",
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                publication_state="review_only",
                artifacts=[{"path": "urg/gaps.json", "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
                limitations=(),
                source_revision="f" * 40,
                redaction_applied=True,
            )
            return write_return_bundle_zip(tmp_dir / f"{name}.zip", manifest=mf, artifact_bytes={"urg/gaps.json": raw})

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            ok = validate_return_package(_bundle(tp, "ok", base), expected_scope=scope, expected_audience="client")
            self.assertEqual((ok["status"], ok["findings"], ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "UNKNOWN"))
            fail = validate_return_package(_bundle(tp, "fail", dict(base, status="FAIL")), expected_scope=scope, expected_audience="client")
            self.assertEqual(fail["status"], "FAIL")
            self.assertIn("urg_markdown_receipt_failed", fail["findings"])
            tamp = validate_return_package(_bundle(tp, "tamp", dict(base, markdown="# Tampered\n")), expected_scope=scope, expected_audience="client")
            self.assertEqual(tamp["status"], "FAIL")
            self.assertIn("urg_markdown_digest_mismatch", tamp["findings"])

    def test_lifecycle_summary_markdown_receipt_unit_and_bundle_e2e(self) -> None:
        md_text = "# URG Gap Lifecycle Summary\n\n- `current_state`: `resolved`\n"
        base = {
            "schema": URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
            "valid": True,
            "current_state": "resolved",
            "summary_digest": "sha256:" + "3" * 64,
            "markdown_digest": _md_sha(md_text),
            "markdown": md_text,
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        for state in ("opened", "resolved", "reopened"):
            with self.subTest(state=state):
                self.assertEqual(validate_urg_markdown_receipt(dict(base, current_state=state)), [])
        self.assertEqual(validate_urg_markdown_receipt(dict(base, markdown="# Tampered\n")), ["urg_markdown_digest_mismatch"])
        for label, overrides in (
            ("invalid_state", {"current_state": "closed"}),
            ("authority_true", {"authority": True}),
            ("execution_allowed_true", {"execution_allowed": True}),
            ("auto_import_true", {"auto_import": True}),
            ("acceptance_granted_true", {"acceptance_granted": True}),
            ("gate_pass", {"production_gate": "PASS"}),
            ("missing_summary_digest", {"summary_digest": None}),
        ):
            with self.subTest(case=label):
                self.assertEqual(validate_urg_markdown_receipt(dict(base, **overrides)), ["urg_markdown_receipt_invalid"])

        scope = "scope://wellmanifest/report/urg-8th-schema"
        def _bundle(tmp_dir: Path, name: str, payload: dict) -> Path:
            raw = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
            mf = build_return_bundle_manifest(
                bundle_id=f"bundle-{name}",
                scope=scope,
                audience="client",
                created="2026-12-29",
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                publication_state="review_only",
                artifacts=[{"path": "urg/lifecycle.json", "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
                limitations=(),
                source_revision="a" * 40,
                redaction_applied=True,
            )
            return write_return_bundle_zip(tmp_dir / f"{name}.zip", manifest=mf, artifact_bytes={"urg/lifecycle.json": raw})

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            ok = validate_return_package(_bundle(tp, "lc-ok", base), expected_scope=scope, expected_audience="client")
            self.assertEqual((ok["status"], ok["findings"], ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "resolved"))
            tamp = validate_return_package(_bundle(tp, "lc-tamp", dict(base, markdown="# Tampered\n")), expected_scope=scope, expected_audience="client")
            self.assertEqual(tamp["status"], "FAIL")
            self.assertIn("urg_markdown_digest_mismatch", tamp["findings"])

    def test_assessment_markdown_receipt_unit_and_bundle_e2e(self) -> None:
        md_text = "# URG Gap Assessment\n\n- `state`: `resolved`\n"
        base = {
            "schema": URG_ASSESSMENT_MARKDOWN_SCHEMA,
            "valid": True,
            "state": "resolved",
            "assessment_digest": "sha256:" + "4" * 64,
            "markdown_digest": _md_sha(md_text),
            "markdown": md_text,
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        for state in ("unknown", "access_denied", "partial", "resolved", "contradicted"):
            with self.subTest(state=state):
                self.assertEqual(validate_urg_markdown_receipt(dict(base, state=state)), [])
        self.assertEqual(validate_urg_markdown_receipt(dict(base, markdown="# Tampered\n")), ["urg_markdown_digest_mismatch"])
        for label, overrides in (
            ("invalid_state", {"state": "closed"}),
            ("authority_true", {"authority": True}),
            ("execution_allowed_true", {"execution_allowed": True}),
            ("auto_import_true", {"auto_import": True}),
            ("acceptance_granted_true", {"acceptance_granted": True}),
            ("gate_pass", {"production_gate": "PASS"}),
            ("missing_assessment_digest", {"assessment_digest": None}),
        ):
            with self.subTest(case=label):
                self.assertEqual(validate_urg_markdown_receipt(dict(base, **overrides)), ["urg_markdown_receipt_invalid"])

        scope = "scope://wellmanifest/report/urg-9th-schema"
        def _bundle(tmp_dir: Path, name: str, payload: dict) -> Path:
            raw = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
            mf = build_return_bundle_manifest(
                bundle_id=f"bundle-{name}",
                scope=scope,
                audience="client",
                created="2026-12-29",
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                publication_state="review_only",
                artifacts=[{"path": "urg/assessment.json", "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
                limitations=(),
                source_revision="b" * 40,
                redaction_applied=True,
            )
            return write_return_bundle_zip(tmp_dir / f"{name}.zip", manifest=mf, artifact_bytes={"urg/assessment.json": raw})

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            ok = validate_return_package(_bundle(tp, "as-ok", base), expected_scope=scope, expected_audience="client")
            self.assertEqual((ok["status"], ok["findings"], ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "resolved"))
            tamp = validate_return_package(_bundle(tp, "as-tamp", dict(base, markdown="# Tampered\n")), expected_scope=scope, expected_audience="client")
            self.assertEqual(tamp["status"], "FAIL")
            self.assertIn("urg_markdown_digest_mismatch", tamp["findings"])

    def test_hygiene_scan_rejects_secret_host_path_and_luhn_pan_even_with_valid_digest(self) -> None:
        fake_secret = "s" + "k-" + ("A" * 24)
        fake_path = "/h" + "ome/alice/secret.txt"
        fake_pan = "4111" + (" 1111" * 3)
        for label, leaked, expected_code in (
            ("secret", fake_secret, "secret_pattern_detected"),
            ("host_path", fake_path, "host_path_leak"),
            ("pan", fake_pan, "payment_card_pan_forbidden"),
        ):
            with self.subTest(case=label):
                payload = dict(
                    _base_criterion_audit(status="PASS", md=leaked),
                    markdown_digest=_md_sha(leaked),
                )
                self.assertIn(expected_code, validate_urg_markdown_receipt(payload))

    def test_gap_definition_markdown_receipt_unit_and_bundle_e2e(self) -> None:
        md_text = "# URG Gap Definition\n\n- `id`: `urn:uritime:gap:sample-001`\n"
        base = {
            "schema": URG_GAP_DEFINITION_MARKDOWN_SCHEMA,
            "valid": True,
            "gap_id": "urn:uritime:gap:sample-001",
            "gap_digest": "sha256:" + "5" * 64,
            "markdown_digest": _md_sha(md_text),
            "markdown": md_text,
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        self.assertEqual(validate_urg_markdown_receipt(base), [])
        self.assertEqual(
            validate_urg_markdown_receipt(dict(base, markdown="# Tampered\n")),
            ["urg_markdown_digest_mismatch"],
        )
        for bad in (
            {"gap_id": "not-a-urn"},
            {"gap_id": None},
            {"gap_digest": "bad"},
            {"authority": True},
            {"execution_allowed": True},
            {"production_gate": "PASS"},
        ):
            self.assertEqual(
                validate_urg_markdown_receipt(dict(base, **bad)),
                ["urg_markdown_receipt_invalid"],
            )
        scope = "scope://wellmanifest/report/urg-10th-schema"
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            raw = (json.dumps(base, sort_keys=True, indent=2) + "\n").encode("utf-8")
            mf = build_return_bundle_manifest(
                bundle_id="bundle-gd-ok",
                scope=scope,
                audience="client",
                created="2026-12-29",
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                publication_state="review_only",
                artifacts=[{"path": "urg/gap.json", "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
                limitations=(),
                source_revision="c" * 40,
                redaction_applied=True,
            )
            zp = write_return_bundle_zip(tp / "gd-ok.zip", manifest=mf, artifact_bytes={"urg/gap.json": raw})
            res = validate_return_package(zp, expected_scope=scope, expected_audience="client")
            self.assertEqual((res["status"], res["findings"]), ("PASS", []))
            self.assertNotIn("source_status", res["checks"]["urg_v1alpha2"]["artifacts"][0])


    def test_evidence_record_markdown_receipt_unit_and_bundle_e2e(self) -> None:
        md_text = "# URG Evidence Record\n\n- `id`: `urn:example:observation:1`\n"
        base = {
            "schema": URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
            "valid": True,
            "evidence_id": "urn:example:observation:1",
            "outcome": "observed",
            "evidence_digest": "sha256:" + "6" * 64,
            "markdown_digest": _md_sha(md_text),
            "markdown": md_text,
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        self.assertEqual(validate_urg_markdown_receipt(base), [])
        self.assertEqual(validate_urg_markdown_receipt(dict(base, outcome="access_denied")), [])
        self.assertEqual(
            validate_urg_markdown_receipt(dict(base, markdown="# Tampered\n")),
            ["urg_markdown_digest_mismatch"],
        )
        for bad in (
            {"outcome": "unknown"},
            {"outcome": None},
            {"evidence_id": "not-a-uri"},
            {"evidence_id": None},
            {"evidence_digest": "bad"},
            {"authority": True},
            {"execution_allowed": True},
            {"production_gate": "PASS"},
        ):
            self.assertEqual(
                validate_urg_markdown_receipt(dict(base, **bad)),
                ["urg_markdown_receipt_invalid"],
            )
        self.assertIn(
            "host_path_leak",
            validate_urg_markdown_receipt(dict(base, evidence_id="/h" + "ome/alice/secret")),
        )
        scope = "scope://wellmanifest/report/urg-11th-schema"
        with tempfile.TemporaryDirectory() as tmp:
            raw = (json.dumps(base, sort_keys=True, indent=2) + "\n").encode("utf-8")
            mf = build_return_bundle_manifest(
                bundle_id="bundle-ev-ok",
                scope=scope,
                audience="client",
                created="2026-12-29",
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                publication_state="review_only",
                artifacts=[{"path": "urg/ev.json", "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
                limitations=(),
                source_revision="d" * 40,
                redaction_applied=True,
            )
            zp = write_return_bundle_zip(Path(tmp) / "ev-ok.zip", manifest=mf, artifact_bytes={"urg/ev.json": raw})
            res = validate_return_package(zp, expected_scope=scope, expected_audience="client")
            self.assertEqual((res["status"], res["findings"]), ("PASS", []))
            self.assertEqual(res["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"], "observed")


if __name__ == "__main__":
    unittest.main()
