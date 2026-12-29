# SPDX-License-Identifier: Apache-2.0
"""Unit tests for operations/return_package_validator.py (GAP-REG-VALIDATE-RETURN-008)."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from datetime import date
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import conformance  # noqa: E402
import delivery_conformance  # noqa: E402
from return_bundle import build_return_bundle_manifest, write_return_bundle_zip  # noqa: E402
from return_package_validator import (  # noqa: E402
    RETURN_PACKAGE_VALIDATION_SCHEMA,
    validate_return_package,
)

SCOPE = "scope://wellmanifest/report/return-pkg"
DAY = date(2026, 9, 14)


def _json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _valid_report_v2() -> dict:
    first = conformance.load(conformance.ROOT / "models/report-manifest.schema.json")["examples"][0]
    report = copy.deepcopy(first)
    path = "docs/ANALYSIS/EXAMPLE_REPORT.md"
    report["schema"] = delivery_conformance.MANIFEST_V2
    report["document"]["path"] = path
    for check in report["checks"]:
        check["execution"] = "real" if check["result"] in ("PASS", "FAIL") else "none"
    results = [check["result"] for check in report["checks"]]
    report["coverage"]["checks"] = {name: results.count(name) for name in delivery_conformance.RESULTS}
    report["acceptance"] = {"state": "pending", "reference": None}
    plan = {
        "schema": "wellmanifest.docs/delivery-plan/v1",
        "repository": report["owner"],
        "owner": report["owner"],
        "scope": "repository",
        "kind": "analysis",
        "id": report["id"],
        "path": path,
        "index": "docs/README.md",
        "standard_revision": "3" * 40,
        "policy_sha256": "4" * 64,
        "document_schema": "wellmanifest.docs/document/v2",
        "authority": "read-only-placement-evidence",
    }
    report["delivery"] = {
        "plan": plan,
        "plan_sha256": hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest(),
    }
    return report


def _valid_scope_export(audience: str = "client", scope: str = SCOPE) -> dict:
    return {
        "schema": "wellmanifest.scope/export/v1",
        "scope": scope,
        "audience": audience,
        "grant_id": "grant-synthetic-001",
        "data": {"summary": "synthetic"},
    }


def _valid_scope_visibility(scope: str = SCOPE) -> dict:
    return {
        "schema": "wellmanifest.scope/visibility/v1",
        "scope": scope,
        "fields": {"summary": ["client", "owner"], "internal_note": ["owner"]},
    }


def _valid_urg_gap(*, revision: int = 1, previous: str | None = None, scope: str = SCOPE) -> dict:
    return {
        "schema": "wellmanifest.urg/gap/v1alpha2",
        "id": "urn:uritime:gap:return-pkg-check",
        "revision": revision,
        "previous": previous,
        "scope": scope,
        "target": "repo:wellmanifest/report",
        "property": "coverage",
        "unit": "ratio",
        "frame": "utc",
        "phenomenon": "urt:v1:instant:2026-09-14T10:00:00Z",
        "region": None,
        "conditions": {"synthetic": {"type": "boolean", "value": True}},
        "recognized_at": "urt:v1:instant:2026-09-14T10:00:00Z",
        "recorded_at": "urt:v1:instant:2026-09-14T10:00:05Z",
        "hypothesis": None,
        "expected_evidence": "Signed synthetic test receipt",
    }


def _valid_urg_assessment() -> dict:
    return {
        "schema": "wellmanifest.urg/assessment/v1alpha1",
        "gap": "urn:uritime:gap:return-pkg-check",
        "gap_digest": "sha256:" + ("a" * 64),
        "as_of": "urt:v1:instant:2026-09-14T10:05:00Z",
        "state": "unknown",
        "value": None,
        "evidence": [],
        "denied": [],
        "ignored": [],
    }


def _write_bundle(
    tmp_dir: Path,
    payloads: dict[str, bytes],
    *,
    audience: str = "client",
    redaction_applied: bool = True,
    coverage_state: str = "complete",
    name: str = "bundle.zip",
) -> Path:
    artifacts = [
        {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        for path, data in sorted(payloads.items())
    ]
    count = len(artifacts)
    coverage = (
        {"state": "complete", "unit": "files", "expected": count, "observed": count, "unknown": 0}
        if coverage_state == "complete"
        else {"state": "partial", "unit": "files", "expected": count + 1, "observed": count, "unknown": 1}
    )
    manifest = build_return_bundle_manifest(
        bundle_id="bundle-val-001",
        scope=SCOPE,
        audience=audience,
        created="2026-09-14",
        coverage=coverage,
        publication_state="review_only",
        artifacts=artifacts,
        limitations=() if coverage_state == "complete" else ("one file missing",),
        source_revision="b" * 40,
        redaction_applied=redaction_applied,
    )
    return write_return_bundle_zip(tmp_dir / name, manifest=manifest, artifact_bytes=payloads)


class ReturnPackageValidatorTests(unittest.TestCase):
    def test_composite_bundle_passes_all_four_checks_non_authoritatively(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(
                Path(tmp),
                {
                    "report/manifest.json": _json_bytes(_valid_report_v2()),
                    "scope/export.json": _json_bytes(_valid_scope_export()),
                    "urg/gap.json": _json_bytes(_valid_urg_gap()),
                    "urg/assessment.json": _json_bytes(_valid_urg_assessment()),
                },
            )
            res = validate_return_package(
                bundle, expected_scope=SCOPE, expected_audience="client", today=DAY
            )
            self.assertEqual(res["schema"], RETURN_PACKAGE_VALIDATION_SCHEMA)
            self.assertEqual(res["status"], "PASS")
            self.assertIs(res["valid"], True)
            self.assertEqual(res["findings"], [])
            self.assertEqual(res["checks"]["bundle_manifest"]["status"], "PASS")
            self.assertEqual(res["checks"]["scope_secret_visibility"]["status"], "PASS")
            self.assertEqual(res["checks"]["report_v2"]["status"], "PASS")
            self.assertEqual(res["checks"]["urg_v1alpha2"]["status"], "PASS")
            self.assertEqual(res["authority"], "advisory_only")
            self.assertIs(res["execution_allowed"], False)
            self.assertIs(res["auto_import"], False)
            self.assertIs(res["acceptance_granted"], False)
            self.assertEqual(res["production_gate"], "HOLD")
            self.assertEqual(len(res["validation_digest"]), 64)
            # JSON-serializable output
            self.assertTrue(json.dumps(res))

    def test_absence_honesty_reports_not_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(Path(tmp), {"summary.md": b"# Clean summary\n"})
            res = validate_return_package(bundle, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["checks"]["report_v2"]["status"], "NOT_PRESENT")
            self.assertEqual(res["checks"]["urg_v1alpha2"]["status"], "NOT_PRESENT")

    def test_incomplete_coverage_returns_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(
                Path(tmp), {"summary.md": b"partial\n"}, coverage_state="partial"
            )
            res = validate_return_package(bundle, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(res["status"], "UNKNOWN")
            self.assertIs(res["valid"], False)
            self.assertEqual(res["findings"], ["incomplete_coverage"])

    def test_tampered_digest_stops_before_payload_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle = _write_bundle(tmp_path, {"summary.md": b"ok\n"}, name="orig.zip")
            tampered = tmp_path / "tampered.zip"
            with zipfile.ZipFile(bundle, "r") as src, zipfile.ZipFile(tampered, "w") as dst:
                for info in src.infolist():
                    data = b"tampered\n" if info.filename == "summary.md" else src.read(info.filename)
                    dst.writestr(info, data)
            res = validate_return_package(tampered, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("artifact_digest_mismatch", res["findings"])
            self.assertEqual(res["checks"]["scope_secret_visibility"]["status"], "NOT_RUN")
            self.assertEqual(res["checks"]["report_v2"]["status"], "NOT_RUN")
            self.assertEqual(res["checks"]["urg_v1alpha2"]["status"], "NOT_RUN")

    def test_secret_and_host_path_leaks_fail(self) -> None:
        # Built dynamically so static scanners do not flag test fixtures.
        fake_secret = "s" + "k-" + ("a" * 24)
        fake_path = "/ho" + "me/exampleuser/private.txt"
        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(
                Path(tmp),
                {"notes.txt": f"leaked {fake_secret} at {fake_path}\n".encode("utf-8")},
            )
            res = validate_return_package(bundle, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("secret_leak_detected", res["findings"])
            self.assertIn("host_path_leak_detected", res["findings"])

    def test_scope_visibility_restricted_to_owner_and_export_audience_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            client_leak = _write_bundle(
                tmp_path,
                {"scope/visibility.json": _json_bytes(_valid_scope_visibility())},
                audience="client",
                name="client-vis.zip",
            )
            res_client = validate_return_package(
                client_leak, expected_scope=SCOPE, expected_audience="client"
            )
            self.assertEqual(res_client["status"], "FAIL")
            self.assertIn("private_visibility_profile_leaked", res_client["findings"])

            owner_ok = _write_bundle(
                tmp_path,
                {"scope/visibility.json": _json_bytes(_valid_scope_visibility())},
                audience="owner",
                redaction_applied=False,
                name="owner-vis.zip",
            )
            res_owner = validate_return_package(
                owner_ok, expected_scope=SCOPE, expected_audience="owner"
            )
            self.assertEqual(res_owner["status"], "PASS")

            mismatch = _write_bundle(
                tmp_path,
                {"scope/export.json": _json_bytes(_valid_scope_export(audience="owner"))},
                audience="client",
                redaction_applied=False,
                name="mismatch.zip",
            )
            res_mismatch = validate_return_package(
                mismatch, expected_scope=SCOPE, expected_audience="client"
            )
            self.assertEqual(res_mismatch["status"], "FAIL")
            self.assertIn("scope_export_audience_mismatch", res_mismatch["findings"])
            self.assertIn("unredacted_non_owner_bundle", res_mismatch["findings"])

    def test_invalid_report_v2_and_urg_artifacts_fail(self) -> None:
        bad_report = _valid_report_v2()
        del bad_report["delivery"]
        bad_gap = _valid_urg_gap(revision=2, previous=None, scope="scope://wellmanifest/other/pkg")
        bad_gap["extra"] = "nope"
        unsupported_urg = {"schema": "wellmanifest.urg/future/v9"}

        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(
                Path(tmp),
                {
                    "report/bad.json": _json_bytes(bad_report),
                    "urg/bad-gap.json": _json_bytes(bad_gap),
                    "urg/future.json": _json_bytes(unsupported_urg),
                },
            )
            res = validate_return_package(
                bundle, expected_scope=SCOPE, expected_audience="client", today=DAY
            )
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("report_v2_conformance_failed", res["findings"])
            self.assertIn("urg_gap_invalid", res["findings"])
            self.assertIn("urg_unsupported_schema", res["findings"])

    def test_urg_gap_revision_two_missing_previous_and_scope_mismatch(self) -> None:
        bad_gap = _valid_urg_gap(revision=2, previous=None, scope="scope://wellmanifest/other/pkg")
        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(Path(tmp), {"urg/bad.json": _json_bytes(bad_gap)})
            res = validate_return_package(bundle, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("urg_gap_invalid", res["findings"])
            self.assertIn("urg_scope_mismatch", res["findings"])

    def test_valid_urg_markdown_receipts_pass(self) -> None:
        import hashlib
        md_text = "# Text-Gap Source Resolution\n\n- status: `HOLD`\n"
        md_digest = "sha256:" + hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        rep_digest = "sha256:" + "a" * 64
        tg = {
            "schema": "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1",
            "valid": True, "status": "HOLD", "report_digest": rep_digest, "markdown_digest": md_digest,
            "authority": "advisory_only", "grants_execution_authority": False, "auto_reopen_done_cards": False,
            "blanket_import_allowed": False, "auto_import": False, "acceptance_granted": False,
            "production_gate": "HOLD", "promotes_criteria": 0,
        }
        ext_md = "# External Source-Index Verification\n\n- status: `HOLD`\n"
        ext_receipt = {
            "schema": "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1",
            "valid": True, "status": "HOLD", "report_digest": rep_digest,
            "markdown_digest": "sha256:" + hashlib.sha256(ext_md.encode("utf-8")).hexdigest(), "markdown": ext_md,
            "authority": "advisory_only", "grants_execution_authority": False, "self_authenticating_accepted": False,
            "task_level_promotion_allowed": False, "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
        }
        with tempfile.TemporaryDirectory() as tmp:
            bundle = _write_bundle(Path(tmp), {
                "urg/tg-i.json": _json_bytes(dict(tg, markdown=md_text)),
                "urg/tg-s.json": _json_bytes(dict(tg, bytes=len(md_text.encode("utf-8")), deterministic=True)),
                "urg/ext.json": _json_bytes(ext_receipt),
            })
            res = validate_return_package(bundle, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual((res["status"], res["findings"]), ("PASS", []))
            uc = res["checks"]["urg_v1alpha2"]
            self.assertEqual(uc["artifact_count"], 3)
            self.assertTrue(all(a["codes"] == [] and a["source_status"] == "HOLD" for a in uc["artifacts"]))

    def test_urg_evidence_join_markdown_receipt_validation(self) -> None:
        import hashlib
        md_text = "# Evidence Join Qualification\n\n- status: `HOLD`\n"
        base = {
            "schema": "wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1",
            "valid": True, "status": "HOLD", "report_digest": "sha256:" + "c" * 64,
            "markdown_digest": "sha256:" + hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
            "markdown": md_text, "authority": "advisory_only", "grants_execution_authority": False,
            "task_level_promotion_allowed": False, "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            r_ok = validate_return_package(_write_bundle(tp, {"urg/ej.json": _json_bytes(base)}, name="ej-ok.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual((r_ok["status"], r_ok["findings"], r_ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "HOLD"))
            r_promo = validate_return_package(_write_bundle(tp, {"urg/ej.json": _json_bytes(dict(base, task_level_promotion_allowed=True))}, name="ej-p.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_promo["status"], "FAIL"); self.assertIn("urg_markdown_receipt_invalid", r_promo["findings"])
            r_tamp = validate_return_package(_write_bundle(tp, {"urg/ej.json": _json_bytes(dict(base, markdown="# Tampered\n"))}, name="ej-t.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_tamp["status"], "FAIL"); self.assertIn("urg_markdown_digest_mismatch", r_tamp["findings"])

    def test_urg_planfile_gap_priority_markdown_receipt_validation(self) -> None:
        import hashlib
        md_text = "# Planfile Gap Priority\n\n- status: `HOLD`\n"
        base = {
            "schema": "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1",
            "valid": True, "status": "HOLD", "report_digest": "sha256:" + "d" * 64,
            "markdown_digest": "sha256:" + hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
            "markdown": md_text, "criteria_promoted": 0, "authority": "advisory_only",
            "grants_execution_authority": False, "blanket_import_allowed": False,
            "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            r_ok = validate_return_package(_write_bundle(tp, {"urg/gp.json": _json_bytes(base)}, name="gp-ok.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual((r_ok["status"], r_ok["findings"], r_ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "HOLD"))
            for i, bad in enumerate((dict(base, criteria_promoted=1), dict(base, blanket_import_allowed=True))):
                r_bad = validate_return_package(_write_bundle(tp, {"urg/gp.json": _json_bytes(bad)}, name=f"gp-b{i}.zip"), expected_scope=SCOPE, expected_audience="client")
                self.assertEqual(r_bad["status"], "FAIL"); self.assertIn("urg_markdown_receipt_invalid", r_bad["findings"])
            r_tamp = validate_return_package(_write_bundle(tp, {"urg/gp.json": _json_bytes(dict(base, markdown="# Tampered\n"))}, name="gp-t.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_tamp["status"], "FAIL"); self.assertIn("urg_markdown_digest_mismatch", r_tamp["findings"])

    def test_urg_evidence_gaps_readback_markdown_receipt_validation(self) -> None:
        import hashlib
        md_text = "# Evidence Gaps Readback\n\n- status: `PASS`\n"
        base = {
            "schema": "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1",
            "valid": True, "status": "PASS", "readback_digest": "sha256:" + "e" * 64,
            "markdown_digest": "sha256:" + hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
            "markdown": md_text, "authority": False, "execution_allowed": False,
            "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            r_ok = validate_return_package(_write_bundle(tp, {"urg/rb.json": _json_bytes(base)}, name="rb-ok.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual((r_ok["status"], r_ok["findings"], r_ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "PASS"))
            for i, bad in enumerate((dict(base, authority=True), dict(base, execution_allowed=True))):
                r_bad = validate_return_package(_write_bundle(tp, {"urg/rb.json": _json_bytes(bad)}, name=f"rb-b{i}.zip"), expected_scope=SCOPE, expected_audience="client")
                self.assertEqual(r_bad["status"], "FAIL"); self.assertIn("urg_markdown_receipt_invalid", r_bad["findings"])
            r_tamp = validate_return_package(_write_bundle(tp, {"urg/rb.json": _json_bytes(dict(base, markdown="# Tampered\n"))}, name="rb-t.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_tamp["status"], "FAIL"); self.assertIn("urg_markdown_digest_mismatch", r_tamp["findings"])

    def test_urg_criterion_file_audit_markdown_receipt_validation(self) -> None:
        md_text = "# Criterion Evidence File Audit\n\n- status: `UNKNOWN`\n"
        base = {
            "schema": "wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1",
            "valid": True, "status": "UNKNOWN", "report_digest": "sha256:" + "f" * 64,
            "markdown_digest": "sha256:" + hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
            "markdown": md_text, "authority": False, "execution_allowed": False,
            "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            r_ok = validate_return_package(_write_bundle(tp, {"urg/cfa.json": _json_bytes(base)}, name="cfa-ok.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual((r_ok["status"], r_ok["findings"], r_ok["checks"]["urg_v1alpha2"]["artifacts"][0]["source_status"]), ("PASS", [], "UNKNOWN"))
            r_fail = validate_return_package(_write_bundle(tp, {"urg/cfa.json": _json_bytes(dict(base, status="FAIL"))}, name="cfa-f.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_fail["status"], "FAIL"); self.assertIn("urg_markdown_receipt_failed", r_fail["findings"])
            r_tamp = validate_return_package(_write_bundle(tp, {"urg/cfa.json": _json_bytes(dict(base, markdown="# Tampered\n"))}, name="cfa-t.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_tamp["status"], "FAIL"); self.assertIn("urg_markdown_digest_mismatch", r_tamp["findings"])
            r_auth = validate_return_package(_write_bundle(tp, {"urg/cfa.json": _json_bytes(dict(base, authority=True))}, name="cfa-a.zip"), expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_auth["status"], "FAIL"); self.assertIn("urg_markdown_receipt_invalid", r_auth["findings"])

    def test_urg_markdown_receipt_tampered_and_invalid_invariants_fail(self) -> None:
        import hashlib

        md_text = "# Text-Gap Source Resolution\n"
        md_digest = "sha256:" + hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        base = {
            "schema": "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1",
            "valid": True,
            "status": "HOLD",
            "report_digest": "sha256:" + "b" * 64,
            "markdown_digest": md_digest,
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "auto_reopen_done_cards": False,
            "blanket_import_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
            "promotes_criteria": 0,
        }
        tampered = dict(base, markdown="# Tampered\n")
        failed = {
            "schema": "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1",
            "valid": True, "status": "FAIL", "readback_digest": "sha256:" + "b" * 64,
            "markdown_digest": md_digest, "authority": False, "execution_allowed": False,
            "auto_import": False, "acceptance_granted": False, "production_gate": "HOLD",
        }
        bad_cases = [
            dict(base, status="FAIL"),
            dict(base, acceptance_granted=True),
            dict(base, grants_execution_authority=True),
            dict(base, production_gate="PASS"),
            dict(base, promotes_criteria=1),
            dict(base, valid=False),
            {
                "schema": "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1",
                "valid": True,
                "status": "HOLD",
                "report_digest": "sha256:" + "b" * 64,
                "markdown_digest": md_digest,
                "authority": "advisory_only",
                "grants_execution_authority": False,
                "self_authenticating_accepted": True,
                "task_level_promotion_allowed": False,
                "auto_import": False,
                "acceptance_granted": False,
                "production_gate": "HOLD",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            b_tampered = _write_bundle(tmp_path, {"urg/t.json": _json_bytes(tampered)}, name="tampered.zip")
            r_tampered = validate_return_package(b_tampered, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_tampered["status"], "FAIL")
            self.assertIn("urg_markdown_digest_mismatch", r_tampered["findings"])

            b_failed = _write_bundle(tmp_path, {"urg/f.json": _json_bytes(failed)}, name="failed.zip")
            r_failed = validate_return_package(b_failed, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_failed["status"], "FAIL")
            self.assertIn("urg_markdown_receipt_failed", r_failed["findings"])

            for idx, payload in enumerate(bad_cases):
                b_bad = _write_bundle(tmp_path, {"urg/bad.json": _json_bytes(payload)}, name=f"bad-{idx}.zip")
                r_bad = validate_return_package(b_bad, expected_scope=SCOPE, expected_audience="client")
                self.assertEqual(r_bad["status"], "FAIL", (idx, r_bad))
                self.assertIn("urg_markdown_receipt_invalid", r_bad["findings"], (idx, r_bad))


if __name__ == "__main__":
    unittest.main()
