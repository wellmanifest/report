# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/dockuri.json read-only catalog manifest."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from report_io import decode
from return_bundle import build_return_bundle_manifest, write_return_bundle_zip

MANIFEST_PATH = OPS_DIR / "dockuri.json"
SECRET_PATTERNS = (
    re.compile(r"\bs" + r"k-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh" + r"p_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh" + r"o_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRI" + r"VATE KEY-----"),
)


def _load_module_from_path(rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(f"report_manifest_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ReportDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw = MANIFEST_PATH.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            self.assertIsNone(pat.search(raw))

        manifest = decode(raw)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-report")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 8)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-report/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertEqual(op["outputSchema"]["type"], "object")

        by_id = {op["id"]: op for op in ops}
        verify_props = by_id["verify_return_bundle_zip"]["inputSchema"]["properties"]
        self.assertIn("max_zip_bytes", verify_props)
        self.assertIn("max_uncompressed_bytes", verify_props)
        self.assertEqual(verify_props["max_zip_bytes"]["type"], "integer")
        self.assertEqual(verify_props["max_uncompressed_bytes"]["type"], "integer")

        self.assertNotIn("validate_return_package", ids)
        pkg_op = by_id["validate_report_return_package"]
        self.assertEqual(pkg_op["name"], "validate_report_return_package")
        self.assertEqual(pkg_op["uri"], "proc://wellmanifest-report/validate-report-return-package/v1")
        self.assertEqual(pkg_op["effects"], ["read"])
        self.assertEqual(
            pkg_op["runtimeRef"],
            "operations/return_package_validator.py:validate_return_package",
        )
        self.assertIn("canonical-provider-report", pkg_op["tags"])
        self.assertEqual(
            pkg_op["inputSchema"]["properties"]["expected_audience"]["enum"],
            ["client", "contractor", "owner"],
        )
        self.assertIs(pkg_op["outputSchema"]["properties"]["execution_allowed"]["const"], False)
        self.assertIs(pkg_op["outputSchema"]["properties"]["auto_import"]["const"], False)
        self.assertIs(pkg_op["outputSchema"]["properties"]["acceptance_granted"]["const"], False)
        self.assertEqual(pkg_op["outputSchema"]["properties"]["production_gate"]["const"], "HOLD")

        rb_op = by_id["consolidate_multi_agent_readback"]
        self.assertEqual(rb_op["uri"], "proc://wellmanifest-report/consolidate-multi-agent-readback/v1")
        self.assertEqual(rb_op["effects"], ["pure"])
        self.assertEqual(
            rb_op["runtimeRef"],
            "operations/multi_agent_readback.py:consolidate_multi_agent_readback",
        )
        self.assertIn("r655-e", rb_op["tags"])
        self.assertIn("bundle_artifacts", rb_op["inputSchema"]["properties"])
        self.assertIn("redacted_derivatives", rb_op["outputSchema"]["required"])
        self.assertIn("artifact_cross_check", rb_op["outputSchema"]["required"])
        self.assertIn("redacted_derivatives", rb_op["outputSchema"]["properties"])
        self.assertIn("artifact_cross_check", rb_op["outputSchema"]["properties"])
        self.assertIs(rb_op["outputSchema"]["properties"]["execution_allowed"]["const"], False)
        self.assertIs(rb_op["outputSchema"]["properties"]["auto_import"]["const"], False)
        self.assertIs(rb_op["outputSchema"]["properties"]["acceptance_granted"]["const"], False)
        self.assertEqual(rb_op["outputSchema"]["properties"]["production_gate"]["const"], "HOLD")

        cr_op = by_id["validate_criterion_report"]
        self.assertEqual(cr_op["name"], "validate_criterion_report")
        self.assertEqual(cr_op["uri"], "proc://wellmanifest-report/validate-criterion-report/v1")
        self.assertEqual(cr_op["effects"], ["pure"])
        self.assertEqual(
            cr_op["runtimeRef"],
            "operations/criterion_report.py:validate_criterion_report_dockuri",
        )
        self.assertIn("criterion-report", cr_op["tags"])
        self.assertIs(cr_op["inputSchema"]["additionalProperties"], False)
        self.assertIs(cr_op["outputSchema"]["additionalProperties"], False)
        self.assertEqual(cr_op["outputSchema"]["required"], ["findings"])
        self.assertEqual(cr_op["outputSchema"]["properties"]["findings"]["items"]["type"], "string")

        bn_op = by_id["build_bottleneck_report"]
        self.assertEqual(bn_op["name"], "build_bottleneck_report")
        self.assertEqual(bn_op["uri"], "proc://wellmanifest-report/build-bottleneck-report/v1")
        self.assertEqual(bn_op["effects"], ["pure"])
        self.assertEqual(bn_op["runtimeRef"], "operations/bottleneck_report.py:build_bottleneck_report")
        self.assertIn("atlas-r656", bn_op["tags"])
        self.assertIs(bn_op["outputSchema"]["properties"]["execution_allowed"]["const"], False)
        self.assertIs(bn_op["outputSchema"]["properties"]["auto_import"]["const"], False)
        self.assertIs(bn_op["outputSchema"]["properties"]["acceptance_granted"]["const"], False)
        self.assertEqual(bn_op["outputSchema"]["properties"]["production_gate"]["const"], "HOLD")

    def test_runtime_refs_resolve_to_callables(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("operations/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")

    def test_validate_report_return_package_smoke_invocation(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        op = next(item for item in manifest["operations"] if item["id"] == "validate_report_return_package")
        rel_path, symbol = op["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)
        payload = b"ok\n"
        scope = "scope://wellmanifest/report/smoke"
        with tempfile.TemporaryDirectory() as tmp:
            bundle_manifest = build_return_bundle_manifest(
                bundle_id="smoke-report-001",
                scope=scope,
                audience="client",
                created="2026-12-29",
                source_revision="a" * 40,
                coverage={"state": "complete", "unit": "files", "expected": 1, "observed": 1, "unknown": 0},
                artifacts=[
                    {
                        "path": "note.txt",
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "bytes": len(payload),
                    }
                ],
                limitations=(),
                publication_state="review_only",
                redaction_applied=True,
            )
            zip_path = write_return_bundle_zip(
                Path(tmp) / "smoke.zip",
                manifest=bundle_manifest,
                artifact_bytes={"note.txt": payload},
            )
            result = fn(zip_path, expected_scope=scope, expected_audience="client")
        self.assertEqual(result["status"], "PASS")
        self.assertIs(result["valid"], True)
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["auto_import"], False)
        self.assertIs(result["acceptance_granted"], False)
        self.assertEqual(result["production_gate"], "HOLD")

    def test_consolidate_multi_agent_readback_redacted_smoke_invocation(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        op = next(item for item in manifest["operations"] if item["id"] == "consolidate_multi_agent_readback")
        rel_path, symbol = op["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)
        exchange = {"release": "r6.55", "revision": "20261229-124329Z", "deltaSha": "a" * 64}
        orig_sha, deriv_sha = "b" * 64, "c" * 64
        receipt = {
            "eventId": "evt-smoke-redacted",
            "ticketRef": "ticket-055",
            "repo": "prototypowanie/fabless",
            "head": "1" * 40,
            "agentRef": "agent:antigravity",
            "worktreeRef": ".worktrees/ticket-055",
            "exchange": exchange,
            "timestamp": "2026-12-29T12:43:29Z",
            "status": "TESTED",
            "evidenceRef": "lane-b/pytest.json",
            "evidenceSha256": orig_sha,
            "gaps": [],
            "redactedEvidence": {
                "originalEvidenceRef": "lane-b/pytest.json",
                "originalSha256": orig_sha,
                "derivativeRef": "lane-b/pytest.json",
                "derivativeSha256": deriv_sha,
                "redactionReason": "home_path_to_tilde",
                "redactedBy": "agent:atlas-assembler",
                "redactedAt": "2026-12-29T12:43:29Z",
                "transforms": ["replace_home_with_tilde"],
            },
        }
        result = fn(
            expected_exchange=exchange,
            expected_repos=["prototypowanie/fabless"],
            receipts=[receipt],
            bundle_artifacts={"lane-b/pytest.json": deriv_sha},
        )
        self.assertEqual(result["status"], "PASS")
        self.assertIs(result["artifact_cross_check"]["hashes_equated"], False)
        self.assertEqual(result["artifact_cross_check"]["redacted_derivative_matches"], 1)
        self.assertEqual(result["redacted_derivatives"][0]["original_sha256"], orig_sha)
        self.assertEqual(result["redacted_derivatives"][0]["derivative_sha256"], deriv_sha)
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["acceptance_granted"], False)
        self.assertEqual(result["production_gate"], "HOLD")

    def test_validate_criterion_report_smoke_invocation(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        op = next(item for item in manifest["operations"] if item["id"] == "validate_criterion_report")
        rel_path, symbol = op["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)
        self.assertEqual(fn(payload={}), {"findings": ["urg_criterion_invalid"]})
        from return_bundle import canonical_sha256

        row = {
            "criterion_id": "DEMO-01",
            "task_ref": "owner/repo/t-01",
            "review_label": "P01",
            "version": 1,
            "status": "UNKNOWN",
            "gap_codes": ["GAP-CRIT-MISSING-EVIDENCE-REF"],
        }
        body = {
            "priority_scope": "smoke",
            "as_of": "2026-12-29T13:00:00Z",
            "status": "UNKNOWN",
            "counts": {"total": 1, "unknown": 1, "evidence_bound": 0, "conflict": 0},
            "priority_cards_summary": {
                "P01": {"total": 1, "unknown": 1, "evidence_bound": 0, "conflict": 0}
            },
            "evaluations": [row],
            "missing_evidence_refs": [row],
            "conflicts": [],
        }
        payload = {
            "schema": "wellmanifest.urg/criterion-evidence-gaps/v1alpha1",
            "valid": False,
            **body,
            "report_digest": "sha256:" + canonical_sha256(body),
            "authority": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "auto_import": False,
            "production_gate": "HOLD",
        }
        self.assertEqual(fn(payload=payload), {"findings": []})
        altered = dict(payload, report_digest="sha256:" + "0" * 64)
        self.assertEqual(fn(payload=altered), {"findings": ["urg_criterion_digest_mismatch"]})

    def test_build_bottleneck_report_smoke_invocation(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        op = next(item for item in manifest["operations"] if item["id"] == "build_bottleneck_report")
        rel_path, symbol = op["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)
        exchange = {"release": "r6.56", "revision": "20261229-131347Z", "deltaSha": "a" * 64}
        result = fn(
            expected_exchange=exchange,
            expected_repos=["uritime/urireactor"],
            records=[
                {
                    "eventId": "evt-bn-smoke",
                    "repo": "uritime/urireactor",
                    "taskRef": "ticket-069",
                    "stage": "MERGED",
                    "actor": "agent:gemini",
                    "sourceHash": "b" * 64,
                    "exchange": exchange,
                    "startedAt": "2026-12-29T13:19:00Z",
                    "endedAt": "2026-12-29T13:23:19Z",
                }
            ],
            as_of="2026-12-29T13:30:00Z",
            window_hours=1.0,
        )
        self.assertEqual(result["status"], "PASS")
        self.assertIs(result["valid"], True)
        self.assertEqual(result["overall"]["accepted_unique_criteria"], 0)
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["auto_import"], False)
        self.assertIs(result["acceptance_granted"], False)
        self.assertEqual(result["production_gate"], "HOLD")

    def test_validate_markdown_artifact_receipt_smoke_invocation(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        op = next(
            item
            for item in manifest["operations"]
            if item["id"] == "validate_markdown_artifact_receipt"
        )
        self.assertEqual(
            op["uri"],
            "proc://wellmanifest-report/validate-markdown-artifact-receipt/v1",
        )
        self.assertEqual(
            op["runtimeRef"],
            "operations/markdown_artifact_receipt.py:validate_markdown_artifact_receipt",
        )
        self.assertEqual(op["effects"], ["pure"])
        self.assertIn("markdown-artifacts", op["tags"])
        out_props = op["outputSchema"]["properties"]
        self.assertEqual(out_props["authority"], {"const": "advisory_only"})
        self.assertIs(out_props["execution_allowed"]["const"], False)
        self.assertIs(out_props["auto_import"]["const"], False)
        self.assertIs(out_props["acceptance_granted"]["const"], False)
        self.assertEqual(out_props["production_gate"]["const"], "HOLD")

        rel_path, symbol = op["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)
        from return_bundle import canonical_sha256

        body = {
            "schema": "wellmanifest.conversation-protocol/markdown-artifact-index/v1",
            "valid": True,
            "status": "INDEXED",
            "doc_id": "doc-smoke",
            "revision": "rev-1",
            "source_ref": "urn:doc:smoke",
            "doc_raw_sha256": "sha256:" + ("a" * 64),
            "byte_length": 10,
            "line_count": 1,
            "sections": [],
            "blocks": [],
            "registry_refs": [],
            "findings": [],
        }
        receipt = {
            **body,
            "index_digest": "sha256:" + canonical_sha256(body),
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "auto_execute": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        result = fn(receipt=receipt, require_indexed=True)
        self.assertEqual(result["status"], "PASS")
        self.assertIs(result["valid"], True)
        self.assertEqual(set(result.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(result["authority"], "advisory_only")
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["auto_import"], False)
        self.assertIs(result["acceptance_granted"], False)
        self.assertEqual(result["production_gate"], "HOLD")


if __name__ == "__main__":
    unittest.main()
