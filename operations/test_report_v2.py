"""Manifest v2: Docs delivery plan binding, migration and v1 compatibility."""

import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import conformance as c
import delivery_conformance as d

DAY = date(2026, 9, 14)


def seal(report):
    raw = json.dumps(report["delivery"]["plan"], sort_keys=True).encode()
    report["delivery"]["plan_sha256"] = hashlib.sha256(raw).hexdigest()
    return report


def migrate(first, path="docs/ANALYSIS/EXAMPLE_REPORT.md"):
    """The documented v1 to v2 migration, applied to a v1 manifest."""
    report = copy.deepcopy(first)
    report["schema"] = d.MANIFEST_V2
    report["document"]["path"] = path
    for check in report["checks"]:
        check["execution"] = "real" if check["result"] in ("PASS", "FAIL") else "none"
    results = [check["result"] for check in report["checks"]]
    report["coverage"]["checks"] = {name: results.count(name) for name in d.RESULTS}
    report["acceptance"] = {"state": "pending", "reference": None}
    report["delivery"] = {"plan": {
        "schema": "wellmanifest.docs/delivery-plan/v1", "repository": report["owner"],
        "owner": report["owner"], "scope": "repository", "kind": "analysis",
        "id": report["id"], "path": path, "index": "docs/README.md",
        "standard_revision": "3" * 40, "policy_sha256": "4" * 64,
        "document_schema": "wellmanifest.docs/document/v2",
        "authority": "read-only-placement-evidence"}}
    return seal(report)


class ManifestV2(unittest.TestCase):
    def setUp(self):
        self.first = c.load(c.ROOT / "models/report-manifest.schema.json")["examples"][0]
        self.report = migrate(self.first)

    def errors(self, report=None):
        report = self.report if report is None else report
        return {item["code"] for item in c.validate(report, today=DAY)}

    def executed(self, result, execution):
        digest = "a" * 64
        self.report["evidence"] = [{"id": "run", "kind": "test", "subject_id": "seed",
                                    "reference": "receipt:sha256:" + digest, "sha256": digest}]
        self.report["checks"][0].update(result=result, execution=execution, evidence_ids=["run"])
        self.report["coverage"].update(
            state="complete", expected=1, observed=1,
            checks={name: int(name == result) for name in d.RESULTS})

    def test_migrated_manifest_and_unchanged_v1(self):
        self.assertEqual(self.errors(), set())
        self.assertEqual(self.errors(self.first), set())

    def test_v1_still_refuses_compact_path_and_v2_fields(self):
        self.first["document"]["path"] = "docs/ANALYSIS/EXAMPLE_REPORT.md"
        self.assertEqual(self.errors(self.first), {"RPT-PLACEMENT-001"})
        self.first["delivery"] = self.report["delivery"]
        self.assertEqual(self.errors(self.first), {"RPT-SCHEMA-001"})

    def test_v2_does_not_read_the_embedded_docs_policy(self):
        with mock.patch.object(c, "dependencies", side_effect=AssertionError):
            self.assertEqual(self.errors(), set())
        self.assertNotIn("policy_json", json.dumps(
            c.load(c.ROOT / "models/report-manifest.v2.schema.json")))

    def test_every_v2_field_is_required(self):
        for key in list(self.report):
            with self.subTest(key=key):
                report = copy.deepcopy(self.report)
                del report[key]
                self.assertEqual(self.errors(report), {"RPT-SCHEMA-001"})

    def test_plan_must_match_the_manifest(self):
        for key, value in [("repository", "a/b"), ("owner", "a/b"), ("kind", "decision"),
                           ("id", "other"), ("path", "docs/X.md"), ("index", "README.md")]:
            with self.subTest(key=key):
                report = copy.deepcopy(self.report)
                report["delivery"]["plan"][key] = value
                self.assertEqual(self.errors(seal(report)), {"RPT-DELIVERY-001"})

    def test_plan_digest_and_unsafe_path(self):
        self.report["delivery"]["plan"]["policy_sha256"] = "5" * 64
        self.assertEqual(self.errors(), {"RPT-DELIVERY-001"})
        self.assertEqual(self.errors(migrate(self.first, "../report.md")), {"RPT-DELIVERY-001"})

    def test_repository_scope_must_cover_its_owner(self):
        other = {"id": "seed", "repository": "semcod/fixture", "revision": "2" * 40}
        self.report["scope"].update(repositories=["semcod/fixture"], subjects=[other])
        self.assertEqual(self.errors(), {"RPT-DELIVERY-001"})
        self.report["delivery"]["plan"]["scope"] = "organization"
        self.assertEqual(self.errors(seal(self.report)), set())

    def test_repository_report_may_cover_other_repositories(self):
        self.report["scope"]["repositories"].append("semcod/fixture")
        self.report["scope"]["subjects"].append(
            {"id": "second", "repository": "semcod/fixture", "revision": "2" * 40})
        self.assertEqual(self.errors(), set())

    def test_declared_counts_must_match(self):
        self.report["coverage"]["checks"]["PASS"] = 1
        self.assertEqual(self.errors(), {"RPT-COVERAGE-001"})

    def test_execution_must_fit_the_result(self):
        for execution in ("real", "simulated"):
            self.report["checks"][0]["execution"] = execution
            self.assertEqual(self.errors(), {"RPT-EVIDENCE-001"})
        self.report["checks"][0]["execution"] = "blocked"
        self.assertEqual(self.errors(), set())
        for execution in ("none", "blocked"):
            self.executed("PASS", execution)
            self.assertIn("RPT-EVIDENCE-001", self.errors())

    def test_only_real_pass_gives_a_passed_report(self):
        self.executed("PASS", "real")
        self.report["assessment"] = "passed"
        self.assertEqual(self.errors(), set())
        self.executed("PASS", "simulated")
        self.assertEqual(self.errors(), {"RPT-ASSESSMENT-001"})
        self.report["assessment"] = "incomplete"
        self.assertEqual(self.errors(), set())
        self.executed("FAIL", "simulated")
        self.report["assessment"] = "failed"
        self.assertEqual(self.errors(), set())

    def test_acceptance_needs_a_receipt(self):
        receipt = "receipt:sha256:" + "b" * 64
        for state, reference, codes in [("attested", None, {"RPT-ACCEPTANCE-001"}),
                                        ("pending", receipt, {"RPT-ACCEPTANCE-001"}),
                                        ("attested", receipt, set())]:
            with self.subTest(state=state, reference=reference):
                self.report["acceptance"] = {"state": state, "reference": reference}
                self.assertEqual(self.errors(), codes)


class RealDocs(unittest.TestCase):
    """Run the canonical Docs checker. Set DOCS_STANDARD_ROOT to a clean checkout."""

    def setUp(self):
        self.docs = os.environ.get("DOCS_STANDARD_ROOT")
        if not self.docs:
            self.skipTest("DOCS_STANDARD_ROOT is not set")
        self.docs = Path(self.docs).resolve()
        self.pin = subprocess.check_output(
            ["git", "-C", str(self.docs), "rev-parse", "HEAD"], text=True).strip()

    def git(self, *args):
        identity = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid")
        return subprocess.check_output(["git", *identity, *args], cwd=self.root, text=True,
                                       stderr=subprocess.DEVNULL).strip()

    def deliver(self, owner, scope, style, path, version):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.git("init", "-q")
        self.git("remote", "add", "origin", f"https://github.com/{owner}.git")
        (self.root / ".governance").mkdir()
        (self.root / "docs").mkdir()
        policy = (self.docs / "docs/standard/policy.json").read_bytes()
        (self.root / ".governance/docs.json").write_text(json.dumps({
            "schema": "wellmanifest.docs/adoption/v1", "repository": owner,
            "standard": "wellmanifest/docs", "source_revision": self.pin,
            "policy_sha256": hashlib.sha256(policy).hexdigest()}))
        (self.root / "docs/README.md").write_text("# Index\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")
        run = subprocess.run(
            [sys.executable, "-B", str(self.docs / "docs/standard/check.py"), "--root",
             str(self.root), "--standard-revision", self.pin, "--prepare", "--scope", scope,
             "--kind", "analysis", "--id", "example-report", "--format", style,
             "--deliverable", path], capture_output=True, text=True, check=False)
        prepared = json.loads(run.stdout)
        if not prepared["ok"]:
            return prepared
        meta = {"schema": f"wellmanifest.docs/document/{version}", "id": "example-report",
                "kind": "analysis", "version": 1, "title": "Fixture report",
                "status": "proposed", "owner": owner, "scope": scope, "updated": "2026-09-14",
                "source_revision": self.base, "priority": "P2",
                "evidence": [f"https://github.com/{owner}/commit/{self.base}"]}
        body = "".join(f"\n<!-- docs:section {name} -->\n## Part {name}\n\nMeasured text.\n"
                       for name in ("summary", "details", "validation", "risks"))
        document = self.root / path
        document.parent.mkdir(parents=True, exist_ok=True)
        document.write_text(f"---\n{json.dumps(meta)}\n---\n\n# Fixture report\n{body}")
        link = path.removeprefix("docs/")
        (self.root / "docs/README.md").write_text(f"# Index\n\n- [Report]({link})\n")
        first = c.load(c.ROOT / "models/report-manifest.schema.json")["examples"][0]
        first["owner"] = owner
        first["scope"]["repositories"] = [owner]
        first["scope"]["subjects"][0].update(repository=owner, revision=self.base)
        first["evidence"] = [{"id": "index", "kind": "source", "subject_id": "seed",
                              "reference": f"repo://{owner}@{self.base}/docs/README.md",
                              "sha256": hashlib.sha256(b"# Index\n").hexdigest()}]
        self.report = migrate(first, path)
        self.report["document"]["sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        self.report["delivery"] = {k: prepared[k] for k in ("plan", "plan_sha256")}
        self.sidecar = document.with_suffix(".report.json")
        self.save()
        return prepared

    def save(self):
        self.sidecar.write_text(json.dumps(self.report))
        self.git("add", ".")

    def cli(self, *extra, pin=None):
        args = ["conformance.py", str(self.sidecar), "--root", str(self.root), "--as-of",
                "2026-09-14", "--docs-root", str(self.docs), "--docs-revision",
                pin or self.pin, "--base", self.base, *extra]
        out = io.StringIO()
        with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(out):
            code = c.main()
        return code, json.loads(out.getvalue())

    def test_compact_document_end_to_end(self):
        prepared = self.deliver("wellmanifest/report", "repository", "v2",
                                "docs/ANALYSIS/EXAMPLE_REPORT.md", "v2")
        self.assertTrue(prepared["ok"], prepared)
        code, result = self.cli()
        self.assertEqual((code, result["findings"]), (0, []))
        self.assertEqual(result["verification"], {
            "manifest": "PASS", "artifacts": "PASS", "delivery": "PASS", "evidence": "PASS",
            "publication": "NOT_RUN", "acceptance": "NOT_RUN"})
        self.assertFalse(result["publication_verified"])

    def test_organization_report_home_is_decided_by_docs(self):
        path = "docs/ANALYSIS/EXAMPLE_REPORT.md"
        refused = self.deliver("subactor/core", "organization", "v2", path, "v2")
        self.assertIn("DOCS_OWNER", {item["code"] for item in refused["findings"]})
        self.assertTrue(self.deliver("subactor/report", "organization", "v2", path, "v2")["ok"])
        self.assertEqual(self.cli()[0], 0)

    def test_tampering_is_refused(self):
        path = "docs/ANALYSIS/EXAMPLE_REPORT.md"
        self.deliver("wellmanifest/report", "repository", "v2", path, "v2")
        code, result = self.cli(pin="0" * 40)
        self.assertEqual((code, result["verification"]["delivery"]), (1, "FAIL"))

        good = copy.deepcopy(self.report)
        self.report["evidence"][0]["sha256"] = "9" * 64
        self.save()
        code, result = self.cli()
        self.assertEqual((code, result["verification"]["evidence"]), (1, "FAIL"))

        # A re-sealed plan passes the manifest checks but not the Docs checker.
        self.report = good
        self.report["delivery"]["plan"]["policy_sha256"] = "7" * 64
        seal(self.report)
        self.save()
        code, result = self.cli()
        self.assertEqual(result["verification"]["manifest"], "PASS")
        self.assertEqual((code, result["verification"]["delivery"]), (1, "FAIL"))


class DeliveryConformanceMarkdownTests(unittest.TestCase):
    def setUp(self):
        self.first = c.load(c.ROOT / "models/report-manifest.schema.json")["examples"][0]
        self.report = migrate(self.first)

    def test_valid_manifest_renders_deterministic_pass_markdown(self):
        res = d.render_delivery_validation_markdown(self.report)
        self.assertEqual(res, d.render_delivery_validation_markdown(self.report))
        self.assertEqual(res["schema"], d.DELIVERY_CONFORMANCE_MARKDOWN_SCHEMA)
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["valid"])
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["findings"], [])
        self.assertTrue(res["markdown_digest"].startswith("sha256:"))
        self.assertIn("# Report v2 Delivery Validation", res["markdown"])
        self.assertIn("`production_gate`: `HOLD`", res["markdown"])
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_digest_mismatch_and_non_mapping_fail_closed(self):
        bad = copy.deepcopy(self.report)
        bad["delivery"]["plan"]["policy_sha256"] = "9" * 64
        res = d.render_delivery_validation_markdown(bad)
        self.assertEqual(res["status"], "FAIL")
        self.assertFalse(res["valid"])
        self.assertIn("RPT-DELIVERY-001", {item["code"] for item in res["findings"]})

        wrong_schema = d.render_delivery_validation_markdown({"schema": "other"})
        self.assertEqual(wrong_schema["status"], "FAIL")
        self.assertIn("RPT-SCHEMA-001", {item["code"] for item in wrong_schema["findings"]})

        with self.assertRaisesRegex(ValueError, "invalid_manifest_v2_payload"):
            d.render_delivery_validation_markdown(["not-a-dict"])

    def test_hygiene_findings_redact_metadata(self):
        cases = (
            "/h" + "ome/alice/private/report.md",
            "s" + "k-" + ("A" * 24),
            "4111" + (" 1111" * 3),
        )
        for unsafe in cases:
            bad = copy.deepcopy(self.report)
            bad["id"] = unsafe
            res = d.render_delivery_validation_markdown(bad)
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["valid"])
            self.assertIn("RPT-HYGIENE-001", {item["code"] for item in res["findings"]})
            self.assertIn("<redacted>", res["markdown"])
            self.assertNotIn(unsafe, res["markdown"])


if __name__ == "__main__":
    unittest.main()
