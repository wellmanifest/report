# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the two URG criterion artifacts in return packages."""
import copy
import tempfile
import unittest
from pathlib import Path

if __package__:
    from .test_return_package_validator import SCOPE, _json_bytes, _write_bundle
    from .criterion_report import (
        AUDIT,
        CRITERION_REPORT_VALIDATION_MARKDOWN_SCHEMA,
        GAPS,
        render_criterion_report_validation_markdown,
        validate_criterion_report,
    )
    from .return_bundle import canonical_sha256
    from .return_package_validator import validate_return_package
else:
    from test_return_package_validator import SCOPE, _json_bytes, _write_bundle
    from criterion_report import (
        AUDIT,
        CRITERION_REPORT_VALIDATION_MARKDOWN_SCHEMA,
        GAPS,
        render_criterion_report_validation_markdown,
        validate_criterion_report,
    )
    from return_bundle import canonical_sha256
    from return_package_validator import validate_return_package


def seal(doc):
    keys = ("priority_scope", "as_of", "status", "counts", "priority_cards_summary",
            "evaluations", "missing_evidence_refs", "conflicts", "task_counts", "task_audits")
    doc["report_digest"] = "sha256:" + canonical_sha256({k: doc[k] for k in keys if k in doc})
    return doc


def example(schema, bound=False):
    gaps = [] if bound else ["GAP-CRIT-MISSING-EVIDENCE-REF"]
    row = dict(criterion_id="demo/ą", review_label="P01", task_ref="task-1", version=1,
               gap_codes=gaps, status="EVIDENCE_BOUND" if bound else "UNKNOWN")
    counts = dict(total=1, unknown=int(not bound), evidence_bound=int(bound), conflict=0)
    doc = dict(schema=schema, valid=bound, authority=False, execution_allowed=False,
               auto_import=False, acceptance_granted=False, production_gate="HOLD",
               as_of="2026-12-29T12:00:00Z", priority_scope="demo",
               status="PASS" if bound else "UNKNOWN", counts=counts, evaluations=[row],
               priority_cards_summary={"P01": counts.copy()}, conflicts=[],
               missing_evidence_refs=[] if bound else [copy.deepcopy(row)])
    if schema == AUDIT:
        state = "VALID_JSON_BOUND" if bound else "MISSING_REF"
        doc["task_counts"] = dict(total_tasks=1, by_file_status={state: 1})
        doc["task_audits"] = [dict(task_ref="task-1", file_status=state,
                                   evidence_ref="absent.json" if bound else None,
                                   file_sha256="b" * 64 if bound else None,
                                   size_bytes=123 if bound else None, criteria_count=1,
                                   gap_codes=gaps.copy())]
    return seal(doc)


def package(artifacts, coverage="complete"):
    with tempfile.TemporaryDirectory() as tmp:
        payloads = {f"{i}.json": _json_bytes(d) for i, d in enumerate(artifacts)}
        path = _write_bundle(Path(tmp), payloads, coverage_state=coverage)
        return validate_return_package(path, expected_scope=SCOPE, expected_audience="client")


class CriterionReportTests(unittest.TestCase):
    def test_zip_preserves_unknown_and_has_no_authority(self):
        docs = [example(GAPS), example(AUDIT), example(AUDIT, True), example(GAPS, True)]
        result = package(docs)
        self.assertEqual(result["status"], "PASS")
        artifacts = result["checks"]["urg_v1alpha2"]["artifacts"]
        self.assertEqual([x["source_status"] for x in artifacts], [d["status"] for d in docs])
        self.assertIs(result["acceptance_granted"], False)
        self.assertIs(result["execution_allowed"], False)
        self.assertEqual(result["production_gate"], "HOLD")
        self.assertEqual(package(docs, "partial")["status"], "UNKNOWN")

    def test_zip_rejects_repacked_digest_and_source_failure(self):
        doc = example(AUDIT)
        doc["as_of"] = "2026-12-29T12:00:01Z"
        self.assertIn("urg_criterion_digest_mismatch", package([doc])["findings"])
        doc["status"] = "FAIL"
        self.assertIn("urg_criterion_source_failed", package([seal(doc)])["findings"])

    def test_envelope_and_version_are_closed(self):
        for key, value in [("authority", 0), ("auto_import", True), ("execution_allowed", True),
                           ("acceptance_granted", True), ("valid", True), ("production_gate", "GO"),
                           ("unexpected", True), ("schema", AUDIT)]:
            with self.subTest(key=key):
                self.assertTrue(validate_criterion_report(dict(example(GAPS), **{key: value})))
        bad = dict(example(GAPS), schema=GAPS + "-next")
        self.assertIn("urg_unsupported_schema", package([bad])["findings"])

    def test_recomputed_digest_does_not_hide_inconsistencies(self):
        for path, value in [
            (("counts", "unknown"), True), (("priority_cards_summary", "P01", "total"), 2),
            (("missing_evidence_refs",), []), (("missing_evidence_refs", 0, "version"), True),
            (("status",), "PASS"), (("conflicts",), [{}]), (("as_of",), "2026-02-31T12:00:00Z"),
            (("evaluations", 0, "gap_codes"), [["bad"]]), (("evaluations", 0, "version"), False),
            (("evaluations", 0, "criterion_id"), " "), (("evaluations", 0, "task_ref"), []),
            (("evaluations", 0, "extra"), 1), (("task_counts", "total_tasks"), 1.0),
            (("task_audits", 0, "criteria_count"), 0), (("task_audits", 0, "file_status"), None),
            (("task_audits", 0, "file_sha256"), "a" * 64), (("task_audits", 0, "gap_codes"), []),
        ]:
            with self.subTest(path=path):
                doc = example(AUDIT)
                target = doc
                for field in path[:-1]:
                    target = target[field]
                target[path[-1]] = value
                self.assertEqual(validate_criterion_report(seal(doc)), ["urg_criterion_invalid"])

    def test_duplicate_identity_rejected_even_with_balanced_counts(self):
        doc = example(GAPS)
        for field in ("evaluations", "missing_evidence_refs"):
            doc[field] *= 2
        for counts in (doc["counts"], doc["priority_cards_summary"]["P01"]):
            counts.update(total=2, unknown=2)
        self.assertTrue(validate_criterion_report(seal(doc)))

    def test_file_audit_status_must_agree_with_every_criterion(self):
        for state, path, reason in [
            ("ABSENT_FILE", "missing.json", "ABSENT-EVIDENCE-FILE"),
            ("NON_JSON_EVIDENCE", "README.md", "NON-JSON-EVIDENCE"),
            ("UNVERSIONED_OR_INCOMPLETE_EVIDENCE", "notes.json", "MISSING-EVIDENCE-REF"),
        ]:
            with self.subTest(state=state):
                doc = example(AUDIT)
                file = doc["task_audits"][0]
                file.update(evidence_ref=path, file_status=state)
                if state != "ABSENT_FILE":
                    file.update(file_sha256="b" * 64, size_bytes=82)
                doc["task_counts"]["by_file_status"] = {state: 1}
                for item in (file, doc["evaluations"][0], doc["missing_evidence_refs"][0]):
                    item["gap_codes"] = ["GAP-CRIT-" + reason]
                self.assertEqual(validate_criterion_report(seal(doc)), [])
                file["gap_codes"] = ["GAP-CRIT-SELF-VERIFIED"]
                self.assertTrue(validate_criterion_report(seal(doc)))

    def test_invalid_file_binding(self):
        for key, value in [("size_bytes", True), ("file_sha256", "z" * 64),
                           ("evidence_ref", "../outside.json"), ("evidence_ref", "/local.json"),
                           ("task_ref", "unrelated"), ("file_status", "UNKNOWN")]:
            with self.subTest(key=key):
                doc = example(AUDIT, True)
                doc["task_audits"][0][key] = value
                self.assertTrue(validate_criterion_report(seal(doc)))

    def test_validation_markdown_pass_fail_and_hygiene_redaction(self) -> None:
        doc = example(AUDIT, True)
        ok = render_criterion_report_validation_markdown(doc)
        self.assertEqual(ok, render_criterion_report_validation_markdown(doc))
        self.assertEqual(ok["schema"], CRITERION_REPORT_VALIDATION_MARKDOWN_SCHEMA)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["status"], "PASS")
        self.assertEqual(ok["findings"], [])
        self.assertIn("# Criterion Report Structural Validation", ok["markdown"])
        self.assertIn("`production_gate`: `HOLD`", ok["markdown"])
        self.assertEqual(ok["authority"], "advisory_only")
        self.assertIs(ok["execution_allowed"], False)
        self.assertIs(ok["auto_import"], False)
        self.assertIs(ok["acceptance_granted"], False)
        self.assertEqual(ok["production_gate"], "HOLD")

        escaped = render_criterion_report_validation_markdown(
            seal({**example(GAPS), "priority_scope": "scope|pipe\nbreak"})
        )
        self.assertIn(r"`scope\|pipe break`", escaped["markdown"])

        bad = render_criterion_report_validation_markdown({**doc, "status": "FAIL"})
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["status"], "FAIL")

        for unsafe, code in (
            ("/h" + "ome/alice/report", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            leak = render_criterion_report_validation_markdown(
                seal({**example(GAPS), "priority_scope": unsafe})
            )
            self.assertFalse(leak["valid"])
            self.assertEqual(leak["status"], "FAIL")
            self.assertIn(code, leak["findings"])
            self.assertNotIn(unsafe, leak["markdown"])
            self.assertIn("<redacted>", leak["markdown"])


if __name__ == "__main__":
    unittest.main()
