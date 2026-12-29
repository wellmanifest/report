# SPDX-License-Identifier: Apache-2.0
"""Tests for symlink-safe return bundle manifest builder and ZIP coverage verifier."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from report_io import MAX_BYTES, ContractError
from return_bundle import (
    BUNDLE_MANIFEST_SCHEMA,
    BUNDLE_VERIFICATION_SCHEMA,
    MAX_BUNDLE_UNCOMPRESSED_BYTES,
    MAX_BUNDLE_ZIP_BYTES,
    build_return_bundle_manifest,
    canonical_sha256,
    verify_return_bundle_zip,
    write_return_bundle_zip,
)

SCOPE = "scope://github.com/demo/project"
AUDIENCE = "owner-review"


def _artifact(path: str, data: bytes) -> dict:
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def _make_bundle(
    tmp_dir: Path,
    name: str = "bundle.zip",
    *,
    coverage: dict | None = None,
    publication_state: str = "review_only",
) -> tuple[Path, dict, dict[str, bytes]]:
    data = {
        "decisions.jsonl": b'{"decision":"KEEP_LOCAL"}\n',
        "changes/index.json": b"[]\n",
    }
    cov = coverage or {"state": "complete", "unit": "tickets", "expected": 2, "observed": 2, "unknown": 0}
    manifest = build_return_bundle_manifest(
        bundle_id="bundle-001",
        scope=SCOPE,
        audience=AUDIENCE,
        created="2026-12-29",
        coverage=cov,
        publication_state=publication_state,
        artifacts=[_artifact(p, b) for p, b in data.items()],
        limitations=("synthetic readback only",),
        source_revision="a" * 40,
        redaction_applied=False,
    )
    out = write_return_bundle_zip(tmp_dir / name, manifest=manifest, artifact_bytes=data)
    return out, manifest, data


class ReturnBundleTests(unittest.TestCase):
    def _assert_hold(self, doc: dict) -> None:
        self.assertEqual(doc["authority"], "advisory_only")
        self.assertIs(doc["execution_allowed"], False)
        self.assertIs(doc["auto_import"], False)
        self.assertIs(doc["acceptance_granted"], False)
        self.assertEqual(doc["production_gate"], "HOLD")

    def test_roundtrip_complete_bundle_and_no_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bundle_path, manifest, data = _make_bundle(tmp_dir)
            self.assertEqual(manifest["schema"], BUNDLE_MANIFEST_SCHEMA)
            self._assert_hold(manifest)

            res = verify_return_bundle_zip(
                bundle_path, expected_scope=SCOPE, expected_audience=AUDIENCE
            )
            self.assertEqual(res["schema"], BUNDLE_VERIFICATION_SCHEMA)
            self.assertEqual(res["status"], "PASS")
            self.assertTrue(res["valid"])
            self.assertEqual(res["artifact_count"], 2)
            self._assert_hold(res)

            # Deterministic digest.
            again = verify_return_bundle_zip(
                bundle_path, expected_scope=SCOPE, expected_audience=AUDIENCE
            )
            self.assertEqual(res["verification_digest"], again["verification_digest"])

            # Never overwrite an existing archive.
            saved = bundle_path.read_bytes()
            with self.assertRaises(FileExistsError):
                write_return_bundle_zip(bundle_path, manifest=manifest, artifact_bytes=data)
            self.assertEqual(bundle_path.read_bytes(), saved)

    def test_partial_coverage_returns_unknown_unless_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cov = {"state": "partial", "unit": "tickets", "expected": 4, "observed": 3, "unknown": 1}
            bundle_path, _, _ = _make_bundle(Path(tmp), coverage=cov)

            unknown = verify_return_bundle_zip(
                bundle_path, expected_scope=SCOPE, expected_audience=AUDIENCE
            )
            self.assertEqual(unknown["status"], "UNKNOWN")
            self.assertFalse(unknown["valid"])
            self.assertIn("incomplete_coverage", unknown["findings"])
            self._assert_hold(unknown)

            allowed = verify_return_bundle_zip(
                bundle_path,
                expected_scope=SCOPE,
                expected_audience=AUDIENCE,
                require_complete_coverage=False,
            )
            self.assertEqual(allowed["status"], "PASS")
            self.assertTrue(allowed["valid"])

    def test_builder_rejects_contradictions_and_unsafe_inputs(self) -> None:
        good_art = [_artifact("ok.txt", b"ok")]
        with self.assertRaises(ContractError):
            build_return_bundle_manifest(
                bundle_id="b1", scope=SCOPE, audience=AUDIENCE, created="2026-12-29",
                coverage={"state": "complete", "unit": "tickets", "expected": 2, "observed": 1, "unknown": 1},
                artifacts=good_art,
            )
        with self.assertRaises(ContractError):
            build_return_bundle_manifest(
                bundle_id="b1", scope=SCOPE, audience=AUDIENCE, created="2026-12-29",
                coverage={"state": "complete", "unit": "tickets", "expected": 1, "observed": 1, "unknown": 0},
                publication_state="published",
                artifacts=good_art,
            )
        with self.assertRaises(ContractError):
            build_return_bundle_manifest(
                bundle_id="b1", scope=SCOPE, audience=AUDIENCE, created="2026-12-29",
                coverage={"state": "complete", "unit": "tickets", "expected": 1, "observed": 1, "unknown": 0},
                artifacts=[_artifact("../escape.txt", b"x")],
            )
        with self.assertRaises(ContractError):
            build_return_bundle_manifest(
                bundle_id="b1", scope=SCOPE, audience=AUDIENCE, created="2026-02-30",
                coverage={"state": "complete", "unit": "tickets", "expected": 1, "observed": 1, "unknown": 0},
                artifacts=good_art,
            )

    def test_verifier_rejects_tampering_extra_missing_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _, manifest, data = _make_bundle(tmp_dir, "base.zip")
            m_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")

            # Tampered artifact bytes.
            p_tamper = tmp_dir / "tamper.zip"
            with zipfile.ZipFile(p_tamper, "w") as zf:
                zf.writestr("manifest.json", m_bytes)
                zf.writestr("decisions.jsonl", b'{"decision":"TAMPERED__"}\n')
                zf.writestr("changes/index.json", data["changes/index.json"])
            res = verify_return_bundle_zip(p_tamper, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("artifact_digest_mismatch", res["findings"])

            # Extra undeclared file.
            p_extra = tmp_dir / "extra.zip"
            with zipfile.ZipFile(p_extra, "w") as zf:
                zf.writestr("manifest.json", m_bytes)
                for k, v in data.items():
                    zf.writestr(k, v)
                zf.writestr("extra.txt", b"sneaky")
            res = verify_return_bundle_zip(p_extra, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("undeclared_zip_member", res["findings"])

            # Missing artifact.
            p_miss = tmp_dir / "miss.zip"
            with zipfile.ZipFile(p_miss, "w") as zf:
                zf.writestr("manifest.json", m_bytes)
                zf.writestr("changes/index.json", data["changes/index.json"])
            res = verify_return_bundle_zip(p_miss, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("missing_artifact", res["findings"])

            # Path traversal entry.
            p_trav = tmp_dir / "trav.zip"
            with zipfile.ZipFile(p_trav, "w") as zf:
                zf.writestr("manifest.json", m_bytes)
                zf.writestr("../evil.txt", b"x")
            res = verify_return_bundle_zip(p_trav, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("unsafe_zip_path", res["findings"])

    def test_verifier_rejects_symlink_duplicate_json_authority_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bundle_path, manifest, data = _make_bundle(tmp_dir, "real.zip")

            # Symlink input.
            link_path = tmp_dir / "link.zip"
            link_path.symlink_to(bundle_path)
            res = verify_return_bundle_zip(link_path, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("symlink_or_io_error", res["findings"])

            # Duplicate JSON key in manifest.
            dup_path = tmp_dir / "dup.zip"
            with zipfile.ZipFile(dup_path, "w") as zf:
                zf.writestr("manifest.json", b'{"bundle_id":"a","bundle_id":"b"}')
            res = verify_return_bundle_zip(dup_path, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("invalid_manifest_json", res["findings"])

            # Authority elevation (re-signed digest to isolate authority check).
            elevated = dict(manifest, execution_allowed=True, publication_state="published")
            body = {k: v for k, v in elevated.items() if k != "manifest_digest"}
            elevated["manifest_digest"] = canonical_sha256(body)
            elev_path = tmp_dir / "elev.zip"
            with zipfile.ZipFile(elev_path, "w") as zf:
                zf.writestr("manifest.json", json.dumps(elevated).encode("utf-8"))
                for k, v in data.items():
                    zf.writestr(k, v)
            res = verify_return_bundle_zip(elev_path, expected_scope=SCOPE, expected_audience=AUDIENCE)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("authority_violation", res["findings"])
            self.assertIn("invalid_publication_state", res["findings"])

            # Scope and audience mismatch.
            res = verify_return_bundle_zip(
                bundle_path, expected_scope="scope://github.com/other/repo", expected_audience="other"
            )
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("scope_mismatch", res["findings"])
            self.assertIn("audience_mismatch", res["findings"])

    def test_multi_repo_bundle_exceeding_single_file_limit_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = {
                f"repo-{idx}.bin": os.urandom(900_000)
                for idx in range(3)
            }
            manifest = build_return_bundle_manifest(
                bundle_id="multi-repo-001",
                scope=SCOPE,
                audience=AUDIENCE,
                created="2026-12-29",
                coverage={"state": "complete", "unit": "repos", "expected": 3, "observed": 3, "unknown": 0},
                artifacts=[_artifact(p, b) for p, b in data.items()],
                limitations=("synthetic incompressible multi-repo bundle",),
            )
            bundle_path = write_return_bundle_zip(
                Path(tmp) / "multi.zip", manifest=manifest, artifact_bytes=data
            )
            self.assertGreater(bundle_path.stat().st_size, MAX_BYTES)
            res = verify_return_bundle_zip(
                bundle_path, expected_scope=SCOPE, expected_audience=AUDIENCE
            )
            self.assertEqual(res["status"], "PASS")
            self.assertTrue(res["valid"])
            self.assertEqual(res["artifact_count"], 3)

    def test_zip_byte_and_uncompressed_budgets_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Exceed compressed archive budget.
            bundle_path, _, _ = _make_bundle(tmp_dir, "small.zip")
            too_big = verify_return_bundle_zip(
                bundle_path,
                expected_scope=SCOPE,
                expected_audience=AUDIENCE,
                max_zip_bytes=bundle_path.stat().st_size - 1,
            )
            self.assertEqual(too_big["status"], "FAIL")
            self.assertIn("zip_exceeds_byte_budget", too_big["findings"])
            self.assertNotIn("symlink_or_io_error", too_big["findings"])

            # Exceed uncompressed budget on compressible multi-artifact payload.
            data = {
                "a.txt": b"A" * 1_500_000,
                "b.txt": b"B" * 1_500_000,
            }
            manifest = build_return_bundle_manifest(
                bundle_id="bomb-guard-001",
                scope=SCOPE,
                audience=AUDIENCE,
                created="2026-12-29",
                coverage={"state": "complete", "unit": "files", "expected": 2, "observed": 2, "unknown": 0},
                artifacts=[_artifact(p, b) for p, b in data.items()],
            )
            comp_path = write_return_bundle_zip(
                tmp_dir / "compressible.zip", manifest=manifest, artifact_bytes=data
            )
            self.assertLess(comp_path.stat().st_size, 50_000)
            over_uncomp = verify_return_bundle_zip(
                comp_path,
                expected_scope=SCOPE,
                expected_audience=AUDIENCE,
                max_uncompressed_bytes=1_000_000,
            )
            self.assertEqual(over_uncomp["status"], "FAIL")
            self.assertIn("zip_uncompressed_budget_exceeded", over_uncomp["findings"])

    def test_invalid_zip_budget_arguments_raise_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path, _, _ = _make_bundle(Path(tmp), "valid.zip")
            for bad in (True, False, 0, -1, MAX_BUNDLE_ZIP_BYTES + 1):
                with self.subTest(max_zip_bytes=bad), self.assertRaises(ValueError):
                    verify_return_bundle_zip(
                        bundle_path,
                        expected_scope=SCOPE,
                        expected_audience=AUDIENCE,
                        max_zip_bytes=bad,
                    )
            for bad in (True, False, 0, -1, MAX_BUNDLE_UNCOMPRESSED_BYTES + 1):
                with self.subTest(max_uncompressed_bytes=bad), self.assertRaises(ValueError):
                    verify_return_bundle_zip(
                        bundle_path,
                        expected_scope=SCOPE,
                        expected_audience=AUDIENCE,
                        max_uncompressed_bytes=bad,
                    )


if __name__ == "__main__":
    unittest.main()
