# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/dockuri.json read-only catalog manifest."""

from __future__ import annotations

import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from report_io import decode  # noqa: E402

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
        self.assertEqual(len(ops), 5)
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

        pkg_op = by_id["validate_return_package"]
        self.assertEqual(pkg_op["uri"], "proc://wellmanifest-report/validate-return-package/v1")
        self.assertEqual(pkg_op["effects"], ["read"])
        self.assertEqual(
            pkg_op["runtimeRef"],
            "operations/return_package_validator.py:validate_return_package",
        )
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
        self.assertIs(rb_op["outputSchema"]["properties"]["execution_allowed"]["const"], False)
        self.assertIs(rb_op["outputSchema"]["properties"]["auto_import"]["const"], False)
        self.assertIs(rb_op["outputSchema"]["properties"]["acceptance_granted"]["const"], False)
        self.assertEqual(rb_op["outputSchema"]["properties"]["production_gate"]["const"], "HOLD")

    def test_runtime_refs_resolve_to_callables(self) -> None:
        manifest = decode(MANIFEST_PATH.read_text(encoding="utf-8"))
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("operations/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")


if __name__ == "__main__":
    unittest.main()
