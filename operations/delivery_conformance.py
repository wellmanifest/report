"""Manifest v2: bind a report to the Docs delivery plan without copying Docs rules."""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

try:
    from .report_io import ROOT, load, safe_path
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from report_io import ROOT, load, safe_path

MANIFEST_V2 = "wellmanifest.report/manifest/v2"
RESULTS = ("PASS", "FAIL", "SKIP", "NOT_RUN")
_SHA = re.compile(r"[0-9a-f]{40}")


@functools.lru_cache(maxsize=1)
def validator_v2() -> Draft202012Validator:
    first = load(ROOT / "models/report-manifest.schema.json")
    schema = load(ROOT / "models/report-manifest.v2.schema.json")
    Draft202012Validator.check_schema(schema)
    registry = Registry().with_resource(first["$id"], Resource.from_contents(first))
    return Draft202012Validator(
        schema, registry=registry, format_checker=FormatChecker()
    )


def validate_delivery(manifest: dict[str, Any], reject: Any) -> None:
    """Compare declarations with the plan. Only Docs can judge the plan itself."""
    delivery, document = manifest["delivery"], manifest["document"]
    plan = delivery["plan"]
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    if digest != delivery["plan_sha256"]:
        reject("RPT-DELIVERY-001", "Docs delivery plan digest mismatch.")
    declared = {
        "repository": manifest["owner"],
        "owner": manifest["owner"],
        "kind": manifest["kind"],
        "id": manifest["id"],
        "path": document["path"],
        "index": document["index_path"],
    }
    for key, value in declared.items():
        if plan[key] != value:
            reject("RPT-DELIVERY-001", f"Manifest and Docs plan differ in {key}.")
    if not safe_path(document["path"]) or not safe_path(document["index_path"]):
        reject("RPT-DELIVERY-001", "Unsafe document or index path.")
    if (
        plan["scope"] == "repository"
        and manifest["owner"] not in manifest["scope"]["repositories"]
    ):
        reject(
            "RPT-DELIVERY-001",
            "A repository report belongs to a repository that it covers.",
        )
    counts = Counter(check["result"] for check in manifest["checks"])
    if manifest["coverage"]["checks"] != {name: counts[name] for name in RESULTS}:
        reject("RPT-COVERAGE-001", "Declared result counts differ from the checks.")
    for check in manifest["checks"]:
        executed = check["result"] in ("PASS", "FAIL")
        if executed != (check["execution"] in ("real", "simulated")):
            reject(
                "RPT-EVIDENCE-001",
                "PASS and FAIL need a real or simulated run; SKIP and NOT_RUN have none.",
            )
    acceptance = manifest["acceptance"]
    if (acceptance["state"] == "attested") != (acceptance["reference"] is not None):
        reject("RPT-ACCEPTANCE-001", "Only an attested acceptance has a receipt.")


def _git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(root), *args], stderr=subprocess.DEVNULL, timeout=15
    )


def verify_delivery(
    manifest: dict[str, Any],
    root: Path,
    docs_root: Path,
    docs_revision: str,
    base: str,
    policy_dsl_root: Path | None = None,
) -> list[dict[str, str]]:
    """Let the operator-provisioned Docs checker re-create and complete the plan."""

    def fail(message: str) -> list[dict[str, str]]:
        return [{"code": "RPT-DELIVERY-001", "message": message}]

    if not _SHA.fullmatch(docs_revision) or not _SHA.fullmatch(base):
        return fail("Trusted Docs revision and base must be full commit SHAs.")
    try:
        if _git(docs_root, "rev-parse", "HEAD").decode().strip() != docs_revision:
            return fail("Docs checkout is not at the trusted revision.")
        if _git(docs_root, "status", "--porcelain", "--", "docs/standard").strip():
            return fail("Docs checker has local changes.")
        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / "plan.json"
            receipt.write_text(json.dumps({"ok": True, **manifest["delivery"]}))
            command = [sys.executable, "-B", str(docs_root / "docs/standard/check.py")]
            command += ["--root", str(root), "--standard-revision", docs_revision]
            command += ["--complete", "--base", base, "--prepared-plan", str(receipt)]
            command += ["--deliverable", manifest["document"]["path"]]
            if policy_dsl_root:
                command += ["--policy-dsl-root", str(policy_dsl_root)]
            run = subprocess.run(
                command, capture_output=True, text=True, timeout=120, check=False
            )
        result = json.loads(run.stdout)
        if run.returncode or result["ok"] is not True:
            codes = sorted({item["code"] for item in result["findings"]})
            return fail("Docs completion failed: " + ", ".join(codes))
        digests = {a["path"]: a["sha256"] for a in result["completion"]["artifacts"]}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return fail("The trusted Docs checker could not be run.")
    if digests.get(manifest["document"]["path"]) != manifest["document"]["sha256"]:
        return fail("Docs completed different document bytes.")
    return []


def verify_evidence(manifest: dict[str, Any], root: Path) -> dict[str, int]:
    """Read back evidence kept in the owning repository; leave the rest unchecked."""
    prefix = "repo://" + manifest["owner"] + "@"
    outcome: Counter[str] = Counter()
    for item in manifest["evidence"]:
        if not item["reference"].startswith(prefix):
            outcome["not_checked"] += 1
            continue
        revision, path = item["reference"][len(prefix) :].split("/", 1)
        try:
            raw = _git(root, "cat-file", "blob", f"{revision}:{path}")
        except (OSError, subprocess.SubprocessError):
            outcome["failed"] += 1
            continue
        same = hashlib.sha256(raw).hexdigest() == item["sha256"]
        outcome["verified" if same else "failed"] += 1
    return {name: outcome[name] for name in ("verified", "failed", "not_checked")}


def evidence_state(counts: dict[str, int]) -> str:
    if counts["failed"]:
        return "FAIL"
    if not counts["verified"]:
        return "NOT_RUN"
    return "PARTIAL" if counts["not_checked"] else "PASS"


def verify_v2(
    manifest: dict[str, Any], args: argparse.Namespace, findings: list[dict[str, str]]
) -> dict[str, Any]:
    """Report each kind of verification separately; NOT_RUN is never a PASS."""
    stages = dict.fromkeys(
        ("artifacts", "delivery", "evidence", "publication", "acceptance"), "NOT_RUN"
    )
    codes = {item["code"] for item in findings}
    stages["manifest"] = "FAIL" if codes - {"RPT-LOCAL-001"} else "PASS"
    counts = None
    if args.root and stages["manifest"] == "PASS":
        stages["artifacts"] = "FAIL" if codes else "PASS"
        counts = verify_evidence(manifest, args.root)
        stages["evidence"] = evidence_state(counts)
        if counts["failed"]:
            message = "Evidence bytes in the owning repository differ or are missing."
            findings.append({"code": "RPT-EVIDENCE-002", "message": message})
        if args.docs_root:
            issues = verify_delivery(
                manifest,
                args.root.resolve(),
                args.docs_root.resolve(),
                args.docs_revision,
                args.base,
                args.policy_dsl_root,
            )
            stages["delivery"] = "FAIL" if issues else "PASS"
            findings.extend(issues)
    return {"verification": stages, "evidence_counts": counts}
