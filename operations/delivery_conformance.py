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
    from .incremental_readback import _scan_payload
    from .report_io import ROOT, load, safe_path
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from incremental_readback import _scan_payload
    from report_io import ROOT, load, safe_path

MANIFEST_V2 = "wellmanifest.report/manifest/v2"
DELIVERY_CONFORMANCE_MARKDOWN_SCHEMA = (
    "wellmanifest.report/delivery-conformance-markdown/v1"
)
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)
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


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def render_delivery_validation_markdown(manifest: Any) -> dict[str, Any]:
    """Validate a Report v2 manifest and render deterministic read-only Markdown.

    If any secret, host-path, or Luhn-PAN hygiene finding is detected, metadata
    fields are redacted to ``<redacted>`` so raw sensitive text is never emitted.
    """
    if not isinstance(manifest, dict):
        raise ValueError("invalid_manifest_v2_payload")

    findings: list[dict[str, str]] = []

    def reject(code: str, message: str) -> None:
        findings.append({"code": code, "message": message})

    if manifest.get("schema") != MANIFEST_V2:
        reject("RPT-SCHEMA-001", "Expected wellmanifest.report/manifest/v2 schema.")
    else:
        schema_errors = sorted(
            validator_v2().iter_errors(manifest),
            key=lambda err: (
                tuple(str(p) for p in err.absolute_path),
                err.message,
            ),
        )
        if schema_errors:
            for err in schema_errors:
                path = "/".join(str(p) for p in err.absolute_path) or "<root>"
                reject("RPT-SCHEMA-001", f"{path}: {err.message}")
        else:
            validate_delivery(dict(manifest), reject)

    sec_findings: list[str] = []
    _scan_payload(manifest, sec_findings)
    has_hygiene = any(code in _HYGIENE_CODES for code in sec_findings)
    if has_hygiene:
        findings = [
            {"code": item["code"], "message": "<redacted>"}
            for item in findings
        ]
    for code in sec_findings:
        reject("RPT-HYGIENE-001", f"Hygiene finding: {code}")

    findings.sort(key=lambda item: (item["code"], item["message"]))

    doc = manifest.get("document") if isinstance(manifest.get("document"), dict) else {}
    if has_hygiene:
        owner = "<redacted>"
        kind = "<redacted>"
        report_id = "<redacted>"
        document_path = "<redacted>"
        index_path = "<redacted>"
    else:
        owner = _md_cell(manifest.get("owner"))
        kind = _md_cell(manifest.get("kind"))
        report_id = _md_cell(manifest.get("id"))
        document_path = _md_cell(doc.get("path"))
        index_path = _md_cell(doc.get("index_path"))

    valid = not findings
    status = "PASS" if valid else "FAIL"
    lines = [
        "# Report v2 Delivery Validation",
        "",
        f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}`",
        f"- `owner`: `{owner}` | `kind`: `{kind}` | `id`: `{report_id}`",
        f"- `document_path`: `{document_path}` | `index_path`: `{index_path}`",
        f"- `finding_count`: `{len(findings)}`",
        "",
        "## Findings",
        "",
    ]
    if findings:
        lines.extend(["| Code | Message |", "| --- | --- |"])
        for item in findings:
            lines.append(
                f"| `{_md_cell(item['code'])}` | `{_md_cell(item['message'])}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `authority`: `false`",
            "- `auto_import`: `false`",
            "- `execution_allowed`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": DELIVERY_CONFORMANCE_MARKDOWN_SCHEMA,
        "status": status,
        "valid": valid,
        "finding_count": len(findings),
        "findings": findings,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
