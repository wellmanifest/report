# SPDX-License-Identifier: Apache-2.0
"""Standalone read-only validator for all 9/9 URG Markdown receipt schemas (Atlas r6.66).

Kept separate from ``operations/return_package_validator.py`` (499 lines) so
every operations module stays strictly under the 500-line limit. Enforces exact
per-schema status enums, digest keys, non-authority HOLD constants, optional
inline Markdown SHA-256 verification, and secret/host-path/Luhn-PAN scanning.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .incremental_readback import (
        _add_finding,
        _canonical_sha256_hex,
        _scan_payload,
    )
except ImportError:  # pragma: no cover - direct operations sys.path import
    from incremental_readback import (
        _add_finding,
        _canonical_sha256_hex,
        _scan_payload,
    )

URG_MARKDOWN_RECEIPT_VALIDATION_SCHEMA = (
    "wellmanifest.report/urg-markdown-receipt-validation/v1"
)
URG_MARKDOWN_RECEIPT_BATCH_SCHEMA = (
    "wellmanifest.report/urg-markdown-receipt-batch/v1"
)
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_URG_GAP_URN_RE = re.compile(r"^urn:uritime:gap:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_URG_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[!#-;=?-\[\]_a-z~]+$")

SUPPORTED_URG_MARKDOWN_SCHEMAS: dict[str, dict[str, Any]] = {
    "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1": {
        "digest_key": "report_digest",
        "statuses": frozenset({"RESOLVED_ADVISORY", "HOLD"}),
        "constants": {
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "auto_reopen_done_cards": False,
            "blanket_import_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "promotes_criteria": 0,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1": {
        "digest_key": "report_digest",
        "statuses": frozenset({"VERIFIED", "HOLD"}),
        "constants": {
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "self_authenticating_accepted": False,
            "task_level_promotion_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1": {
        "digest_key": "report_digest",
        "statuses": frozenset({"QUALIFIED", "HOLD"}),
        "constants": {
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "task_level_promotion_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1": {
        "digest_key": "report_digest",
        "statuses": frozenset({"READY_FOR_PROPOSAL", "HOLD"}),
        "constants": {
            "criteria_promoted": 0,
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "blanket_import_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1": {
        "digest_key": "readback_digest",
        "statuses": frozenset({"PASS", "UNKNOWN", "FAIL"}),
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1": {
        "digest_key": "report_digest",
        "statuses": frozenset({"PASS", "UNKNOWN", "FAIL"}),
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1": {
        "digest_key": "report_digest",
        "statuses": frozenset({"PASS", "UNKNOWN", "FAIL"}),
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/lifecycle-summary-markdown/v1alpha1": {
        "digest_key": "summary_digest",
        "status_key": "current_state",
        "statuses": frozenset({"opened", "resolved", "reopened"}),
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/assessment-markdown/v1alpha1": {
        "digest_key": "assessment_digest",
        "status_key": "state",
        "statuses": frozenset({"unknown", "access_denied", "partial", "resolved", "contradicted"}),
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/gap-definition-markdown/v1alpha1": {
        "digest_key": "gap_digest",
        "status_key": None,
        "statuses": frozenset(),
        "gap_id_required": True,
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
    "wellmanifest.urg/evidence-record-markdown/v1alpha1": {
        "digest_key": "evidence_digest",
        "status_key": "outcome",
        "statuses": frozenset({"observed", "access_denied"}),
        "evidence_id_required": True,
        "constants": {
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    },
}


def _exact_const_match(actual: Any, expected: Any) -> bool:
    return type(actual) is type(expected) and actual == expected


def validate_urg_markdown_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Validate any of the 9 supported URG Markdown receipt envelopes read-only."""
    findings: list[str] = []
    receipt_schema = ""
    receipt_status = ""
    markdown_verified = False

    if not isinstance(receipt, Mapping):
        _add_finding(findings, "invalid_receipt_type")
    else:
        _scan_payload(receipt, findings)
        raw_schema = receipt.get("schema")
        receipt_schema = raw_schema if isinstance(raw_schema, str) else ""
        spec = SUPPORTED_URG_MARKDOWN_SCHEMAS.get(receipt_schema)
        if spec is None:
            _add_finding(findings, "urg_unsupported_schema")
        else:
            if type(receipt.get("valid")) is not bool:
                _add_finding(findings, "invalid_valid_flag")
            if spec.get("gap_id_required"):
                raw_gap_id = receipt.get("gap_id")
                if not isinstance(raw_gap_id, str) or not _URG_GAP_URN_RE.fullmatch(raw_gap_id):
                    _add_finding(findings, "invalid_gap_id")
                receipt_status = "gap_definition"
            else:
                if spec.get("evidence_id_required"):
                    raw_ev_id = receipt.get("evidence_id")
                    if not isinstance(raw_ev_id, str) or not _URG_URI_RE.fullmatch(raw_ev_id):
                        _add_finding(findings, "invalid_evidence_id")
                raw_status = receipt.get(spec.get("status_key", "status"))
                receipt_status = raw_status if isinstance(raw_status, str) else ""
                if receipt_status not in spec["statuses"]:
                    _add_finding(findings, "invalid_receipt_status")

            for key, expected in spec["constants"].items():
                if key not in receipt or not _exact_const_match(receipt.get(key), expected):
                    _add_finding(findings, "authority_violation")

            digest_key = spec["digest_key"]
            raw_digest = receipt.get(digest_key)
            if not isinstance(raw_digest, str) or not _SHA256_PREFIXED_RE.fullmatch(raw_digest):
                _add_finding(findings, "invalid_report_digest")

            raw_md_digest = receipt.get("markdown_digest")
            if not isinstance(raw_md_digest, str) or not _SHA256_PREFIXED_RE.fullmatch(
                raw_md_digest
            ):
                _add_finding(findings, "invalid_markdown_digest")
            elif "markdown" in receipt:
                raw_md = receipt.get("markdown")
                if not isinstance(raw_md, str):
                    _add_finding(findings, "markdown_digest_mismatch")
                else:
                    computed = "sha256:" + hashlib.sha256(raw_md.encode("utf-8")).hexdigest()
                    if computed != raw_md_digest:
                        _add_finding(findings, "markdown_digest_mismatch")
                    else:
                        markdown_verified = True

    body = {
        "schema": URG_MARKDOWN_RECEIPT_VALIDATION_SCHEMA,
        "valid": not findings,
        "status": "PASS" if not findings else "FAIL",
        "receipt_schema": receipt_schema,
        "receipt_status": receipt_status,
        "markdown_verified": markdown_verified,
        "findings": findings,
    }
    return {
        **body,
        "report_digest": _canonical_sha256_hex(body),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        text = ", ".join(_md_cell(item) for item in value)
        return text if text else "-"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def validate_urg_markdown_receipt_batch(
    receipts: Sequence[Mapping[str, Any]],
    *,
    require_all_supported: bool = False,
    include_markdown: bool = True,
) -> dict[str, Any]:
    """Validate a batch of URG Markdown receipts with optional full 7/7 coverage."""
    findings: list[str] = []
    results: list[dict[str, Any]] = []
    seen_schemas: set[str] = set()
    passed = 0
    failed = 0

    if isinstance(receipts, (str, bytes)) or not isinstance(receipts, (list, tuple)) or not receipts:
        _add_finding(findings, "invalid_receipt_batch")
    else:
        for item in receipts:
            res = validate_urg_markdown_receipt(item)
            results.append(res)
            if res["valid"]:
                passed += 1
            else:
                failed += 1
            rec_schema = res["receipt_schema"]
            if rec_schema:
                if rec_schema in seen_schemas:
                    _add_finding(findings, "duplicate_receipt_schema")
                seen_schemas.add(rec_schema)

    missing_schemas = sorted(set(SUPPORTED_URG_MARKDOWN_SCHEMAS) - seen_schemas)
    if require_all_supported and missing_schemas:
        _add_finding(findings, "missing_supported_urg_schemas")

    valid = not findings and failed == 0
    status = "PASS" if valid else "FAIL"
    body: dict[str, Any] = {
        "schema": URG_MARKDOWN_RECEIPT_BATCH_SCHEMA,
        "valid": valid,
        "status": status,
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "missing_schemas": missing_schemas,
        "findings": findings,
        "results": results,
    }
    output: dict[str, Any] = {
        **body,
        "report_digest": _canonical_sha256_hex(body),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
    if include_markdown:
        lines = [
            "# URG Markdown Receipts Batch Validation",
            "",
            f"- `report_digest`: `{output['report_digest']}`",
            f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}`",
            f"- `total`: `{len(results)}` | `passed`: `{passed}` | `failed`: `{failed}`",
            "",
            "## Receipts",
            "",
        ]
        if results:
            lines.extend(
                [
                    "| Schema | Status | MD Verified | Findings |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for row in results:
                lines.append(
                    f"| `{_md_cell(row['receipt_schema'] or '-')}`"
                    f" | `{_md_cell(row['status'])}`"
                    f" | `{_md_cell(row['markdown_verified'])}`"
                    f" | {_md_cell(row['findings'])} |"
                )
        else:
            lines.append("_none_")

        lines.extend(["", "## Missing Schemas", ""])
        if missing_schemas:
            for item in missing_schemas:
                lines.append(f"- `{_md_cell(item)}`")
        else:
            lines.append("_none_")

        lines.extend(
            [
                "",
                "## Authority Boundaries",
                "",
                "- `authority`: `advisory_only`",
                "- `execution_allowed`: `false`",
                "- `auto_import`: `false`",
                "- `acceptance_granted`: `false`",
                "- `production_gate`: `HOLD`",
            ]
        )
        markdown = "\n".join(lines) + "\n"
        output["markdown"] = markdown
        output["markdown_digest"] = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return output
