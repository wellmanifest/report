# SPDX-License-Identifier: Apache-2.0
"""Standalone read-only validator for all 7/7 URG Markdown receipt schemas (Atlas r6.66).

Kept separate from ``operations/return_package_validator.py`` (499 lines) so
every operations module stays strictly under the 500-line limit. Enforces exact
per-schema status enums, digest keys, non-authority HOLD constants, optional
inline Markdown SHA-256 verification, and secret/host-path/Luhn-PAN scanning.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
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
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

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
}


def _exact_const_match(actual: Any, expected: Any) -> bool:
    return type(actual) is type(expected) and actual == expected


def validate_urg_markdown_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Validate any of the 7 supported URG Markdown receipt envelopes read-only."""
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
            raw_status = receipt.get("status")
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
