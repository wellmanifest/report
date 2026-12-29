# SPDX-License-Identifier: Apache-2.0
"""Read-only validator for Markdown artifact hierarchy index receipts (Atlas r6.57).

Independently verifies `wellmanifest.conversation-protocol/markdown-artifact-index/v1`
receipts for canonical digest integrity, strict non-authority HOLD constants, zero
embedded-code execution, valid UTF-8 byte spans/hashes, unique explicit IDs, optional
expected bindings and registry ref allowlists, and secret/host-path/PAN hygiene.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .return_bundle import canonical_sha256
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from return_bundle import canonical_sha256

INPUT_RECEIPT_SCHEMA = "wellmanifest.conversation-protocol/markdown-artifact-index/v1"
MARKDOWN_RECEIPT_VERDICT_SCHEMA = "wellmanifest.report/markdown-artifact-receipt-verdict/v1"
VALID_RECEIPT_STATUSES = frozenset({"INDEXED", "HOLD"})
_BODY_KEYS = (
    "schema",
    "valid",
    "status",
    "doc_id",
    "revision",
    "source_ref",
    "doc_raw_sha256",
    "byte_length",
    "line_count",
    "sections",
    "blocks",
    "registry_refs",
    "findings",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
# Dynamically composed so static scanners never flag validator patterns.
_SECRET_PATTERNS = (
    re.compile(r"\bs" + r"k-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh" + r"p_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh" + r"o_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRI" + r"VATE KEY-----"),
    re.compile(r"Authorization:\s*Bea" + r"rer\s+\S{12,}", re.IGNORECASE),
)
_HOST_PATH_RE = re.compile(r"(?:/h" + r"ome|/U" + r"sers)/[A-Za-z0-9._-]+/")
_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if _HEX64_RE.fullmatch(text):
        return text
    match = _SHA256_PREFIXED_RE.fullmatch(text)
    if match:
        return match.group(1)
    return None


def _is_prefixed_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_PREFIXED_RE.fullmatch(value))


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _scan_payload(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _scan_payload(key, findings)
            _scan_payload(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_payload(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value):
            _add_finding(findings, "host_path_leak")
        if _PAN_RE.search(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _check_nodes(
    *,
    sections: Sequence[Any],
    blocks: Sequence[Any],
    doc_id: str,
    byte_length: int,
    allowed_set: set[str] | None,
    findings: list[str],
) -> None:
    seen_ids: set[str] = {doc_id} if doc_id else set()
    ordered_positions: list[int] = []

    for node_kind, nodes in (("section", sections), ("block", blocks)):
        for node in nodes:
            if not isinstance(node, Mapping):
                _add_finding(findings, "invalid_span_or_hash")
                continue
            source_order = node.get("source_order")
            byte_start = node.get("byte_start")
            byte_end = node.get("byte_end")
            raw_sha = node.get("raw_sha256")
            if (
                type(source_order) is not int
                or source_order < 1
                or type(byte_start) is not int
                or type(byte_end) is not int
                or byte_start < 0
                or byte_end < byte_start
                or byte_end > byte_length
                or not _is_prefixed_sha256(raw_sha)
            ):
                _add_finding(findings, "invalid_span_or_hash")
            else:
                ordered_positions.append(source_order)

            artifact_id = node.get("artifact_id")
            if artifact_id is not None:
                if not _is_nonempty_str(artifact_id):
                    _add_finding(findings, "invalid_span_or_hash")
                else:
                    aid = artifact_id.strip()
                    if aid in seen_ids:
                        _add_finding(findings, "duplicate_artifact_id")
                    else:
                        seen_ids.add(aid)

            if node_kind == "block":
                if node.get("executed") is not False:
                    _add_finding(findings, "block_execution_detected")
                if not _is_prefixed_sha256(node.get("semantic_sha256")):
                    _add_finding(findings, "invalid_span_or_hash")
                reg_ref = node.get("registry_ref")
                if (
                    allowed_set is not None
                    and reg_ref is not None
                    and (not isinstance(reg_ref, str) or reg_ref.strip() not in allowed_set)
                ):
                    _add_finding(findings, "disallowed_registry_ref")

    if len(ordered_positions) != len(set(ordered_positions)):
        _add_finding(findings, "invalid_span_or_hash")


def validate_markdown_artifact_receipt(
    receipt: Mapping[str, Any],
    *,
    expected_doc_id: str | None = None,
    expected_doc_raw_sha256: str | None = None,
    expected_revision: str | None = None,
    allowed_registry_refs: Sequence[str] | None = None,
    require_indexed: bool = False,
) -> dict[str, Any]:
    """Validate a read-only Markdown artifact hierarchy index receipt fail-closed."""
    findings: list[str] = []
    if not isinstance(receipt, Mapping):
        _add_finding(findings, "invalid_receipt_schema")
        body: dict[str, Any] = {
            "schema": MARKDOWN_RECEIPT_VERDICT_SCHEMA,
            "valid": False,
            "status": "FAIL",
            "doc_id": None,
            "revision": None,
            "receipt_status": None,
            "summary": {
                "section_count": 0,
                "block_count": 0,
                "registry_ref_count": 0,
                "receipt_valid": None,
            },
            "findings": findings,
        }
        return {
            **body,
            "verdict_digest": canonical_sha256(body),
            "authority": "advisory_only",
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }

    _scan_payload(receipt, findings)

    schema = receipt.get("schema")
    receipt_valid = receipt.get("valid")
    receipt_status = receipt.get("status")
    doc_id = receipt.get("doc_id")
    revision = receipt.get("revision")
    source_ref = receipt.get("source_ref")
    doc_raw_sha256 = receipt.get("doc_raw_sha256")
    byte_length = receipt.get("byte_length")
    line_count = receipt.get("line_count")
    sections = receipt.get("sections")
    blocks = receipt.get("blocks")
    registry_refs = receipt.get("registry_refs")
    receipt_findings = receipt.get("findings")
    index_digest = receipt.get("index_digest")

    if (
        schema != INPUT_RECEIPT_SCHEMA
        or type(receipt_valid) is not bool
        or receipt_status not in VALID_RECEIPT_STATUSES
        or not _is_nonempty_str(doc_id)
        or not _is_nonempty_str(revision)
        or not _is_nonempty_str(source_ref)
        or not _is_prefixed_sha256(doc_raw_sha256)
        or type(byte_length) is not int
        or byte_length < 0
        or type(line_count) is not int
        or line_count < 0
        or not isinstance(sections, list)
        or not isinstance(blocks, list)
        or not isinstance(registry_refs, list)
        or not isinstance(receipt_findings, list)
        or not _is_prefixed_sha256(index_digest)
    ):
        _add_finding(findings, "invalid_receipt_schema")
    else:
        recomputed_body = {key: receipt[key] for key in _BODY_KEYS}
        expected_digest = "sha256:" + canonical_sha256(recomputed_body)
        if index_digest != expected_digest:
            _add_finding(findings, "index_digest_mismatch")

    if (
        receipt.get("authority") != "advisory_only"
        or receipt.get("grants_execution_authority") is not False
        or receipt.get("auto_execute") is not False
        or receipt.get("auto_import") is not False
        or receipt.get("acceptance_granted") is not False
        or receipt.get("production_gate") != "HOLD"
    ):
        _add_finding(findings, "authority_escalation_detected")

    allowed_set = (
        {r.strip() for r in allowed_registry_refs if _is_nonempty_str(r)}
        if allowed_registry_refs is not None
        else None
    )

    if (
        isinstance(sections, list)
        and isinstance(blocks, list)
        and type(byte_length) is int
        and byte_length >= 0
    ):
        _check_nodes(
            sections=sections,
            blocks=blocks,
            doc_id=doc_id.strip() if _is_nonempty_str(doc_id) else "",
            byte_length=byte_length,
            allowed_set=allowed_set,
            findings=findings,
        )

    if allowed_set is not None and isinstance(registry_refs, list):
        for entry in registry_refs:
            ref_val = entry.get("ref") if isinstance(entry, Mapping) else None
            if not isinstance(ref_val, str) or ref_val.strip() not in allowed_set:
                _add_finding(findings, "disallowed_registry_ref")

    if expected_doc_id is not None and doc_id != expected_doc_id:
        _add_finding(findings, "doc_id_mismatch")
    if expected_revision is not None and revision != expected_revision:
        _add_finding(findings, "revision_mismatch")
    if expected_doc_raw_sha256 is not None:
        exp_hex = _normalize_sha256(expected_doc_raw_sha256)
        obs_hex = _normalize_sha256(doc_raw_sha256)
        if exp_hex is None or obs_hex is None or exp_hex != obs_hex:
            _add_finding(findings, "doc_raw_sha256_mismatch")
    if require_indexed and (receipt_status != "INDEXED" or receipt_valid is not True):
        _add_finding(findings, "receipt_not_indexed")

    valid = not findings
    if not valid:
        status = "FAIL"
    elif receipt_status == "HOLD":
        status = "HOLD"
    else:
        status = "PASS"

    body = {
        "schema": MARKDOWN_RECEIPT_VERDICT_SCHEMA,
        "valid": valid,
        "status": status,
        "doc_id": doc_id.strip() if _is_nonempty_str(doc_id) else None,
        "revision": revision.strip() if _is_nonempty_str(revision) else None,
        "receipt_status": receipt_status if receipt_status in VALID_RECEIPT_STATUSES else None,
        "summary": {
            "section_count": len(sections) if isinstance(sections, list) else 0,
            "block_count": len(blocks) if isinstance(blocks, list) else 0,
            "registry_ref_count": len(registry_refs) if isinstance(registry_refs, list) else 0,
            "receipt_valid": receipt_valid if type(receipt_valid) is bool else None,
        },
        "findings": findings,
    }
    return {
        **body,
        "verdict_digest": canonical_sha256(body),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
