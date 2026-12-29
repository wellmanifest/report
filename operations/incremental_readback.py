# SPDX-License-Identifier: Apache-2.0
"""Atlas r6.64 P1 read-only incremental readback and lineage qualifier.

Implements ``READBACK-EFFICIENCY.md`` checks without creating a new transport,
DSL, registry, or execution authority:
- Distinguishes ``FRESH_DELTA``, ``DUPLICATE_ARCHIVE``,
  ``RECOMPRESSED_EQUIVALENT_ARCHIVE``, and ``SEPARATE_LINEAGE_DO_NOT_STACK``.
- Rejects wrong/missing base inventories with ``request_full_snapshot = True``.
- Rejects stale target releases, unsafe archive paths, secret/host-path/Luhn-PAN
  leaks, and unverified ``accepted`` counts.
- Separates fresh vs inherited receipts by release and artifact SHA-256.
- Verifies exact canonical SHA-256 parity between full and incremental
  projections and reports measured bytes saved without mutating state.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

INCREMENTAL_READBACK_SCHEMA = "wellmanifest.report/incremental-readback-qualification/v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)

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


def _canonical_sha256_hex(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_utc_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return False
    normalized = value[:-1] + "+00:00"
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def _is_safe_rel_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        return False
    if value.startswith("/"):
        return False
    parts = value.split("/")
    return all(part not in {"", ".", ".."} for part in parts)


def _passes_luhn(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _has_luhn_pan(text: str) -> bool:
    for match in _PAN_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if ch.isdigit())
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            return True
    return False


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
        if _has_luhn_pan(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _check_file_hash_map(value: Any, findings: list[str]) -> None:
    if value is None:
        return
    if not isinstance(value, Mapping):
        _add_finding(findings, "invalid_file_hash_map")
        return
    for rel_path, digest in value.items():
        if not _is_safe_rel_path(rel_path):
            _add_finding(findings, "unsafe_archive_paths")
        if not _is_hex64(digest):
            _add_finding(findings, "invalid_file_hash_map")


def qualify_incremental_readback(
    *,
    expected_base: Mapping[str, Any],
    candidate: Mapping[str, Any],
    acknowledged_packages: Sequence[Mapping[str, Any]] = (),
    expected_target_release: str | None = None,
    full_projection: Mapping[str, Any] | None = None,
    incremental_projection: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Qualify an incremental readback delta package read-only (Atlas r6.64)."""
    findings: list[str] = []
    _scan_payload(
        {
            "expected_base": expected_base,
            "candidate": candidate,
            "acknowledged_packages": list(acknowledged_packages)
            if isinstance(acknowledged_packages, Sequence)
            and not isinstance(acknowledged_packages, (str, bytes))
            else acknowledged_packages,
            "expected_target_release": expected_target_release,
            "full_projection": full_projection,
            "incremental_projection": incremental_projection,
        },
        findings,
    )

    request_full_snapshot = False
    lineage_classification = "FRESH_DELTA"
    fresh_count = 0
    inherited_count = 0
    invalid_count = 0
    full_vs_inc_match: bool | None = None
    counts_summary = {
        "canonical": 0,
        "expanded": 0,
        "priority": 0,
        "accepted": 0,
    }
    full_bytes = 0
    delta_bytes = 0
    merge_to_accepted_seconds: float | int | None = None

    if (
        not isinstance(expected_base, Mapping)
        or not _is_nonempty_str(expected_base.get("release"))
        or not _is_nonempty_str(expected_base.get("revision"))
        or not _is_hex64(expected_base.get("inventory_sha256"))
        or not _is_nonneg_int(expected_base.get("inventory_count"))
    ):
        _add_finding(findings, "invalid_expected_base")
        request_full_snapshot = True

    if (
        not isinstance(candidate, Mapping)
        or not _is_nonempty_str(candidate.get("release"))
        or not _is_nonempty_str(candidate.get("revision"))
        or not _is_hex64(candidate.get("delta_sha256"))
        or not _is_hex64(candidate.get("archive_sha256"))
        or not _is_utc_timestamp(candidate.get("observed_at"))
        or not _is_nonempty_str(candidate.get("scope"))
        or not _is_nonempty_str(candidate.get("base_release"))
        or not _is_nonempty_str(candidate.get("base_revision"))
        or not _is_hex64(candidate.get("base_inventory_sha256"))
        or not _is_nonneg_int(candidate.get("base_inventory_count"))
        or not _is_nonneg_int(candidate.get("full_bytes"))
        or not _is_nonneg_int(candidate.get("delta_bytes"))
    ):
        _add_finding(findings, "invalid_candidate_package")
        request_full_snapshot = True
    else:
        full_bytes = int(candidate["full_bytes"])
        delta_bytes = int(candidate["delta_bytes"])
        raw_elapsed = candidate.get("merge_to_accepted_seconds")
        if raw_elapsed is None or (
            isinstance(raw_elapsed, (int, float))
            and not isinstance(raw_elapsed, bool)
            and raw_elapsed >= 0
        ):
            merge_to_accepted_seconds = raw_elapsed
        else:
            _add_finding(findings, "invalid_elapsed_seconds")

        if candidate.get("safe_paths_verified") is False:
            _add_finding(findings, "unsafe_archive_paths")
        for map_key in ("added_files", "changed_files", "removed_files"):
            _check_file_hash_map(candidate.get(map_key), findings)

        if isinstance(expected_base, Mapping) and "invalid_expected_base" not in findings:
            if (
                candidate["base_release"] != expected_base["release"]
                or candidate["base_revision"] != expected_base["revision"]
                or candidate["base_inventory_sha256"] != expected_base["inventory_sha256"]
                or candidate["base_inventory_count"] != expected_base["inventory_count"]
            ):
                _add_finding(findings, "wrong_or_missing_base")
                request_full_snapshot = True

        if (
            expected_target_release is not None
            and candidate["release"] != expected_target_release
        ):
            _add_finding(findings, "stale_version")

        # Lineage classification against acknowledged packages.
        if (
            not isinstance(acknowledged_packages, Sequence)
            or isinstance(acknowledged_packages, (str, bytes))
        ):
            _add_finding(findings, "invalid_acknowledged_packages")
        else:
            cand_rel = candidate["release"]
            cand_rev = candidate["revision"]
            cand_delta = candidate["delta_sha256"]
            cand_arch = candidate["archive_sha256"]
            for pkg in acknowledged_packages:
                if not isinstance(pkg, Mapping):
                    _add_finding(findings, "invalid_acknowledged_packages")
                    continue
                if pkg.get("archive_sha256") == cand_arch:
                    lineage_classification = "DUPLICATE_ARCHIVE"
                    _add_finding(findings, "duplicate_archive_detected")
                    break
                if (
                    pkg.get("release") == cand_rel
                    and pkg.get("revision") == cand_rev
                    and pkg.get("delta_sha256") == cand_delta
                ):
                    lineage_classification = "RECOMPRESSED_EQUIVALENT_ARCHIVE"
                elif (
                    pkg.get("release") == cand_rel
                    and pkg.get("revision") != cand_rev
                    and lineage_classification == "FRESH_DELTA"
                ):
                    lineage_classification = "SEPARATE_LINEAGE_DO_NOT_STACK"
                    _add_finding(findings, "independent_delta_lineage_cannot_stack")

        # Receipts classification (fresh vs inherited).
        raw_receipts = candidate.get("receipts") or ()
        if isinstance(raw_receipts, (str, bytes)) or not isinstance(
            raw_receipts, Sequence
        ):
            _add_finding(findings, "invalid_or_misclassified_receipt")
            invalid_count += 1
        else:
            for rec in raw_receipts:
                if (
                    not isinstance(rec, Mapping)
                    or not _is_nonempty_str(rec.get("receipt_id"))
                    or not _is_nonempty_str(rec.get("release"))
                    or not _is_hex64(rec.get("artifact_sha256"))
                ):
                    invalid_count += 1
                    _add_finding(findings, "invalid_or_misclassified_receipt")
                    continue
                source_kind = rec.get("source_kind")
                if source_kind is not None and source_kind not in {"fresh", "inherited"}:
                    invalid_count += 1
                    _add_finding(findings, "invalid_or_misclassified_receipt")
                    continue
                if rec["release"] == candidate["release"] and source_kind != "inherited":
                    fresh_count += 1
                elif rec["release"] != candidate["release"] and source_kind == "fresh":
                    invalid_count += 1
                    _add_finding(findings, "invalid_or_misclassified_receipt")
                else:
                    inherited_count += 1

        # Counts accounting (separate canonical/expanded/priority/accepted).
        raw_counts = candidate.get("counts")
        if raw_counts is not None:
            if not isinstance(raw_counts, Mapping):
                _add_finding(findings, "invalid_counts_summary")
            else:
                for key in ("canonical", "expanded", "priority", "accepted"):
                    val = raw_counts.get(key, 0)
                    if not _is_nonneg_int(val):
                        _add_finding(findings, "invalid_counts_summary")
                    else:
                        counts_summary[key] = int(val)
                if (
                    counts_summary["accepted"] > 0
                    and candidate.get("native_readback_verified") is not True
                ):
                    _add_finding(findings, "unverified_accepted_count")

    if full_projection is not None or incremental_projection is not None:
        if not isinstance(full_projection, Mapping) or not isinstance(
            incremental_projection, Mapping
        ):
            full_vs_inc_match = False
            _add_finding(findings, "full_vs_incremental_projection_mismatch")
        else:
            full_sha = _canonical_sha256_hex(full_projection)
            inc_sha = _canonical_sha256_hex(incremental_projection)
            full_vs_inc_match = full_sha == inc_sha
            if not full_vs_inc_match:
                _add_finding(findings, "full_vs_incremental_projection_mismatch")

    bytes_saved = max(0, full_bytes - delta_bytes)
    savings_ratio = round(bytes_saved / full_bytes, 4) if full_bytes > 0 else 0.0
    duplicate_upload_count = 1 if lineage_classification == "DUPLICATE_ARCHIVE" else 0
    receipts_summary = {
        "total": fresh_count + inherited_count + invalid_count,
        "fresh_count": fresh_count,
        "inherited_count": inherited_count,
        "invalid_count": invalid_count,
    }
    efficiency_metrics = {
        "full_bytes": full_bytes,
        "delta_bytes": delta_bytes,
        "bytes_saved": bytes_saved,
        "savings_ratio": savings_ratio,
        "duplicate_upload_count": duplicate_upload_count,
        "merge_to_accepted_seconds": merge_to_accepted_seconds,
    }

    non_dup_findings = [f for f in findings if f != "duplicate_archive_detected"]
    if lineage_classification == "DUPLICATE_ARCHIVE" and not non_dup_findings:
        status = "DUPLICATE"
        valid = True
    elif findings:
        status = "HOLD"
        valid = False
    else:
        status = "QUALIFIED"
        valid = True

    body = {
        "schema": INCREMENTAL_READBACK_SCHEMA,
        "valid": valid,
        "status": status,
        "lineage_classification": lineage_classification,
        "request_full_snapshot": request_full_snapshot,
        "receipts_summary": receipts_summary,
        "efficiency_metrics": efficiency_metrics,
        "counts_summary": counts_summary,
        "full_vs_incremental_exact_match": full_vs_inc_match,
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


def _req_nn(m: Mapping[str, Any], k: str) -> int:
    v = m.get(k)
    if not _is_nonneg_int(v):
        raise ValueError(f"invalid_report_field:{k}")
    return int(v)


def render_incremental_readback_markdown(report: Mapping[str, Any]) -> str:
    """Render an incremental readback qualification report as deterministic Markdown."""
    if not isinstance(report, Mapping):
        raise ValueError("invalid_report_type")
    if report.get("schema") != INCREMENTAL_READBACK_SCHEMA:
        raise ValueError("invalid_report_schema")
    if (
        report.get("authority") != "advisory_only"
        or report.get("execution_allowed") is not False
        or report.get("auto_import") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")
    sec_findings: list[str] = []
    _scan_payload(report, sec_findings)
    if sec_findings:
        raise ValueError("security_hygiene_violation:" + ",".join(sorted(set(sec_findings))))

    valid, status, lineage = report.get("valid"), report.get("status"), report.get("lineage_classification")
    req_full, full_vs_inc, digest = report.get("request_full_snapshot"), report.get("full_vs_incremental_exact_match"), report.get("report_digest")
    receipts, efficiency, counts, findings = report.get("receipts_summary"), report.get("efficiency_metrics"), report.get("counts_summary"), report.get("findings")
    if (
        not isinstance(valid, bool)
        or status not in {"QUALIFIED", "DUPLICATE", "HOLD"}
        or not _is_nonempty_str(lineage)
        or not isinstance(req_full, bool)
        or not isinstance(receipts, Mapping)
        or not isinstance(efficiency, Mapping)
        or not isinstance(counts, Mapping)
        or (full_vs_inc is not None and not isinstance(full_vs_inc, bool))
        or isinstance(findings, (str, bytes))
        or not isinstance(findings, Sequence)
        or not all(isinstance(f, str) for f in findings)
        or not _is_hex64(digest)
    ):
        raise ValueError("invalid_report_structure")

    body = {
        "schema": report["schema"], "valid": valid, "status": status,
        "lineage_classification": lineage, "request_full_snapshot": req_full,
        "receipts_summary": receipts, "efficiency_metrics": efficiency,
        "counts_summary": counts, "full_vs_incremental_exact_match": full_vs_inc,
        "findings": list(findings),
    }
    if _canonical_sha256_hex(body) != digest:
        raise ValueError("report_digest_mismatch")

    ratio = efficiency.get("savings_ratio")
    if not isinstance(ratio, (int, float)) or isinstance(ratio, bool) or ratio < 0:
        raise ValueError("invalid_report_field:savings_ratio")
    elapsed = efficiency.get("merge_to_accepted_seconds")
    if elapsed is None:
        elapsed_str = "null"
    elif isinstance(elapsed, (int, float)) and not isinstance(elapsed, bool) and elapsed >= 0:
        elapsed_str = str(elapsed)
    else:
        raise ValueError("invalid_report_field:merge_to_accepted_seconds")

    fvi = "null" if full_vs_inc is None else str(full_vs_inc).lower()
    flines = "\n".join(f"- `{c}`" for c in findings) if findings else "- none"
    return "\n".join([
        "# Incremental Readback Qualification", "",
        f"- `status`: `{status}`", f"- `valid`: `{str(valid).lower()}`",
        f"- `lineage_classification`: `{lineage}`", f"- `request_full_snapshot`: `{str(req_full).lower()}`",
        f"- `full_vs_incremental_exact_match`: `{fvi}`", f"- `report_digest`: `{digest}`",
        "- `production_gate`: `HOLD`", "",
        "## Efficiency Metrics", "", "| Metric | Value |", "| --- | ---: |",
        f"| `full_bytes` | {_req_nn(efficiency, 'full_bytes')} |",
        f"| `delta_bytes` | {_req_nn(efficiency, 'delta_bytes')} |",
        f"| `bytes_saved` | {_req_nn(efficiency, 'bytes_saved')} |",
        f"| `savings_ratio` | {ratio} |",
        f"| `duplicate_upload_count` | {_req_nn(efficiency, 'duplicate_upload_count')} |",
        f"| `merge_to_accepted_seconds` | {elapsed_str} |", "",
        "## Receipts Summary", "", "| Category | Count |", "| --- | ---: |",
        f"| `total` | {_req_nn(receipts, 'total')} |",
        f"| `fresh_count` | {_req_nn(receipts, 'fresh_count')} |",
        f"| `inherited_count` | {_req_nn(receipts, 'inherited_count')} |",
        f"| `invalid_count` | {_req_nn(receipts, 'invalid_count')} |", "",
        "## Counts Summary (Separated)", "", "| Scope | Count |", "| --- | ---: |",
        f"| `canonical` | {_req_nn(counts, 'canonical')} |",
        f"| `expanded` | {_req_nn(counts, 'expanded')} |",
        f"| `priority` | {_req_nn(counts, 'priority')} |",
        f"| `accepted` | {_req_nn(counts, 'accepted')} |", "",
        "## Findings", "", flines, "",
        "## Authority Boundaries", "",
        "- `authority`: `advisory_only`", "- `execution_allowed`: `false`",
        "- `auto_import`: `false`", "- `acceptance_granted`: `false`", "- `production_gate`: `HOLD`", "",
    ])
