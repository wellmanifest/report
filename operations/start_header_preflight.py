# SPDX-License-Identifier: Apache-2.0
"""Atlas r6.65 read-only START.md header and base-lineage consistency preflight.

Verifies ``START.md`` titles, revision timestamps, and base tokens against
``DELTA-MANIFEST.json`` before readback processing. Refuses missing or wrong
bases, catches historical header typos (e.g. r6.64 ``161415Z`` vs
``20261229-165608Z``), classifies duplicate archive SHAs and separate lineages,
and enforces fail-closed secret/host-path/Luhn-PAN scanning. Always emits
``production_gate = "HOLD"`` with zero execution or import authority.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .incremental_readback import (
        _add_finding,
        _canonical_sha256_hex,
        _is_hex64,
        _is_nonempty_str,
        _scan_payload,
    )
except ImportError:  # pragma: no cover - direct operations sys.path import
    from incremental_readback import (
        _add_finding,
        _canonical_sha256_hex,
        _is_hex64,
        _is_nonempty_str,
        _scan_payload,
    )

START_HEADER_PREFLIGHT_SCHEMA = "wellmanifest.report/start-header-preflight/v1"
_COMPACT_REV_RE = re.compile(r"^[0-9]{8}-([0-9]{6}Z)$")


def _expected_base_tokens(base_release: str, base_revision: str) -> set[str]:
    tokens = {f"{base_release}-{base_revision}"}
    match = _COMPACT_REV_RE.fullmatch(base_revision)
    if match:
        tokens.add(f"{base_release}-{match.group(1)}")
    return tokens


def validate_start_header_consistency(
    *,
    manifest: Mapping[str, Any],
    start_text: str,
    acknowledged_archives: Sequence[Mapping[str, Any]] = (),
    expected_base_release: str | None = None,
    expected_base_revision: str | None = None,
    archive_sha256: str | None = None,
) -> dict[str, Any]:
    """Preflight START.md header and base lineage against DELTA-MANIFEST (Atlas r6.65)."""
    findings: list[str] = []
    _scan_payload(
        {
            "manifest": manifest,
            "start_text": start_text,
            "acknowledged_archives": list(acknowledged_archives)
            if isinstance(acknowledged_archives, Sequence)
            and not isinstance(acknowledged_archives, (str, bytes))
            else acknowledged_archives,
            "expected_base_release": expected_base_release,
            "expected_base_revision": expected_base_revision,
            "archive_sha256": archive_sha256,
        },
        findings,
    )

    refuse_missing_base = False
    lineage_classification = "FRESH_RELEASE"
    target_release = ""
    revision_ts = ""
    base_release = ""
    base_rev = ""
    full_target_sha = ""
    expected_start_header = ""
    observed_start_header = ""

    if not isinstance(manifest, Mapping):
        _add_finding(findings, "invalid_manifest_metadata")
        _add_finding(findings, "missing_base_metadata")
        refuse_missing_base = True
    else:
        raw_target = manifest.get("target_release")
        raw_rev = manifest.get("revision_timestamp_utc")
        raw_full_sha = manifest.get("full_target_sha256")
        if (
            not _is_nonempty_str(raw_target)
            or not _is_nonempty_str(raw_rev)
            or not _is_hex64(raw_full_sha)
        ):
            _add_finding(findings, "invalid_manifest_metadata")
        else:
            target_release = raw_target.strip()
            revision_ts = raw_rev.strip()
            full_target_sha = raw_full_sha
            expected_start_header = f"# {target_release} {revision_ts}"

        raw_base_rel = manifest.get("base_release")
        raw_base_rev = manifest.get("base_revision_timestamp_utc")
        raw_base_sha = manifest.get("base_sha256")
        raw_base_inv = manifest.get("base_tree_inventory_sha256")
        has_base_sha = _is_hex64(raw_base_sha) or _is_hex64(raw_base_inv)
        if (
            not _is_nonempty_str(raw_base_rel)
            or not _is_nonempty_str(raw_base_rev)
            or not has_base_sha
        ):
            _add_finding(findings, "missing_base_metadata")
            refuse_missing_base = True
        else:
            base_release = raw_base_rel.strip()
            base_rev = raw_base_rev.strip()

        if expected_base_release is not None and base_release != expected_base_release:
            _add_finding(findings, "wrong_or_missing_base")
            refuse_missing_base = True
        if expected_base_revision is not None and base_rev != expected_base_revision:
            _add_finding(findings, "wrong_or_missing_base")
            refuse_missing_base = True

    if not _is_nonempty_str(start_text):
        _add_finding(findings, "start_title_revision_mismatch")
        if base_release and base_rev:
            _add_finding(findings, "start_base_header_mismatch")
    else:
        for line in start_text.splitlines():
            stripped = line.strip()
            if stripped:
                observed_start_header = stripped
                break
        if expected_start_header and observed_start_header != expected_start_header:
            _add_finding(findings, "start_title_revision_mismatch")
        if base_release and base_rev:
            expected_tokens = _expected_base_tokens(base_release, base_rev)
            found_tokens = re.findall(
                re.escape(base_release) + r"-[0-9]{6,8}(?:-[0-9]{6})?Z",
                start_text,
            )
            if not found_tokens or not any(tok in expected_tokens for tok in found_tokens):
                _add_finding(findings, "start_base_header_mismatch")
            elif any(tok not in expected_tokens for tok in found_tokens):
                _add_finding(findings, "start_base_header_mismatch")

    if archive_sha256 is not None and not _is_hex64(archive_sha256):
        _add_finding(findings, "invalid_manifest_metadata")

    if isinstance(acknowledged_archives, (str, bytes)) or not isinstance(
        acknowledged_archives, Sequence
    ):
        _add_finding(findings, "invalid_acknowledged_archives")
    else:
        for pkg in acknowledged_archives:
            if not isinstance(pkg, Mapping):
                _add_finding(findings, "invalid_acknowledged_archives")
                continue
            arch_match = (
                archive_sha256 is not None
                and _is_hex64(archive_sha256)
                and pkg.get("archive_sha256") == archive_sha256
            )
            target_sha_match = (
                bool(full_target_sha)
                and pkg.get("full_target_sha256") == full_target_sha
            )
            if arch_match or target_sha_match:
                lineage_classification = "DUPLICATE_ARCHIVE"
                _add_finding(findings, "duplicate_archive_sha")
                break
            if (
                bool(target_release)
                and pkg.get("target_release") == target_release
                and pkg.get("revision_timestamp_utc") != revision_ts
                and lineage_classification == "FRESH_RELEASE"
            ):
                lineage_classification = "SEPARATE_LINEAGE_DO_NOT_STACK"
                _add_finding(findings, "independent_delta_lineage_cannot_stack")

    non_dup_findings = [f for f in findings if f != "duplicate_archive_sha"]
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
        "schema": START_HEADER_PREFLIGHT_SCHEMA,
        "valid": valid,
        "status": status,
        "target_release": target_release,
        "revision_timestamp_utc": revision_ts,
        "base_release": base_release,
        "base_revision_timestamp_utc": base_rev,
        "expected_start_header": expected_start_header,
        "observed_start_header": observed_start_header,
        "lineage_classification": lineage_classification,
        "refuse_missing_base": refuse_missing_base,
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


def render_start_header_preflight_markdown(report: Mapping[str, Any]) -> str:
    """Render a START header preflight report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != START_HEADER_PREFLIGHT_SCHEMA:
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

    valid = report.get("valid")
    status = report.get("status")
    refuse_missing_base = report.get("refuse_missing_base")
    findings = report.get("findings")
    digest = report.get("report_digest")
    if (
        not isinstance(valid, bool)
        or status not in {"QUALIFIED", "DUPLICATE", "HOLD"}
        or not isinstance(refuse_missing_base, bool)
        or isinstance(findings, (str, bytes))
        or not isinstance(findings, Sequence)
        or not all(isinstance(item, str) for item in findings)
        or not _is_hex64(digest)
    ):
        raise ValueError("invalid_report_structure")

    body = {
        "schema": START_HEADER_PREFLIGHT_SCHEMA,
        "valid": valid,
        "status": status,
        "target_release": report.get("target_release"),
        "revision_timestamp_utc": report.get("revision_timestamp_utc"),
        "base_release": report.get("base_release"),
        "base_revision_timestamp_utc": report.get("base_revision_timestamp_utc"),
        "expected_start_header": report.get("expected_start_header"),
        "observed_start_header": report.get("observed_start_header"),
        "lineage_classification": report.get("lineage_classification"),
        "refuse_missing_base": refuse_missing_base,
        "findings": list(findings),
    }
    if _canonical_sha256_hex(body) != digest:
        raise ValueError("report_digest_mismatch")

    flines = "\n".join(f"- `{_md_cell(code)}`" for code in findings) if findings else "_none_"
    return "\n".join([
        "# START Header Consistency Preflight", "",
        f"- `status`: `{_md_cell(status)}` | `valid`: `{_md_cell(valid)}`",
        f"- `lineage_classification`: `{_md_cell(body['lineage_classification'])}` | `refuse_missing_base`: `{_md_cell(refuse_missing_base)}`",
        f"- `report_digest`: `{digest}`",
        "- `production_gate`: `HOLD`", "",
        "## Release & Base Lineage", "",
        "| Field | Value |", "| --- | --- |",
        f"| `target_release` | `{_md_cell(body['target_release'])}` |",
        f"| `revision_timestamp_utc` | `{_md_cell(body['revision_timestamp_utc'])}` |",
        f"| `base_release` | `{_md_cell(body['base_release'])}` |",
        f"| `base_revision_timestamp_utc` | `{_md_cell(body['base_revision_timestamp_utc'])}` |",
        f"| `expected_start_header` | `{_md_cell(body['expected_start_header'])}` |",
        f"| `observed_start_header` | `{_md_cell(body['observed_start_header'])}` |", "",
        "## Findings", "", flines, "",
        "## Authority Boundaries", "",
        "- `authority`: `advisory_only`", "- `execution_allowed`: `false`",
        "- `auto_import`: `false`", "- `acceptance_granted`: `false`",
        "- `production_gate`: `HOLD`", "",
    ])
