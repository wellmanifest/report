# SPDX-License-Identifier: Apache-2.0
"""Composite read-only return-package validator (GAP-REG-VALIDATE-RETURN-008).

Combines four fail-closed, non-authoritative checks over a return bundle ZIP:
1. Bundle manifest and SHA-256 artifact verification via ``return_bundle.verify_return_bundle_zip``.
2. Scope secret/host-path leak audit and ``visibility/v1`` / ``export/v1`` validation.
3. Report conformance validation via ``conformance.validate`` (v2 / v1 / acceptance).
4. URG ``gap/v1alpha2``, ``assessment/v1alpha1`` and criterion report structural validation.

Never mutates repository state and never grants execution, import, or acceptance authority.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

try:
    from . import criterion_report
    from .conformance import validate as validate_report
    from .report_io import ContractError, decode, parse_iso_date, read_regular_file
    from .return_bundle import (
        MANIFEST_FILE,
        MAX_BUNDLE_UNCOMPRESSED_BYTES,
        MAX_BUNDLE_ZIP_BYTES,
        canonical_sha256,
        verify_return_bundle_zip,
    )
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    import criterion_report
    from conformance import validate as validate_report
    from report_io import ContractError, decode, parse_iso_date, read_regular_file
    from return_bundle import (
        MANIFEST_FILE,
        MAX_BUNDLE_UNCOMPRESSED_BYTES,
        MAX_BUNDLE_ZIP_BYTES,
        canonical_sha256,
        verify_return_bundle_zip,
    )

RETURN_PACKAGE_VALIDATION_SCHEMA = "wellmanifest.report/return-package-validation/v1"
ALLOWED_SCOPE_AUDIENCES = frozenset({"client", "contractor", "owner"})
SCOPE_VISIBILITY_SCHEMA = "wellmanifest.scope/visibility/v1"
SCOPE_EXPORT_SCHEMA = "wellmanifest.scope/export/v1"
REPORT_SCHEMAS = frozenset({
    "wellmanifest.report/manifest/v2",
    "wellmanifest.report/manifest/v1",
    "wellmanifest.report/acceptance/v1",
})
URG_GAP_SCHEMA = "wellmanifest.urg/gap/v1alpha2"
URG_ASSESSMENT_SCHEMA = "wellmanifest.urg/assessment/v1alpha1"
URG_TEXT_GAP_MARKDOWN_SCHEMA = "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1"
URG_EXT_INDEX_MARKDOWN_SCHEMA = "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1"
URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA = "wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1"
URG_GAP_PRIORITY_MARKDOWN_SCHEMA = "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1"
URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA = "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1"
URG_MARKDOWN_RECEIPT_SCHEMAS = frozenset({URG_TEXT_GAP_MARKDOWN_SCHEMA, URG_EXT_INDEX_MARKDOWN_SCHEMA, URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA, URG_GAP_PRIORITY_MARKDOWN_SCHEMA, URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA})
URG_MARKDOWN_ALLOWED_STATUSES = frozenset({"PASS", "HOLD", "UNKNOWN", "QUALIFIED"})
URG_STATES = frozenset({"unknown", "access_denied", "partial", "resolved", "contradicted"})
URG_IGNORED_REASONS = frozenset({
    "source_not_accepted", "scope_mismatch", "target_mismatch", "property_mismatch",
    "unit_mismatch", "frame_mismatch", "conditions_mismatch", "axes_mismatch",
    "outside_time", "outside_region",
})

_SCOPE_FIELD_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SCOPE_GRANT_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{4,128}$")
_URG_GAP_ID_RE = re.compile(r"^urn:uritime:gap:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_URG_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_URG_SCOPE_RE = re.compile(
    r"^scope://(?![a-z0-9.-]*\.\.)[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?"
    r"(?:/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){2,4}$"
)
_URG_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_URG_DECIMAL_RE = re.compile(r"^(?!-0$)-?(?:0|[1-9][0-9]{0,30})(?:\.[0-9]{0,30}[1-9])?$")
_URG_INSTANT_BODY = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{0,5}[1-9])?Z"
_URG_INSTANT_RE = re.compile(rf"^urt:v1:instant:{_URG_INSTANT_BODY}$")
_URG_TIME_RE = re.compile(
    rf"^(?:urt:v1:instant:{_URG_INSTANT_BODY}|urt:v1:interval:{_URG_INSTANT_BODY}/{_URG_INSTANT_BODY})$"
)
_URG_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[!#-;=?-\[\]_a-z~]+$")
_URG_GAP_FIELDS = frozenset({
    "schema", "id", "revision", "previous", "scope", "target", "property", "unit",
    "frame", "phenomenon", "region", "conditions", "recognized_at", "recorded_at",
    "hypothesis", "expected_evidence",
})
_URG_ASSESSMENT_FIELDS = frozenset({
    "schema", "gap", "gap_digest", "as_of", "state", "value", "evidence", "denied", "ignored",
})
_SCOPE_VISIBILITY_FIELDS = frozenset({"schema", "scope", "fields"})
_SCOPE_EXPORT_FIELDS = frozenset({"schema", "scope", "audience", "grant_id", "data"})

# Constructed without raw credential or absolute host-path literals.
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


def _is_urg_text(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= 2000 and bool(re.search(r"\S", value))


def _is_urg_uri(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= 2048 and bool(_URG_URI_RE.fullmatch(value))


def _is_urg_value(value: Any) -> bool:
    if not isinstance(value, Mapping) or set(value) != {"type", "value"}:
        return False
    kind, inner = value["type"], value["value"]
    if kind == "decimal":
        return isinstance(inner, str) and bool(_URG_DECIMAL_RE.fullmatch(inner))
    if kind == "text":
        return _is_urg_text(inner)
    if kind == "boolean":
        return type(inner) is bool
    return False


def _validate_scope_visibility(
    payload: Mapping[str, Any], *, expected_scope: str, expected_audience: str
) -> list[str]:
    findings: list[str] = []
    if expected_audience != "owner":
        findings.append("private_visibility_profile_leaked")
    if set(payload) != _SCOPE_VISIBILITY_FIELDS:
        findings.append("invalid_scope_visibility")
        return findings
    if payload.get("scope") != expected_scope:
        findings.append("scope_artifact_scope_mismatch")
    fields = payload.get("fields")
    if not isinstance(fields, Mapping) or not fields:
        findings.append("invalid_scope_visibility")
        return findings
    for key, audiences in fields.items():
        if not isinstance(key, str) or not _SCOPE_FIELD_KEY_RE.fullmatch(key):
            findings.append("invalid_scope_visibility")
            break
        if (
            not isinstance(audiences, list)
            or len(audiences) != len(set(audiences))
            or not all(isinstance(item, str) and item in ALLOWED_SCOPE_AUDIENCES for item in audiences)
        ):
            findings.append("invalid_scope_visibility")
            break
    return findings


def _validate_scope_export(
    payload: Mapping[str, Any], *, expected_scope: str, expected_audience: str
) -> list[str]:
    findings: list[str] = []
    if set(payload) != _SCOPE_EXPORT_FIELDS:
        return ["invalid_scope_export"]
    audience = payload.get("audience")
    if not isinstance(audience, str) or audience not in ALLOWED_SCOPE_AUDIENCES:
        findings.append("invalid_scope_export")
    elif audience != expected_audience:
        findings.append("scope_export_audience_mismatch")
    if payload.get("scope") != expected_scope:
        findings.append("scope_artifact_scope_mismatch")
    grant_id = payload.get("grant_id")
    if not isinstance(grant_id, str) or not _SCOPE_GRANT_ID_RE.fullmatch(grant_id):
        findings.append("invalid_scope_export")
    if not isinstance(payload.get("data"), Mapping):
        findings.append("invalid_scope_export")
    return findings


def _validate_urg_gap(payload: Mapping[str, Any], *, expected_scope: str) -> list[str]:
    findings: list[str] = []
    if set(payload) != _URG_GAP_FIELDS:
        return ["urg_gap_invalid"]
    if not isinstance(payload["id"], str) or not _URG_GAP_ID_RE.fullmatch(payload["id"]):
        findings.append("urg_gap_invalid")
    rev = payload["revision"]
    prev = payload["previous"]
    if type(rev) is not int or not (1 <= rev <= 9007199254740991):
        findings.append("urg_gap_invalid")
    elif rev == 1 and prev is not None:
        findings.append("urg_gap_invalid")
    elif rev > 1 and (not isinstance(prev, str) or not _URG_SHA256_RE.fullmatch(prev)):
        findings.append("urg_gap_invalid")

    scope = payload["scope"]
    if not isinstance(scope, str) or not _URG_SCOPE_RE.fullmatch(scope):
        findings.append("urg_gap_invalid")
    elif scope != expected_scope:
        findings.append("urg_scope_mismatch")

    if not _is_urg_uri(payload["target"]):
        findings.append("urg_gap_invalid")
    if not isinstance(payload["property"], str) or not _URG_KEY_RE.fullmatch(payload["property"]):
        findings.append("urg_gap_invalid")
    if not (
        _is_urg_text(payload["unit"])
        and _is_urg_text(payload["frame"])
        and _is_urg_text(payload["expected_evidence"])
    ):
        findings.append("urg_gap_invalid")
    if not isinstance(payload["phenomenon"], str) or not _URG_TIME_RE.fullmatch(payload["phenomenon"]):
        findings.append("urg_gap_invalid")
    for ts_key in ("recognized_at", "recorded_at"):
        if not isinstance(payload[ts_key], str) or not _URG_INSTANT_RE.fullmatch(payload[ts_key]):
            findings.append("urg_gap_invalid")

    region = payload["region"]
    if region is not None:
        if not isinstance(region, Mapping) or not region:
            findings.append("urg_gap_invalid")
        else:
            for key, bounds in region.items():
                if (
                    not isinstance(key, str)
                    or not _URG_KEY_RE.fullmatch(key)
                    or not isinstance(bounds, list)
                    or len(bounds) != 2
                    or not all(isinstance(b, str) and bool(_URG_DECIMAL_RE.fullmatch(b)) for b in bounds)
                ):
                    findings.append("urg_gap_invalid")
                    break

    conditions = payload["conditions"]
    if not isinstance(conditions, Mapping):
        findings.append("urg_gap_invalid")
    else:
        for key, val in conditions.items():
            if not isinstance(key, str) or not _URG_KEY_RE.fullmatch(key) or not _is_urg_value(val):
                findings.append("urg_gap_invalid")
                break

    hypothesis = payload["hypothesis"]
    if hypothesis is not None:
        if (
            not isinstance(hypothesis, Mapping)
            or set(hypothesis) != {"value", "basis"}
            or not _is_urg_value(hypothesis["value"])
            or not _is_urg_text(hypothesis["basis"])
        ):
            findings.append("urg_gap_invalid")
    return sorted(set(findings))


def _validate_urg_assessment(payload: Mapping[str, Any]) -> list[str]:
    if set(payload) != _URG_ASSESSMENT_FIELDS:
        return ["urg_assessment_invalid"]
    if not isinstance(payload["gap"], str) or not _URG_GAP_ID_RE.fullmatch(payload["gap"]):
        return ["urg_assessment_invalid"]
    if not isinstance(payload["gap_digest"], str) or not _URG_SHA256_RE.fullmatch(payload["gap_digest"]):
        return ["urg_assessment_invalid"]
    if not isinstance(payload["as_of"], str) or not _URG_INSTANT_RE.fullmatch(payload["as_of"]):
        return ["urg_assessment_invalid"]
    if not isinstance(payload["state"], str) or payload["state"] not in URG_STATES:
        return ["urg_assessment_invalid"]
    if payload["value"] is not None and not _is_urg_value(payload["value"]):
        return ["urg_assessment_invalid"]
    for list_key in ("evidence", "denied"):
        items = payload[list_key]
        if (
            not isinstance(items, list)
            or not all(_is_urg_uri(item) for item in items)
            or len(items) != len(set(items))
        ):
            return ["urg_assessment_invalid"]
    ignored = payload["ignored"]
    if not isinstance(ignored, list):
        return ["urg_assessment_invalid"]
    for entry in ignored:
        if (
            not isinstance(entry, Mapping)
            or set(entry) != {"id", "reason"}
            or not _is_urg_uri(entry["id"])
            or not isinstance(entry["reason"], str)
            or entry["reason"] not in URG_IGNORED_REASONS
        ):
            return ["urg_assessment_invalid"]
    return []


def _validate_urg_markdown_receipt(payload: Mapping[str, Any]) -> list[str]:
    schema, status = payload.get("schema"), payload.get("status")
    if status == "FAIL" and schema in URG_MARKDOWN_RECEIPT_SCHEMAS and payload.get("valid") is True:
        return ["urg_markdown_receipt_failed"]
    is_rb = schema == URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA
    rep = payload.get("readback_digest" if is_rb else "report_digest")
    md_sha = payload.get("markdown_digest")
    auth_bad = (
        (payload.get("authority") is not False or payload.get("execution_allowed") is not False)
        if is_rb else (payload.get("authority") != "advisory_only" or payload.get("grants_execution_authority") is not False
                      or ("execution_allowed" in payload and payload["execution_allowed"] is not False)))
    if (schema not in URG_MARKDOWN_RECEIPT_SCHEMAS or payload.get("valid") is not True
            or not isinstance(status, str) or status not in URG_MARKDOWN_ALLOWED_STATUSES
            or not isinstance(rep, str) or not _URG_SHA256_RE.fullmatch(rep)
            or not isinstance(md_sha, str) or not _URG_SHA256_RE.fullmatch(md_sha)
            or auth_bad or payload.get("production_gate") != "HOLD"
            or any(payload.get(k) is not False for k in ("auto_import", "acceptance_granted"))
            or ("bytes" in payload and (type(payload["bytes"]) is not int or payload["bytes"] < 0))
            or ("deterministic" in payload and payload["deterministic"] is not True)):
        return ["urg_markdown_receipt_invalid"]
    if schema in (URG_TEXT_GAP_MARKDOWN_SCHEMA, URG_GAP_PRIORITY_MARKDOWN_SCHEMA):
        pk = "promotes_criteria" if schema == URG_TEXT_GAP_MARKDOWN_SCHEMA else "criteria_promoted"
        if (payload.get("blanket_import_allowed") is not False or type(payload.get(pk)) is not int
                or payload.get(pk) != 0 or (schema == URG_TEXT_GAP_MARKDOWN_SCHEMA and payload.get("auto_reopen_done_cards") is not False)):
            return ["urg_markdown_receipt_invalid"]
    if schema in (URG_EXT_INDEX_MARKDOWN_SCHEMA, URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA) and (
            payload.get("task_level_promotion_allowed") is not False
            or (schema == URG_EXT_INDEX_MARKDOWN_SCHEMA and payload.get("self_authenticating_accepted") is not False)):
        return ["urg_markdown_receipt_invalid"]
    if "markdown" in payload:
        md = payload["markdown"]
        if not isinstance(md, str):
            return ["urg_markdown_receipt_invalid"]
        if "sha256:" + hashlib.sha256(md.encode("utf-8")).hexdigest() != md_sha:
            return ["urg_markdown_digest_mismatch"]
    return []


def _build_result(*, status: str, bundle_id: str | None, scope: str, audience: str, checks: dict[str, Any], findings: list[str]) -> dict[str, Any]:
    summary = {
        "status": status, "bundle_id": bundle_id, "scope": scope, "audience": audience,
        "checks": checks, "findings": findings,
    }
    return {
        "schema": RETURN_PACKAGE_VALIDATION_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        **summary,
        "validation_digest": canonical_sha256(summary),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _scan_text_hygiene(text: str) -> list[str]:
    found: list[str] = []
    if any(pat.search(text) for pat in _SECRET_PATTERNS):
        found.append("secret_leak_detected")
    if _HOST_PATH_RE.search(text):
        found.append("host_path_leak_detected")
    return found


def validate_return_package(
    zip_path: str | Path,
    *,
    expected_scope: str,
    expected_audience: str,
    require_complete_coverage: bool = True,
    max_zip_bytes: int = MAX_BUNDLE_ZIP_BYTES,
    max_uncompressed_bytes: int = MAX_BUNDLE_UNCOMPRESSED_BYTES,
    today: date | str | None = None,
) -> dict[str, Any]:
    """Validate a return bundle ZIP across manifest, Scope, Report v2, and supported URG artifacts."""
    parsed_today: date | None
    if today is None:
        parsed_today = None
    elif isinstance(today, date):
        parsed_today = today
    elif isinstance(today, str):
        parsed_today = parse_iso_date(today)
        if parsed_today is None:
            raise ValueError("today must be a valid YYYY-MM-DD ISO date")
    else:
        raise TypeError("today must be a date, ISO date string, or None")

    if not isinstance(expected_audience, str) or expected_audience not in ALLOWED_SCOPE_AUDIENCES:
        not_run = {"status": "NOT_RUN", "findings": []}
        return _build_result(
            status="FAIL", bundle_id=None, scope=str(expected_scope), audience=str(expected_audience),
            checks={"bundle_manifest": not_run, "scope_secret_visibility": not_run, "report_v2": not_run, "urg_v1alpha2": not_run},
            findings=["invalid_expected_audience"],
        )

    bundle_result = verify_return_bundle_zip(
        zip_path, expected_scope=expected_scope, expected_audience=expected_audience,
        require_complete_coverage=require_complete_coverage,
        max_zip_bytes=max_zip_bytes, max_uncompressed_bytes=max_uncompressed_bytes,
    )
    bundle_check = {"status": bundle_result["status"], "findings": list(bundle_result["findings"])}
    if bundle_result["status"] == "FAIL":
        not_run = {"status": "NOT_RUN", "findings": []}
        return _build_result(
            status="FAIL", bundle_id=bundle_result["bundle_id"], scope=expected_scope, audience=expected_audience,
            checks={"bundle_manifest": bundle_check, "scope_secret_visibility": not_run, "report_v2": not_run, "urg_v1alpha2": not_run},
            findings=sorted(set(bundle_result["findings"])),
        )

    scope_findings: list[str] = []
    report_findings: list[str] = []
    report_artifacts: list[dict[str, Any]] = []
    urg_findings: list[str] = []
    urg_artifacts: list[dict[str, Any]] = []
    extracted_bytes = 0

    raw_bytes = read_regular_file(zip_path, max_bytes=max_zip_bytes)
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        manifest = decode(zf.read(MANIFEST_FILE))
        if expected_audience != "owner" and manifest.get("redaction_applied") is not True:
            scope_findings.append("unredacted_non_owner_bundle")

        artifact_paths = sorted(entry["path"] for entry in manifest["artifacts"])
        for rel_path in artifact_paths:
            data = zf.read(rel_path)
            extracted_bytes += len(data)
            if extracted_bytes > max_uncompressed_bytes:
                scope_findings.append("zip_uncompressed_budget_exceeded")
                break
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            if text is not None:
                scope_findings.extend(_scan_text_hygiene(text))

            if not rel_path.endswith(".json"):
                continue
            try:
                payload = decode(data)
            except ContractError:
                scope_findings.append("invalid_json_artifact")
                continue
            if not isinstance(payload, Mapping):
                continue

            schema = payload.get("schema")
            if schema == SCOPE_VISIBILITY_SCHEMA:
                scope_findings.extend(
                    _validate_scope_visibility(
                        payload, expected_scope=expected_scope, expected_audience=expected_audience
                    )
                )
            elif schema == SCOPE_EXPORT_SCHEMA:
                scope_findings.extend(
                    _validate_scope_export(
                        payload, expected_scope=expected_scope, expected_audience=expected_audience
                    )
                )
            elif isinstance(schema, str) and schema in REPORT_SCHEMAS:
                issues = validate_report(dict(payload), today=parsed_today)
                codes = sorted({item["code"] for item in issues})
                report_artifacts.append({"path": rel_path, "schema": schema, "codes": codes})
                if codes:
                    report_findings.append("report_v2_conformance_failed")
            elif isinstance(schema, str) and schema.startswith("wellmanifest.urg/"):
                if schema == URG_GAP_SCHEMA:
                    codes = _validate_urg_gap(payload, expected_scope=expected_scope)
                elif schema == URG_ASSESSMENT_SCHEMA:
                    codes = _validate_urg_assessment(payload)
                elif schema in criterion_report.SCHEMAS:
                    codes = criterion_report.validate_criterion_report(payload)
                elif schema in URG_MARKDOWN_RECEIPT_SCHEMAS:
                    codes = _validate_urg_markdown_receipt(payload)
                else:
                    codes = ["urg_unsupported_schema"]
                artifact = {"path": rel_path, "schema": schema, "codes": codes}
                if (schema in criterion_report.SCHEMAS or schema in URG_MARKDOWN_RECEIPT_SCHEMAS) and not codes:
                    artifact["source_status"] = payload["status"]
                urg_artifacts.append(artifact)
                urg_findings.extend(codes)

    scope_unique = sorted(set(scope_findings))
    report_unique = sorted(set(report_findings))
    urg_unique = sorted(set(urg_findings))

    checks = {
        "bundle_manifest": bundle_check,
        "scope_secret_visibility": {"status": "FAIL" if scope_unique else "PASS", "findings": scope_unique},
        "report_v2": {
            "status": "NOT_PRESENT" if not report_artifacts else ("FAIL" if report_unique else "PASS"),
            "artifact_count": len(report_artifacts), "artifacts": report_artifacts, "findings": report_unique,
        },
        "urg_v1alpha2": {
            "status": "NOT_PRESENT" if not urg_artifacts else ("FAIL" if urg_unique else "PASS"),
            "artifact_count": len(urg_artifacts), "artifacts": urg_artifacts, "findings": urg_unique,
        },
    }
    all_findings = sorted(set([*bundle_result["findings"], *scope_unique, *report_unique, *urg_unique]))
    hard = [item for item in all_findings if item != "incomplete_coverage"]
    status = "FAIL" if hard else ("UNKNOWN" if all_findings else "PASS")
    return _build_result(
        status=status, bundle_id=bundle_result["bundle_id"], scope=expected_scope,
        audience=expected_audience, checks=checks, findings=all_findings,
    )
