# SPDX-License-Identifier: Apache-2.0
"""Symlink-safe return bundle manifest builder and ZIP coverage verifier.

Reuses ``operations.report_io`` for bounded, symlink-safe reads and strict JSON
decoding without modifying manifest v1/v2 schemas or granting authority.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from .report_io import (
        MAX_BYTES,
        ContractError,
        decode,
        parse_iso_date,
        read_regular_file,
        safe_path,
    )
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from report_io import (
        MAX_BYTES,
        ContractError,
        decode,
        parse_iso_date,
        read_regular_file,
        safe_path,
    )

BUNDLE_MANIFEST_SCHEMA = "wellmanifest.report/return-bundle/v1"
BUNDLE_VERIFICATION_SCHEMA = "wellmanifest.report/return-bundle-verification/v1"
ALLOWED_PUBLICATION_STATES = frozenset({"draft", "review_only", "hold"})
ALLOWED_COVERAGE_STATES = frozenset({"complete", "partial", "unknown"})
MANIFEST_FILE = "manifest.json"
MAX_BUNDLE_ZIP_BYTES = 32 * 1024 * 1024
MAX_BUNDLE_UNCOMPRESSED_BYTES = 64 * 1024 * 1024

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_REV_RE = re.compile(r"^[0-9a-f]{40}$")
_SCOPE_RE = re.compile(r"^scope://[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,180}$")
_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,120}$")
_MANIFEST_FIELDS = frozenset({
    "schema", "bundle_id", "scope", "audience", "created", "source_revision",
    "publication_state", "redaction_applied", "coverage", "artifacts", "limitations",
    "authority", "execution_allowed", "auto_import", "acceptance_granted",
    "production_gate", "manifest_digest",
})
_COVERAGE_FIELDS = frozenset({"state", "unit", "expected", "observed", "unknown"})
_ARTIFACT_FIELDS = frozenset({"path", "sha256", "bytes"})


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def canonical_sha256(value: Any) -> str:
    """Return the lowercase 64-hex SHA-256 digest of canonical JSON."""
    try:
        raw = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ContractError(f"value is not canonical JSON: {exc}") from exc
    return hashlib.sha256(raw).hexdigest()


def _validate_coverage(coverage: Any) -> dict[str, Any]:
    if not isinstance(coverage, Mapping) or set(coverage) != _COVERAGE_FIELDS:
        raise ContractError("coverage must contain exact required fields")
    state, unit = coverage["state"], coverage["unit"]
    expected, observed, unknown = coverage["expected"], coverage["observed"], coverage["unknown"]
    if not isinstance(state, str) or state not in ALLOWED_COVERAGE_STATES:
        raise ContractError("invalid coverage state")
    if not isinstance(unit, str) or not unit.strip():
        raise ContractError("coverage unit must be a non-empty string")
    if not all(_is_nonneg_int(v) for v in (expected, observed, unknown)):
        raise ContractError("coverage counts must be non-negative integers")
    if observed + unknown > expected:
        raise ContractError("observed + unknown cannot exceed expected")
    if state == "complete" and (expected == 0 or observed != expected or unknown > 0):
        raise ContractError("complete coverage requires expected > 0, observed == expected, unknown == 0")
    if state == "unknown" and observed > 0:
        raise ContractError("unknown coverage cannot claim observed > 0")
    return {
        "state": state,
        "unit": unit.strip(),
        "expected": expected,
        "observed": observed,
        "unknown": unknown,
    }


def _validate_artifacts(artifacts: Any) -> list[dict[str, Any]]:
    if not isinstance(artifacts, Sequence) or isinstance(artifacts, (str, bytes)) or not artifacts:
        raise ContractError("artifacts must be a non-empty sequence")
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for entry in artifacts:
        if not isinstance(entry, Mapping) or set(entry) != _ARTIFACT_FIELDS:
            raise ContractError("artifact entry must contain exact fields: path, sha256, bytes")
        path, digest_val, size = entry["path"], entry["sha256"], entry["bytes"]
        if not safe_path(path) or path == MANIFEST_FILE or path in seen:
            raise ContractError(f"invalid or duplicate artifact path: {path!r}")
        if not isinstance(digest_val, str) or not _DIGEST_RE.fullmatch(digest_val):
            raise ContractError(f"invalid artifact sha256 for {path!r}")
        if not _is_nonneg_int(size) or size > MAX_BYTES:
            raise ContractError(f"invalid artifact byte size for {path!r}")
        seen.add(path)
        normalized.append({"path": path, "sha256": digest_val, "bytes": size})
    normalized.sort(key=lambda item: item["path"])
    return normalized


def build_return_bundle_manifest(
    *,
    bundle_id: str,
    scope: str,
    audience: str,
    created: str,
    coverage: Mapping[str, Any],
    publication_state: str = "review_only",
    artifacts: Sequence[Mapping[str, Any]],
    limitations: Sequence[str] = (),
    source_revision: str | None = None,
    redaction_applied: bool = False,
) -> dict[str, Any]:
    """Build a closed, non-authoritative return bundle manifest with canonical digest."""
    if not isinstance(bundle_id, str) or not _ID_RE.fullmatch(bundle_id):
        raise ContractError("invalid bundle_id")
    if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
        raise ContractError("invalid scope URI")
    if not isinstance(audience, str) or not _ID_RE.fullmatch(audience):
        raise ContractError("invalid audience")
    if parse_iso_date(created) is None:
        raise ContractError("created must be a valid YYYY-MM-DD ISO date")
    if source_revision is not None and (
        not isinstance(source_revision, str) or not _REV_RE.fullmatch(source_revision)
    ):
        raise ContractError("source_revision must be a 40-hex commit SHA or None")
    if not isinstance(publication_state, str) or publication_state not in ALLOWED_PUBLICATION_STATES:
        raise ContractError("invalid publication_state")
    if type(redaction_applied) is not bool:
        raise ContractError("redaction_applied must be a bool")
    if (
        not isinstance(limitations, Sequence)
        or isinstance(limitations, (str, bytes))
        or not all(isinstance(item, str) and bool(item.strip()) for item in limitations)
    ):
        raise ContractError("limitations must be a sequence of non-empty strings")

    body: dict[str, Any] = {
        "schema": BUNDLE_MANIFEST_SCHEMA,
        "bundle_id": bundle_id,
        "scope": scope,
        "audience": audience,
        "created": created,
        "source_revision": source_revision,
        "publication_state": publication_state,
        "redaction_applied": redaction_applied,
        "coverage": _validate_coverage(coverage),
        "artifacts": _validate_artifacts(artifacts),
        "limitations": [item.strip() for item in limitations],
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
    return {**body, "manifest_digest": canonical_sha256(body)}


def write_return_bundle_zip(
    output: str | Path,
    *,
    manifest: Mapping[str, Any],
    artifact_bytes: Mapping[str, bytes],
) -> Path:
    """Write a verified return bundle ZIP exclusively (never overwrites)."""
    if not isinstance(manifest, Mapping) or set(manifest) != _MANIFEST_FIELDS:
        raise ContractError("invalid manifest structure")
    if manifest.get("schema") != BUNDLE_MANIFEST_SCHEMA:
        raise ContractError("invalid manifest schema")
    body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    if manifest.get("manifest_digest") != canonical_sha256(body):
        raise ContractError("manifest_digest mismatch")
    artifacts = _validate_artifacts(manifest["artifacts"])
    declared = {entry["path"]: entry for entry in artifacts}
    if not isinstance(artifact_bytes, Mapping) or set(artifact_bytes) != set(declared):
        raise ContractError("artifact_bytes keys must match manifest artifacts exactly")
    for path, entry in declared.items():
        data = artifact_bytes[path]
        if not isinstance(data, bytes):
            raise ContractError(f"artifact payload must be bytes: {path!r}")
        if len(data) != entry["bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ContractError(f"artifact digest or size mismatch: {path!r}")

    manifest_bytes = (
        json.dumps(dict(manifest), sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    target = Path(output)
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST_FILE, manifest_bytes)
        for path in sorted(declared):
            archive.writestr(path, artifact_bytes[path])
    return target


def _verify_result(
    *,
    status: str,
    bundle_id: str | None,
    scope: str,
    audience: str,
    coverage_state: str | None,
    publication_state: str | None,
    artifact_count: int,
    findings: list[str],
) -> dict[str, Any]:
    summary = {
        "status": status, "bundle_id": bundle_id, "scope": scope, "audience": audience,
        "coverage_state": coverage_state, "publication_state": publication_state,
        "artifact_count": artifact_count, "findings": findings,
    }
    return {
        "schema": BUNDLE_VERIFICATION_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        **summary,
        "findings": tuple(findings),
        "verification_digest": canonical_sha256(summary),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _validate_zip_budgets(max_zip_bytes: int, max_uncompressed_bytes: int) -> None:
    if type(max_zip_bytes) is not int or not (1 <= max_zip_bytes <= MAX_BUNDLE_ZIP_BYTES):
        raise ValueError(f"max_zip_bytes must be an int in 1..{MAX_BUNDLE_ZIP_BYTES}")
    if (
        type(max_uncompressed_bytes) is not int
        or not (1 <= max_uncompressed_bytes <= MAX_BUNDLE_UNCOMPRESSED_BYTES)
    ):
        raise ValueError(
            f"max_uncompressed_bytes must be an int in 1..{MAX_BUNDLE_UNCOMPRESSED_BYTES}"
        )


def _inspect_zip_manifest(
    zip_path: str | Path,
    *,
    max_zip_bytes: int = MAX_BUNDLE_ZIP_BYTES,
    max_uncompressed_bytes: int = MAX_BUNDLE_UNCOMPRESSED_BYTES,
) -> tuple[zipfile.ZipFile | None, dict[str, Any] | None, list[str], list[str]]:
    findings: list[str] = []
    try:
        raw_bytes = read_regular_file(zip_path, max_bytes=max_zip_bytes)
    except ContractError as exc:
        if "byte budget" in str(exc):
            return None, None, [], ["zip_exceeds_byte_budget"]
        return None, None, [], ["symlink_or_io_error"]
    except OSError:
        return None, None, [], ["symlink_or_io_error"]
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile:
        return None, None, [], ["corrupt_zip"]
    if zf.testzip() is not None:
        return zf, None, [], ["corrupt_zip"]

    infos = zf.infolist()
    names = [info.filename for info in infos]
    seen: set[str] = set()
    total_uncompressed = 0
    budget_exceeded = False
    for info in infos:
        name = info.filename
        if name in seen:
            findings.append("duplicate_zip_member")
        seen.add(name)
        if not safe_path(name):
            findings.append("unsafe_zip_path")
        total_uncompressed += info.file_size
        if info.file_size > MAX_BYTES or total_uncompressed > max_uncompressed_bytes:
            budget_exceeded = True
    if budget_exceeded:
        findings.append("zip_uncompressed_budget_exceeded")
        return zf, None, names, findings
    if MANIFEST_FILE not in seen:
        return zf, None, names, [*findings, "missing_manifest"]
    try:
        manifest = decode(zf.read(MANIFEST_FILE))
    except (ContractError, KeyError, RuntimeError):
        return zf, None, names, [*findings, "invalid_manifest_json"]
    if not isinstance(manifest, Mapping):
        return zf, None, names, [*findings, "invalid_manifest_json"]
    return zf, dict(manifest), names, findings


def verify_return_bundle_zip(
    zip_path: str | Path,
    *,
    expected_scope: str,
    expected_audience: str,
    require_complete_coverage: bool = True,
    max_zip_bytes: int = MAX_BUNDLE_ZIP_BYTES,
    max_uncompressed_bytes: int = MAX_BUNDLE_UNCOMPRESSED_BYTES,
) -> dict[str, Any]:
    """Verify return bundle ZIP safety, manifest digest, artifacts, and coverage."""
    if type(require_complete_coverage) is not bool:
        raise TypeError("require_complete_coverage must be a bool")
    _validate_zip_budgets(max_zip_bytes, max_uncompressed_bytes)

    zf, manifest, names, findings = _inspect_zip_manifest(
        zip_path,
        max_zip_bytes=max_zip_bytes,
        max_uncompressed_bytes=max_uncompressed_bytes,
    )
    try:
        if manifest is None:
            return _verify_result(
                status="FAIL", bundle_id=None, scope=expected_scope, audience=expected_audience,
                coverage_state=None, publication_state=None, artifact_count=0,
                findings=sorted(set(findings)),
            )

        bundle_id = manifest.get("bundle_id") if isinstance(manifest.get("bundle_id"), str) else None
        pub_state = manifest.get("publication_state") if isinstance(manifest.get("publication_state"), str) else None
        if set(manifest) != _MANIFEST_FIELDS or manifest.get("schema") != BUNDLE_MANIFEST_SCHEMA:
            findings.append("invalid_manifest_schema")
        else:
            body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
            if manifest.get("manifest_digest") != canonical_sha256(body):
                findings.append("manifest_digest_mismatch")

        if (
            manifest.get("authority") != "advisory_only"
            or manifest.get("execution_allowed") is not False
            or manifest.get("auto_import") is not False
            or manifest.get("acceptance_granted") is not False
            or manifest.get("production_gate") != "HOLD"
        ):
            findings.append("authority_violation")
        if pub_state not in ALLOWED_PUBLICATION_STATES:
            findings.append("invalid_publication_state")
        if manifest.get("scope") != expected_scope:
            findings.append("scope_mismatch")
        if manifest.get("audience") != expected_audience:
            findings.append("audience_mismatch")

        cov_state: str | None = None
        try:
            cov = _validate_coverage(manifest.get("coverage"))
            cov_state = cov["state"]
        except ContractError:
            findings.append("invalid_coverage")

        artifacts: list[dict[str, Any]] = []
        try:
            artifacts = _validate_artifacts(manifest.get("artifacts"))
        except ContractError:
            findings.append("invalid_artifacts")

        declared = {entry["path"]: entry for entry in artifacts}
        name_set = set(names)
        if name_set - ({MANIFEST_FILE} | set(declared)):
            findings.append("undeclared_zip_member")
        if zf is not None:
            extracted_bytes = 0
            for path, entry in declared.items():
                if path not in name_set:
                    findings.append("missing_artifact")
                    continue
                data = zf.read(path)
                extracted_bytes += len(data)
                if extracted_bytes > max_uncompressed_bytes:
                    findings.append("zip_uncompressed_budget_exceeded")
                    break
                if len(data) != entry["bytes"]:
                    findings.append("artifact_size_mismatch")
                if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                    findings.append("artifact_digest_mismatch")

        if require_complete_coverage and cov_state != "complete":
            findings.append("incomplete_coverage")

        unique_findings = sorted(set(findings))
        hard = [f for f in unique_findings if f != "incomplete_coverage"]
        status = "FAIL" if hard else ("UNKNOWN" if unique_findings else "PASS")
        return _verify_result(
            status=status, bundle_id=bundle_id, scope=expected_scope, audience=expected_audience,
            coverage_state=cov_state, publication_state=pub_state,
            artifact_count=len(artifacts), findings=unique_findings,
        )
    finally:
        if zf is not None:
            zf.close()
