# SPDX-License-Identifier: Apache-2.0
"""Fail-closed validator and Markdown renderer for ApiFit pre-merge compat-gate reports.

Consumes ``semcod.apifit.premerge-compat-gate/v1`` payloads, verifies canonical
SHA-256 digest, authority invariants, summary/matrix consistency, and decision
semantics, redacts sensitive payloads on hygiene hits, and renders a deterministic
read-only Markdown regression matrix without granting any authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

try:
    from .incremental_readback import _scan_payload
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from incremental_readback import _scan_payload

APIFIT_COMPAT_GATE_SCHEMA = "semcod.apifit.premerge-compat-gate/v1"
COMPAT_GATE_REPORT_SCHEMA = "wellmanifest.report/compat-gate-markdown/v1"
_ALLOWED_GATE_DECISIONS = frozenset({"pass", "block", "hold_unknown"})
_ALLOWED_ROW_DECISIONS = frozenset({"mapped", "no_fit", "unknown", "review_required"})
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PIN_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)
_SUMMARY_KEYS = (
    "total",
    "mapped",
    "no_fit",
    "unknown",
    "review_required",
    "mismatches_caught",
)


def _is_non_neg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_valid_revision(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or not _PIN_HEX_RE.fullmatch(text):
        return False
    return 7 <= len(text) <= 40 or len(text) == 64


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _md_cell(value: Any, *, redact: bool = False) -> str:
    if redact:
        return "<redacted>"
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def _empty_summary() -> dict[str, int]:
    return {key: 0 for key in _SUMMARY_KEYS}


def _validate_endpoint(
    report: Mapping[str, Any], label: str, errors: list[str]
) -> dict[str, Any] | None:
    endpoint = report.get(label)
    if not isinstance(endpoint, Mapping):
        errors.append(f"RPT-COMPAT-001: {label} must be a mapping")
        return None
    repo = endpoint.get("repository")
    rev = endpoint.get("revision")
    count = endpoint.get("contract_count")
    if repo is not None and not isinstance(repo, str):
        errors.append(f"RPT-COMPAT-001: {label}.repository must be str or None")
    if rev is not None and not isinstance(rev, str):
        errors.append(f"RPT-COMPAT-001: {label}.revision must be str or None")
    if not _is_non_neg_int(count):
        errors.append(f"RPT-COMPAT-001: {label}.contract_count must be non-negative int")
    return {"repository": repo, "revision": rev, "contract_count": count}


def _validate_matrix(
    report: Mapping[str, Any], errors: list[str]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    raw_matrix = report.get("matrix")
    if not isinstance(raw_matrix, list):
        errors.append("RPT-COMPAT-001: matrix must be a list")
        return [], _empty_summary()
    rows: list[dict[str, Any]] = []
    counts = _empty_summary()
    for idx, row in enumerate(raw_matrix):
        if not isinstance(row, Mapping):
            errors.append(f"RPT-COMPAT-001: matrix[{idx}] must be a mapping")
            continue
        contract_id = row.get("contract_id")
        decision = row.get("decision")
        diff_count = row.get("difference_count")
        unjustified = row.get("unjustified_material_count")
        auto_apply = row.get("auto_apply_allowed")
        if not isinstance(contract_id, str) or not contract_id.strip():
            errors.append(f"RPT-COMPAT-001: matrix[{idx}].contract_id must be non-empty str")
        if not isinstance(decision, str) or decision not in _ALLOWED_ROW_DECISIONS:
            errors.append(f"RPT-COMPAT-001: matrix[{idx}].decision is invalid")
        if not _is_non_neg_int(diff_count):
            errors.append(f"RPT-COMPAT-001: matrix[{idx}].difference_count must be non-negative int")
        if not _is_non_neg_int(unjustified):
            errors.append(
                f"RPT-COMPAT-001: matrix[{idx}].unjustified_material_count must be non-negative int"
            )
        if auto_apply is not False:
            errors.append(f"RPT-COMPAT-001: matrix[{idx}].auto_apply_allowed must be false")
        if isinstance(decision, str) and decision in _ALLOWED_ROW_DECISIONS:
            counts[decision] += 1
        counts["total"] += 1
        rows.append(
            {
                "contract_id": contract_id if isinstance(contract_id, str) else "",
                "decision": decision if isinstance(decision, str) else "",
                "difference_count": diff_count if _is_non_neg_int(diff_count) else None,
                "unjustified_material_count": unjustified if _is_non_neg_int(unjustified) else None,
                "reason": row.get("reason"),
            }
        )
    counts["mismatches_caught"] = counts["no_fit"] + counts["review_required"]
    rows.sort(key=lambda item: (item["contract_id"], item["decision"]))
    return rows, counts


def _validate_summary(
    report: Mapping[str, Any], recomputed: dict[str, int], errors: list[str]
) -> None:
    summary = report.get("summary")
    if not isinstance(summary, Mapping):
        errors.append("RPT-COMPAT-001: summary must be a mapping")
        return
    for key in _SUMMARY_KEYS:
        value = summary.get(key)
        if not _is_non_neg_int(value):
            errors.append(f"RPT-COMPAT-001: summary.{key} must be non-negative int")
        elif value != recomputed[key]:
            errors.append(f"RPT-COMPAT-001: summary.{key} mismatches matrix count")


def _validate_digest(report: Mapping[str, Any], errors: list[str]) -> str | None:
    raw_digest = report.get("report_digest")
    if not isinstance(raw_digest, str) or not _SHA256_RE.fullmatch(raw_digest):
        errors.append("RPT-COMPAT-001: report_digest must match sha256:<64 hex>")
        return None
    unsigned = {key: value for key, value in report.items() if key != "report_digest"}
    try:
        expected = _canonical_sha256(unsigned)
    except (TypeError, ValueError):
        errors.append("RPT-COMPAT-001: report payload is not canonical JSON")
        return None
    if raw_digest != expected:
        errors.append("RPT-COMPAT-001: report_digest does not match canonical payload")
    return raw_digest


def _validate_decision_consistency(
    gate_decision: str,
    upstream_findings: list[str],
    recomputed: dict[str, int],
    producer: dict[str, Any] | None,
    consumer: dict[str, Any] | None,
    errors: list[str],
) -> None:
    if gate_decision == "pass":
        if upstream_findings:
            errors.append("RPT-COMPAT-001: pass decision requires empty findings")
        if recomputed["total"] <= 0 or recomputed["mapped"] != recomputed["total"]:
            errors.append("RPT-COMPAT-001: pass decision requires all contracts mapped")
        if recomputed["no_fit"] or recomputed["review_required"] or recomputed["unknown"]:
            errors.append("RPT-COMPAT-001: pass decision forbids no_fit/review_required/unknown")
        for label, endpoint in (("producer", producer), ("consumer", consumer)):
            if endpoint is None:
                continue
            repo = endpoint.get("repository")
            rev = endpoint.get("revision")
            if not isinstance(repo, str) or not repo.strip():
                errors.append(f"RPT-COMPAT-001: pass decision requires {label}.repository")
            if not _is_valid_revision(rev):
                errors.append(f"RPT-COMPAT-001: pass decision requires pinned {label}.revision")
    elif gate_decision == "block":
        if upstream_findings:
            errors.append("RPT-COMPAT-001: block decision requires empty findings")
        if recomputed["mismatches_caught"] <= 0:
            errors.append("RPT-COMPAT-001: block decision requires mismatches_caught > 0")
    elif gate_decision == "hold_unknown":
        if not upstream_findings and recomputed["total"] > 0 and recomputed["unknown"] == 0:
            errors.append(
                "RPT-COMPAT-001: hold_unknown requires findings, empty matrix, or unknown rows"
            )


def _render_markdown(
    *,
    status: str,
    valid: bool,
    gate_decision: str,
    producer: dict[str, Any] | None,
    consumer: dict[str, Any] | None,
    source_digest: str | None,
    summary: dict[str, int],
    rows: list[dict[str, Any]],
    all_findings: list[str],
    redact: bool,
) -> str:
    prod_repo = _md_cell(producer.get("repository") if producer else None, redact=redact)
    prod_rev = _md_cell(producer.get("revision") if producer else None, redact=redact)
    cons_repo = _md_cell(consumer.get("repository") if consumer else None, redact=redact)
    cons_rev = _md_cell(consumer.get("revision") if consumer else None, redact=redact)
    digest_cell = _md_cell(source_digest, redact=redact)
    lines = [
        "# ApiFit Pre-Merge Compatibility Gate Report",
        "",
        f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}` | `gate_decision`: `{gate_decision}`",
        f"- `producer`: `{prod_repo}` @ `{prod_rev}`",
        f"- `consumer`: `{cons_repo}` @ `{cons_rev}`",
        (
            f"- `summary`: total={summary['total']} mapped={summary['mapped']}"
            f" no_fit={summary['no_fit']} unknown={summary['unknown']}"
            f" review_required={summary['review_required']}"
            f" mismatches_caught={summary['mismatches_caught']}"
        ),
        f"- `source_report_digest`: `{digest_cell}`",
        "",
        "## Regression Matrix",
        "",
    ]
    if rows:
        lines.extend(
            [
                "| Contract ID | Decision | Diffs | Unjustified | Reason |",
                "| --- | --- | ---: | ---: | --- |",
            ]
        )
        for row in rows:
            lines.append(
                f"| `{_md_cell(row['contract_id'], redact=redact)}`"
                f" | `{_md_cell(row['decision'], redact=redact)}`"
                f" | {_md_cell(row['difference_count'], redact=redact)}"
                f" | {_md_cell(row['unjustified_material_count'], redact=redact)}"
                f" | {_md_cell(row['reason'], redact=redact)} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    if all_findings:
        for entry in all_findings:
            lines.append(f"- `{_md_cell(entry, redact=False)}`")
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `authority`: `advisory_only`",
            "- `auto_apply_allowed`: `false`",
            "- `execution_allowed`: `false`",
            "- `auto_import`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    return "\n".join(lines) + "\n"


def render_compat_gate_report(report: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an ApiFit compat-gate report fail-closed and render read-only Markdown."""
    sec_findings: list[str] = []
    scan_target: Any = report if isinstance(report, Mapping) else {"payload": report}
    _scan_payload(scan_target, sec_findings)
    unique_sec = sorted(set(sec_findings))
    has_hygiene = any(code in _HYGIENE_CODES for code in unique_sec)

    validation_findings: list[str] = [
        f"RPT-HYGIENE-001: Hygiene finding: {code}" for code in unique_sec
    ]
    producer: dict[str, Any] | None = None
    consumer: dict[str, Any] | None = None
    rows: list[dict[str, Any]] = []
    recomputed = _empty_summary()
    upstream_findings: list[str] = []
    source_digest: str | None = None
    raw_gate_decision: str | None = None

    if not isinstance(report, Mapping):
        validation_findings.append("RPT-COMPAT-001: report must be a mapping")
    else:
        if report.get("schema") != APIFIT_COMPAT_GATE_SCHEMA:
            validation_findings.append(f"RPT-COMPAT-001: schema must be {APIFIT_COMPAT_GATE_SCHEMA}")
        if report.get("auto_apply_allowed") is not False:
            validation_findings.append("RPT-COMPAT-001: auto_apply_allowed must be false")
        if report.get("grants_authority") is not False:
            validation_findings.append("RPT-COMPAT-001: grants_authority must be false")
        if report.get("advisory_only") is not True:
            validation_findings.append("RPT-COMPAT-001: advisory_only must be true")

        source_digest = _validate_digest(report, validation_findings)
        candidate_decision = report.get("gate_decision")
        if isinstance(candidate_decision, str) and candidate_decision in _ALLOWED_GATE_DECISIONS:
            raw_gate_decision = candidate_decision
        else:
            validation_findings.append("RPT-COMPAT-001: gate_decision is invalid")

        producer = _validate_endpoint(report, "producer", validation_findings)
        consumer = _validate_endpoint(report, "consumer", validation_findings)

        raw_findings = report.get("findings")
        if isinstance(raw_findings, list) and all(isinstance(item, str) for item in raw_findings):
            upstream_findings = list(raw_findings)
        else:
            validation_findings.append("RPT-COMPAT-001: findings must be a list of strings")

        rows, recomputed = _validate_matrix(report, validation_findings)
        _validate_summary(report, recomputed, validation_findings)

        if raw_gate_decision is not None:
            _validate_decision_consistency(
                raw_gate_decision,
                upstream_findings,
                recomputed,
                producer,
                consumer,
                validation_findings,
            )

    validation_findings = sorted(set(validation_findings))
    valid = not validation_findings
    if not valid:
        status = "FAIL"
        gate_decision_out = "invalid"
    else:
        assert raw_gate_decision is not None
        gate_decision_out = raw_gate_decision
        status = {"pass": "PASS", "block": "BLOCK", "hold_unknown": "HOLD"}[raw_gate_decision]

    safe_source_digest = None if has_hygiene else source_digest
    rendered_upstream = ["<redacted>"] * len(upstream_findings) if has_hygiene else upstream_findings
    all_findings = sorted(rendered_upstream + validation_findings)
    markdown = _render_markdown(
        status=status,
        valid=valid,
        gate_decision=gate_decision_out,
        producer=producer,
        consumer=consumer,
        source_digest=safe_source_digest,
        summary=recomputed,
        rows=rows,
        all_findings=all_findings,
        redact=has_hygiene,
    )
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": COMPAT_GATE_REPORT_SCHEMA,
        "valid": valid,
        "status": status,
        "gate_decision": gate_decision_out,
        "source_report_digest": safe_source_digest,
        "summary": recomputed,
        "validation_findings": validation_findings,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": "advisory_only",
        "auto_apply_allowed": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
