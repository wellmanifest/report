# SPDX-License-Identifier: Apache-2.0
"""Structural checks for URG criterion reports. Never resolve evidence paths."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from typing import Any

if __package__:
    from .incremental_readback import _scan_payload
    from .return_bundle import canonical_sha256
else:
    from incremental_readback import _scan_payload
    from return_bundle import canonical_sha256

GAPS = "wellmanifest.urg/criterion-evidence-gaps/v1alpha1"
AUDIT = "wellmanifest.urg/criterion-evidence-file-audit/v1alpha1"
CRITERION_REPORT_VALIDATION_MARKDOWN_SCHEMA = (
    "wellmanifest.report/criterion-report-validation-markdown/v1"
)
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)
SCHEMAS = frozenset({GAPS, AUDIT})
_FLAGS = {"authority", "execution_allowed", "acceptance_granted", "auto_import"}
_ENVELOPE = _FLAGS | {"schema", "valid", "report_digest", "production_gate"}
_BODY = {"priority_scope", "as_of", "status", "counts", "priority_cards_summary",
         "evaluations", "missing_evidence_refs", "conflicts"}
_ROW = {"criterion_id", "task_ref", "review_label", "version", "status", "gap_codes"}
_FILE = {"task_ref", "evidence_ref", "file_status", "file_sha256",
         "size_bytes", "criteria_count", "gap_codes"}
_REASONS = {
    "MISSING_REF": "MISSING-EVIDENCE-REF",
    "ABSENT_FILE": "ABSENT-EVIDENCE-FILE",
    "NON_JSON_EVIDENCE": "NON-JSON-EVIDENCE",
}
_FILE_PRESENT = {"VALID_JSON_BOUND", "UNVERSIONED_OR_INCOMPLETE_EVIDENCE", "NON_JSON_EVIDENCE"}
_UNKNOWN_CODES = {"GAP-CRIT-" + suffix for suffix in (
    *_REASONS.values(), "INCOMPLETE-PROVENANCE", "MISSING-INDEPENDENT-VERIFIER",
    "SELF-VERIFIED", "VERSION-MISMATCH", "DIGEST-MISMATCH",
)}


def _text(x):
    return isinstance(x, str) and bool(x.strip()) and x == x.strip()


def _same(x, y):
    # JSON booleans and floating-point values must not compare equal to integer counts.
    return canonical_sha256(x) == canonical_sha256(y)


def _require(condition):
    if not condition:
        raise ValueError("inconsistent criterion report")


def _filename(ref):
    return (_text(ref) and "\\" not in ref and "\0" not in ref
            and not re.match(r"^[A-Za-z]:", ref)
            and all(part not in {"", ".", ".."} for part in ref.split("/")))


def _files(payload, tasks):
    rows = payload["task_audits"]
    _require(isinstance(rows, list) and len(rows) == len(tasks))
    counts = Counter()
    seen = set()
    for row in rows:
        _require(isinstance(row, dict) and row.keys() == _FILE)
        task, state = row["task_ref"], row["file_status"]
        _require(task in tasks and task not in seen)
        seen.add(task)
        counts[state] += 1
        items = tasks[task]
        _require(_same(row["criteria_count"], len(items)))
        ref = row["evidence_ref"]
        _require(ref is None if state == "MISSING_REF" else _filename(ref))
        if state in _FILE_PRESENT:
            _require(re.fullmatch("[0-9a-f]{64}", row["file_sha256"]))
            _require(type(row["size_bytes"]) is int and row["size_bytes"] >= 0)
            _require(ref.lower().endswith(".json") == (state != "NON_JSON_EVIDENCE"))
        else:
            _require(row["file_sha256"] is None and row["size_bytes"] is None)
        if state in _REASONS:
            codes = ["GAP-CRIT-" + _REASONS[state]]
            _require(row["gap_codes"] == codes and all(i["gap_codes"] == codes for i in items))
        elif state == "VALID_JSON_BOUND":
            _require(row["gap_codes"] == [] and all(i["status"] == "EVIDENCE_BOUND" for i in items))
        else:
            _require(state == "UNVERSIONED_OR_INCOMPLETE_EVIDENCE")
            _require(any(i["status"] == "UNKNOWN" for i in items))
            if row["gap_codes"] != []:
                codes = ["GAP-CRIT-MISSING-EVIDENCE-REF"]
                _require(row["gap_codes"] == codes and all(i["gap_codes"] == codes for i in items))
    _require(_same(payload["task_counts"], {"total_tasks": len(tasks), "by_file_status": counts}))


def _counts():
    return dict(total=0, unknown=0, evidence_bound=0, conflict=0)


def _evaluations(payload):
    rows = payload["evaluations"]
    _require(isinstance(rows, list) and rows)
    seen, groups, tasks, missing = set(), {}, {}, []
    totals = _counts()
    for row in rows:
        _require(isinstance(row, dict) and row.keys() == _ROW)
        cid, task, label = row["criterion_id"], row["task_ref"], row["review_label"]
        _require(all(map(_text, (cid, task, label))) and cid not in seen)
        _require(type(row["version"]) is int and row["version"] > 0)
        seen.add(cid)
        status, codes = row["status"], row["gap_codes"]
        if status == "UNKNOWN":
            _require(isinstance(codes, list) and codes and set(codes) <= _UNKNOWN_CODES)
            _require(codes == sorted(set(codes)))
            missing.append(row)
        else:
            _require(status == "EVIDENCE_BOUND" and codes == [])
        for count in (totals, groups.setdefault(label, _counts())):
            count["total"] += 1
            count[status.lower()] += 1
        tasks.setdefault(task, []).append(row)
    _require(_same(payload["counts"], totals))
    _require(_same(payload["priority_cards_summary"], groups))
    _require(_same(payload["missing_evidence_refs"], missing))
    _require(payload["status"] == ("UNKNOWN" if missing else "PASS"))
    _require(payload["valid"] is (not missing))
    if payload["schema"] == AUDIT:
        _files(payload, tasks)


def validate_criterion_report(payload):
    """Check integrity only. A source FAIL must always block the package."""
    try:
        schema = payload["schema"]
        _require(schema in SCHEMAS)
        fields = _BODY | ({"task_counts", "task_audits"} if schema == AUDIT else set())
        _require(payload.keys() == fields | _ENVELOPE)
        _require(all(payload[k] is False for k in _FLAGS) and payload["production_gate"] == "HOLD")
        body = {k: payload[k] for k in fields}
        if payload["report_digest"] != "sha256:" + canonical_sha256(body):
            return ["urg_criterion_digest_mismatch"]
        _require(_text(payload["priority_scope"]))
        _require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", payload["as_of"]))
        datetime.fromisoformat(payload["as_of"][:-1])
        if payload["status"] == "FAIL":
            return ["urg_criterion_source_failed"]
        _require(payload["conflicts"] == [])
        _evaluations(payload)
    except (ValueError, KeyError, TypeError, OverflowError):
        return ["urg_criterion_invalid"]
    return []


def validate_criterion_report_dockuri(payload):
    """Expose the DockURI result object while keeping the validator's list API."""
    return {"findings": validate_criterion_report(payload)}


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def render_criterion_report_validation_markdown(
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate a URG criterion report and render deterministic read-only Markdown.

    If any secret, host-path, or Luhn-PAN hygiene finding is detected, metadata
    fields are redacted to ``<redacted>`` so raw sensitive text is never emitted.
    """
    findings: list[str] = list(validate_criterion_report(payload))
    sec_findings: list[str] = []
    _scan_payload(payload, sec_findings)
    for code in sec_findings:
        if code not in findings:
            findings.append(code)

    has_hygiene = any(code in _HYGIENE_CODES for code in findings)
    is_map = isinstance(payload, Mapping)
    if has_hygiene or not is_map:
        src_schema = "<redacted>" if has_hygiene else "-"
        priority_scope = "<redacted>" if has_hygiene else "-"
        as_of = "<redacted>" if has_hygiene else "-"
        report_digest = "<redacted>" if has_hygiene else "-"
    else:
        src_schema = _md_cell(payload.get("schema"))
        priority_scope = _md_cell(payload.get("priority_scope"))
        as_of = _md_cell(payload.get("as_of"))
        report_digest = _md_cell(payload.get("report_digest"))

    valid = not findings
    status = "PASS" if valid else "FAIL"
    lines = [
        "# Criterion Report Structural Validation",
        "",
        f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}`",
        f"- `schema`: `{src_schema}`",
        f"- `priority_scope`: `{priority_scope}` | `as_of`: `{as_of}`",
        f"- `report_digest`: `{report_digest}`",
        "",
        "## Findings",
        "",
    ]
    if findings:
        for code in findings:
            lines.append(f"- `{_md_cell(code)}`")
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
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": CRITERION_REPORT_VALIDATION_MARKDOWN_SCHEMA,
        "valid": valid,
        "status": status,
        "findings": findings,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
