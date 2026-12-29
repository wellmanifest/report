"""Scoped acceptance manifest conformance checks."""

from __future__ import annotations

import functools
import hashlib
import json
import re
from collections.abc import Mapping
from datetime import UTC, date, datetime
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

try:
    from .incremental_readback import _scan_payload
    from .report_io import ROOT, load, parse_iso_date, safe_path
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from incremental_readback import _scan_payload
    from report_io import ROOT, load, parse_iso_date, safe_path

ACCEPTANCE_CONFORMANCE_MARKDOWN_SCHEMA = (
    "wellmanifest.report/acceptance-conformance-markdown/v1"
)
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)

_UTC_TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$",
    re.ASCII,
)


@functools.lru_cache(maxsize=1)
def _acceptance_validator() -> Draft202012Validator:
    schema = load(ROOT / "models/acceptance.schema.json")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _indexed_acceptance(
    items: list[dict[str, Any]], key: str, reject: Any
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in items:
        if item[key] in result:
            reject("REFERENCE-001", "Duplicate acceptance identifier.")
        result[item[key]] = item
    return result


def _parse_utc_date(raw: Any) -> date | None:
    if not isinstance(raw, str):
        return None
    match = _UTC_TIMESTAMP_RE.fullmatch(raw)
    if match is None:
        return None
    date_part, time_part, _frac_part = match.groups()
    try:
        parsed = datetime.fromisoformat(f"{date_part}T{time_part}+00:00")
    except ValueError:
        return None
    return parsed.astimezone(UTC).date()


def _check_acceptance_dates_and_subjects(
    manifest: dict[str, Any],
    subjects: dict[str, dict[str, Any]],
    today: date,
    reject: Any,
) -> tuple[date, date, dict[str, str]]:
    created = parse_iso_date(manifest.get("created"))
    updated = parse_iso_date(manifest.get("updated"))
    review = parse_iso_date(manifest.get("review_after"))
    if created is None or updated is None or review is None:
        reject("DATE-001", "Invalid calendar date in acceptance manifest.")
        updated = updated or today
        review = review or today
    elif not created <= updated <= review or updated > today:
        reject("DATE-001", "Invalid date ordering or future update.")
    subject_hashes = {
        key: hashlib.sha256(
            json.dumps(
                value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
        ).hexdigest()
        for key, value in subjects.items()
    }
    return updated, review, subject_hashes


def _check_acceptance_evidence(
    subjects: dict[str, dict[str, Any]],
    evidence: dict[str, dict[str, Any]],
    subject_hashes: dict[str, str],
    reject: Any,
) -> None:
    for item in evidence.values():
        target = subjects.get(item["subject_id"])
        if target is None or item["subject_sha256"] != subject_hashes.get(
            item["subject_id"]
        ):
            reject("SUBJECT-001", "Evidence does not bind the exact subject and scope.")
        reference = item["reference"]
        if reference.startswith(("artifact:sha256:", "receipt:sha256:")):
            if reference.rsplit(":", 1)[-1] != item["sha256"]:
                reject("EVIDENCE-001", "Content-addressed evidence digest mismatch.")
        elif target is not None:
            prefix = (
                f"repo://{target['scope']['repository']}@{target['source_revision']}/"
            )
            if not reference.startswith(prefix) or not safe_path(
                reference[len(prefix) :]
            ):
                reject(
                    "EVIDENCE-001",
                    "Source evidence requires the exact revision and safe path.",
                )


def _check_answer_dates(
    item: dict[str, Any], updated: date, review: date, reject: Any
) -> date | None:
    observed = _parse_utc_date(item["observation"]["at"])
    valid = parse_iso_date(item["limits"]["valid_through"])
    if observed is None or valid is None:
        reject(
            "DATE-001",
            "Observation or validity timestamp is not a valid calendar date.",
        )
        return None
    if observed > updated or valid < observed or valid > review:
        reject(
            "DATE-001", "Observation or validity lies outside the declared interval."
        )
    return valid


def _check_answer_applicability(item: dict[str, Any], status: str, reject: Any) -> None:
    applicability = item["applicability"]
    if status == "N/A":
        if (
            applicability["state"] != "NOT_APPLICABLE"
            or not applicability["activation_condition"]
        ):
            reject(
                "APPLICABILITY-001", "N/A requires a reason and activation condition."
            )
    elif applicability["state"] != "APPLICABLE":
        reject("APPLICABILITY-001", "An applicable answer cannot declare N/A scope.")


def _check_answer_status_and_actions(
    item: dict[str, Any],
    target: dict[str, Any] | None,
    links: list[dict[str, Any] | None],
    status: str,
    reject: Any,
) -> None:
    if isinstance(status, str) and status in ("PASS", "FAIL"):
        if item["observation"]["execution"] != "PERFORMED" or not links:
            reject(
                "EVIDENCE-001",
                "PASS/FAIL require a performed observation and evidence.",
            )
        if any(
            value is not None and value["verification"]["result"] != "MATCH"
            for value in links
        ):
            reject(
                "EVIDENCE-001",
                "PASS/FAIL require declared matching evidence verification.",
            )
        if (
            target is not None
            and target["source_revision"] is None
            and target["artifact_sha256"] is None
        ):
            reject("SUBJECT-001", "PASS/FAIL require an identified source or artifact.")
    if status == "UNKNOWN" and not item["limits"]["missing_data"]:
        reject("UNKNOWN-001", "UNKNOWN must identify the missing knowledge.")
    if (
        isinstance(status, str)
        and status in ("FAIL", "UNKNOWN")
        and not (item["nextAction"]["ticket_ref"] or item["nextAction"]["proposal"])
    ):
        reject(
            "ACTION-001", "FAIL/UNKNOWN require an owned ticket or bounded proposal."
        )


def _check_acceptance_single_answer(
    item: dict[str, Any],
    target: dict[str, Any] | None,
    links: list[dict[str, Any] | None],
    updated: date,
    review: date,
    today: date,
    reject: Any,
) -> bool:
    valid = _check_answer_dates(item, updated, review, reject)
    status = item["status"]
    _check_answer_applicability(item, status, reject)
    _check_answer_status_and_actions(item, target, links, status, reject)
    return (
        isinstance(status, str)
        and status in ("PASS", "N/A")
        and valid is not None
        and valid >= today
        and review >= today
    )


def _check_acceptance_answers(
    answers: dict[str, dict[str, Any]],
    subjects: dict[str, dict[str, Any]],
    evidence: dict[str, dict[str, Any]],
    updated: date,
    review: date,
    today: date,
    reject: Any,
) -> dict[str, bool]:
    acceptable: dict[str, bool] = {}
    for key, item in answers.items():
        target = subjects.get(item["subject_id"])
        if target is None:
            reject("REFERENCE-001", "Answer has an unknown subject.")
        links = [evidence.get(value) for value in item["evidence_ids"]]
        if any(
            value is None or value["subject_id"] != item["subject_id"]
            for value in links
        ):
            reject(
                "REFERENCE-001",
                "Answer evidence is missing or belongs to another subject.",
            )
        acceptable[key] = _check_acceptance_single_answer(
            item, target, links, updated, review, today, reject
        )
    return acceptable


def _check_acceptance_stages(
    stages: dict[str, dict[str, Any]],
    answers: dict[str, dict[str, Any]],
    acceptable: dict[str, bool],
    reject: Any,
) -> None:
    visiting: set[str] = set()
    resolved: dict[str, bool] = {}

    def eligible(key: str) -> bool:
        if key in resolved:
            return resolved[key]
        if key not in stages:
            reject("REFERENCE-001", "Unknown stage dependency.")
            return False
        if key in visiting:
            reject("DAG-001", "Acceptance dependencies contain a cycle.")
            return False
        visiting.add(key)
        stage = stages[key]
        own: list[bool] = []
        for question in stage["requires"]:
            if question not in answers:
                reject("REFERENCE-001", "Required acceptance answer is missing.")
            own.append(acceptable.get(question, False))
        deps = [eligible(other) for other in stage["depends_on"]]
        result = all(own) and all(deps)
        visiting.remove(key)
        resolved[key] = result
        return result

    for key, stage in stages.items():
        expected = "ELIGIBLE" if eligible(key) else "BLOCKED"
        if stage["eligibility"] != expected:
            reject("STAGE-001", "Declared eligibility differs from scoped assessment.")


def validate_acceptance(
    manifest: Any, *, today: date | None = None
) -> list[dict[str, str]]:
    """Check scoped acceptance claims, not external evidence or authority."""
    validator = _acceptance_validator()
    if next(validator.iter_errors(manifest), None) is not None:
        return [
            {
                "code": "RPT-ACCEPTANCE-SCHEMA-001",
                "message": "Invalid acceptance payload.",
            }
        ]
    eval_day = today or date.today()
    errors: list[dict[str, str]] = []

    def reject(code: str, message: str) -> None:
        errors.append({"code": "RPT-ACCEPTANCE-" + code, "message": message})

    subjects = _indexed_acceptance(manifest["subjects"], "id", reject)
    evidence = _indexed_acceptance(manifest["evidence"], "id", reject)
    answers = _indexed_acceptance(manifest["answers"], "questionId", reject)
    stages = _indexed_acceptance(manifest["stages"], "id", reject)

    updated, review, subject_hashes = _check_acceptance_dates_and_subjects(
        manifest, subjects, eval_day, reject
    )
    _check_acceptance_evidence(subjects, evidence, subject_hashes, reject)
    acceptable = _check_acceptance_answers(
        answers, subjects, evidence, updated, review, eval_day, reject
    )
    _check_acceptance_stages(stages, answers, acceptable, reject)
    return errors


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def render_acceptance_validation_markdown(
    manifest: Mapping[str, Any], *, today: date | None = None
) -> dict[str, Any]:
    """Validate an acceptance manifest and render deterministic read-only Markdown.

    If any secret, host-path, or Luhn-PAN hygiene finding is detected, metadata
    fields and non-hygiene finding messages are redacted to ``<redacted>``.
    """
    if not isinstance(manifest, Mapping):
        raise ValueError("invalid_acceptance_payload")

    findings = list(validate_acceptance(dict(manifest), today=today))
    sec_findings: list[str] = []
    _scan_payload(manifest, sec_findings)
    has_hygiene = any(code in _HYGIENE_CODES for code in sec_findings)
    if has_hygiene:
        findings = [
            {"code": item["code"], "message": "<redacted>"} for item in findings
        ]
    for code in sec_findings:
        findings.append({"code": "RPT-HYGIENE-001", "message": f"Hygiene finding: {code}"})

    findings.sort(key=lambda item: (item["code"], item["message"]))

    if has_hygiene:
        acc_id = "<redacted>"
        report_id = "<redacted>"
        updated = "<redacted>"
        review_after = "<redacted>"
    else:
        acc_id = _md_cell(manifest.get("id"))
        report_id = _md_cell(manifest.get("report_id"))
        updated = _md_cell(manifest.get("updated"))
        review_after = _md_cell(manifest.get("review_after"))

    valid = not findings
    status = "PASS" if valid else "FAIL"
    lines = [
        "# Report Acceptance Conformance Validation",
        "",
        f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}`",
        f"- `id`: `{acc_id}` | `report_id`: `{report_id}`",
        f"- `updated`: `{updated}` | `review_after`: `{review_after}`",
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
        "schema": ACCEPTANCE_CONFORMANCE_MARKDOWN_SCHEMA,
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
