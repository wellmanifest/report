# SPDX-License-Identifier: Apache-2.0
"""Fail-closed verifier and Markdown renderer for PR Flow Health stage 1 snapshots.

Validates ``atlas.pr-flow-health/v1-draft`` and ``atlas.pr-flow-health/v1``
read-only observation snapshots, separates queue wait from failures, merges,
and independent acceptances, enforces provenance (40-hex ``head_revision``,
``observed_at``, ``source_identity``) and explicit ``unknown_reason``, redacts
hygiene violations, and renders deterministic Markdown without granting any
dispatch, retry, merge, approval, import, or acceptance authority.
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

ALLOWED_PR_FLOW_SCHEMAS = frozenset(
    {"atlas.pr-flow-health/v1-draft", "atlas.pr-flow-health/v1"}
)
PR_FLOW_HEALTH_REPORT_SCHEMA = "wellmanifest.report/pr-flow-health-markdown/v1"
AUTHORITY = "observation_only_no_execution_grant"
OBSERVED_STATES: tuple[str, ...] = (
    "QUEUED",
    "RUNNING",
    "FAILED",
    "REVIEW_PENDING",
    "OWNER_DECISION",
    "UNKNOWN",
    "MERGED_SOURCE",
    "ACCEPTED_INDEPENDENT",
)
CHECK_STATUSES: tuple[str, ...] = (
    "QUEUED",
    "RUNNING",
    "PASSED",
    "FAILED",
    "MIXED",
    "UNKNOWN",
)
REVIEW_STATUSES: tuple[str, ...] = (
    "REVIEW_PENDING",
    "APPROVED_VALIDATOR",
    "CHANGES_REQUESTED",
    "OWNER_DECISION",
    "MERGED_SOURCE",
    "ACCEPTED_INDEPENDENT",
    "UNKNOWN",
)
_OBSERVED_STATES_SET = frozenset(OBSERVED_STATES)
_CHECK_STATUSES_SET = frozenset(CHECK_STATUSES)
_REVIEW_STATUSES_SET = frozenset(REVIEW_STATUSES)
_REPO_RE = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_OBSERVED_AT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2}| UTC| CET| CEST)$"
)
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_optional_nonempty_str(value: Any) -> bool:
    return value is None or _is_nonempty_str(value)


def _is_valid_pr_ref(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    return _is_nonempty_str(value)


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


def _validate_observations(
    raw_obs: Any, errors: list[str]
) -> list[dict[str, Any]]:
    if not isinstance(raw_obs, list) or not raw_obs:
        errors.append("RPT-PRFLOW-001: observations must be a non-empty list")
        return []

    parsed: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for idx, entry in enumerate(raw_obs):
        prefix = f"RPT-PRFLOW-001: observations[{idx}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{prefix} must be a mapping")
            continue

        repo = entry.get("repository")
        pr_ref = entry.get("pr_reference")
        observed_at = entry.get("observed_at")
        source_id = entry.get("source_identity")
        head_rev = entry.get("head_revision")
        base_rev = entry.get("base_revision")
        ticket_ref = entry.get("ticket_reference")
        check_status = entry.get("check_status")
        review_status = entry.get("review_status")
        flow_state = entry.get("flow_state")
        evidence_ref = entry.get("evidence_reference")
        unknown_reason = entry.get("unknown_reason")
        acceptance_actor = entry.get("acceptance_actor")

        if not isinstance(repo, str) or _REPO_RE.fullmatch(repo) is None:
            errors.append(f"{prefix}.repository must be owner/repo")
        if not _is_valid_pr_ref(pr_ref):
            errors.append(f"{prefix}.pr_reference must be a positive int or non-empty str")
        if not isinstance(observed_at, str) or _OBSERVED_AT_RE.fullmatch(observed_at) is None:
            errors.append(f"{prefix}.observed_at must be a valid RFC-3339/ISO-8601 timestamp")
        if not _is_nonempty_str(source_id):
            errors.append(f"{prefix}.source_identity must be non-empty str")
        if not isinstance(head_rev, str) or _SHA40_RE.fullmatch(head_rev) is None:
            errors.append(f"{prefix}.head_revision must be a 40-hex commit SHA")
        if base_rev is not None and (
            not isinstance(base_rev, str) or _SHA40_RE.fullmatch(base_rev) is None
        ):
            errors.append(f"{prefix}.base_revision must be None or a 40-hex commit SHA")
        if not _is_optional_nonempty_str(ticket_ref):
            errors.append(f"{prefix}.ticket_reference must be None or non-empty str")
        if not isinstance(check_status, str) or check_status not in _CHECK_STATUSES_SET:
            errors.append(f"{prefix}.check_status is invalid")
        if not isinstance(review_status, str) or review_status not in _REVIEW_STATUSES_SET:
            errors.append(f"{prefix}.review_status is invalid")
        if not isinstance(flow_state, str) or flow_state not in _OBSERVED_STATES_SET:
            errors.append(f"{prefix}.flow_state is invalid")
        if not _is_optional_nonempty_str(evidence_ref):
            errors.append(f"{prefix}.evidence_reference must be None or non-empty str")
        if not _is_optional_nonempty_str(unknown_reason):
            errors.append(f"{prefix}.unknown_reason must be None or non-empty str")
        if not _is_optional_nonempty_str(acceptance_actor):
            errors.append(f"{prefix}.acceptance_actor must be None or non-empty str")

        if (
            isinstance(repo, str)
            and _is_valid_pr_ref(pr_ref)
            and isinstance(head_rev, str)
            and _SHA40_RE.fullmatch(head_rev) is not None
        ):
            dedup_key = (repo, str(pr_ref), head_rev)
            if dedup_key in seen_keys:
                errors.append(f"{prefix} duplicates {repo}#{pr_ref}@{head_rev[:12]}")
            else:
                seen_keys.add(dedup_key)

        if flow_state == "ACCEPTED_INDEPENDENT" or review_status == "ACCEPTED_INDEPENDENT":
            if not _is_nonempty_str(evidence_ref):
                errors.append(
                    f"{prefix} ACCEPTED_INDEPENDENT requires non-empty evidence_reference"
                )
            if not _is_nonempty_str(acceptance_actor):
                errors.append(
                    f"{prefix} ACCEPTED_INDEPENDENT requires non-empty acceptance_actor"
                )

        if "UNKNOWN" in (flow_state, check_status, review_status) and not _is_nonempty_str(
            unknown_reason
        ):
            errors.append(f"{prefix} UNKNOWN status requires non-empty unknown_reason")

        if flow_state == "QUEUED" and check_status == "FAILED":
            errors.append(f"{prefix} cannot be QUEUED while check_status is FAILED")
        if (
            flow_state == "FAILED"
            and check_status == "QUEUED"
            and review_status != "CHANGES_REQUESTED"
        ):
            errors.append(
                f"{prefix} cannot be FAILED while check_status is QUEUED without CHANGES_REQUESTED"
            )

        parsed.append(
            {
                "repository": repo if isinstance(repo, str) else "",
                "pr_reference": str(pr_ref) if _is_valid_pr_ref(pr_ref) else "",
                "ticket_reference": ticket_ref.strip() if _is_nonempty_str(ticket_ref) else None,
                "observed_at": observed_at if isinstance(observed_at, str) else "",
                "source_identity": source_id.strip() if _is_nonempty_str(source_id) else "",
                "head_revision": head_rev if isinstance(head_rev, str) else "",
                "base_revision": base_rev if isinstance(base_rev, str) else None,
                "check_status": check_status if isinstance(check_status, str) else "",
                "review_status": review_status if isinstance(review_status, str) else "",
                "flow_state": flow_state if isinstance(flow_state, str) else "",
                "evidence_reference": (
                    evidence_ref.strip() if _is_nonempty_str(evidence_ref) else None
                ),
                "unknown_reason": (
                    unknown_reason.strip() if _is_nonempty_str(unknown_reason) else None
                ),
                "acceptance_actor": (
                    acceptance_actor.strip() if _is_nonempty_str(acceptance_actor) else None
                ),
            }
        )

    parsed.sort(key=lambda item: (item["repository"], item["pr_reference"], item["head_revision"]))
    return parsed


def _render_markdown(
    *,
    status: str,
    valid: bool,
    purpose: str | None,
    source_digest: str | None,
    counts_by_state: Mapping[str, int],
    queued_vs_failed: Mapping[str, int],
    accepted_independent_count: int,
    rows: list[dict[str, Any]],
    findings: list[str],
    redact: bool,
) -> str:
    state_str = " ".join(f"{key}={counts_by_state[key]}" for key in OBSERVED_STATES)
    lines = [
        "# PR Flow Health Report",
        "",
        f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}` | `observation_count`: {len(rows)}",
        f"- `purpose`: `{_md_cell(purpose, redact=redact)}`",
        f"- `source_snapshot_digest`: `{_md_cell(source_digest, redact=redact)}`",
        f"- `counts_by_state`: {state_str}",
        (
            f"- `queued_vs_failed`: queued={queued_vs_failed['queued']} "
            f"failed={queued_vs_failed['failed']} unknown={queued_vs_failed['unknown']}"
        ),
        f"- `accepted_independent_count`: {accepted_independent_count}",
        "",
        "## Observations",
        "",
    ]
    if rows:
        lines.extend(
            [
                "| Repository | PR | Head | Base | Checks | Review | Flow State | Observed At | Source | Evidence / Unknown |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for row in rows:
            head_short = row["head_revision"][:12] if row["head_revision"] else "-"
            base_short = row["base_revision"][:12] if row["base_revision"] else "-"
            detail = row["evidence_reference"] or row["unknown_reason"]
            cols = (
                f"`{_md_cell(row['repository'], redact=redact)}`",
                f"`{_md_cell(row['pr_reference'], redact=redact)}`",
                f"`{_md_cell(head_short, redact=redact)}`",
                f"`{_md_cell(base_short, redact=redact)}`",
                f"`{_md_cell(row['check_status'], redact=redact)}`",
                f"`{_md_cell(row['review_status'], redact=redact)}`",
                f"`{_md_cell(row['flow_state'], redact=redact)}`",
                _md_cell(row["observed_at"], redact=redact),
                _md_cell(row["source_identity"], redact=redact),
                _md_cell(detail, redact=redact),
            )
            lines.append("| " + " | ".join(cols) + " |")
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    if findings:
        lines.extend(f"- `{_md_cell(entry, redact=False)}`" for entry in findings)
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            f"- `authority`: `{AUTHORITY}`",
            "- `grants_execution_authority`: `false`",
            "- `execution_allowed`: `false`",
            "- `auto_import`: `false`",
            "- `acceptance_granted`: `false`",
            "- `can_dispatch_or_retry`: `false`",
            "- `can_merge_or_approve`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    return "\n".join(lines) + "\n"


def render_pr_flow_health_report(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a PR Flow Health stage 1 snapshot fail-closed and render Markdown."""
    sec_findings: list[str] = []
    _scan_payload(snapshot if isinstance(snapshot, Mapping) else {"payload": snapshot}, sec_findings)
    unique_sec = sorted(set(sec_findings))
    has_hygiene = any(code in _HYGIENE_CODES for code in unique_sec)

    v_findings = [f"RPT-HYGIENE-001: Hygiene finding: {code}" for code in unique_sec]
    rows: list[dict[str, Any]] = []
    counts_by_state = {state: 0 for state in OBSERVED_STATES}
    counts_by_check = {status: 0 for status in CHECK_STATUSES}
    counts_by_review = {status: 0 for status in REVIEW_STATUSES}
    source_digest: str | None = None
    purpose: str | None = None

    if not isinstance(snapshot, Mapping):
        v_findings.append("RPT-PRFLOW-001: snapshot must be a mapping")
    else:
        try:
            source_digest = _canonical_sha256(snapshot)
        except (TypeError, ValueError):
            v_findings.append("RPT-PRFLOW-001: snapshot payload is not canonical JSON")

        if snapshot.get("schema") not in ALLOWED_PR_FLOW_SCHEMAS:
            v_findings.append("RPT-PRFLOW-001: unsupported PR Flow Health schema")
        if snapshot.get("authority") is not False:
            v_findings.append("RPT-PRFLOW-001: authority must be false")
        if snapshot.get("auto_import") is not False:
            v_findings.append("RPT-PRFLOW-001: auto_import must be false")
        if snapshot.get("production_gate") != "HOLD":
            v_findings.append("RPT-PRFLOW-001: production_gate must be HOLD")
        if "grants_execution_authority" in snapshot and snapshot.get(
            "grants_execution_authority"
        ) is not False:
            v_findings.append("RPT-PRFLOW-001: grants_execution_authority must be false")
        if "execution_allowed" in snapshot and snapshot.get("execution_allowed") is not False:
            v_findings.append("RPT-PRFLOW-001: execution_allowed must be false")

        raw_purpose = snapshot.get("purpose")
        if _is_nonempty_str(raw_purpose):
            purpose = raw_purpose.strip()
        else:
            v_findings.append("RPT-PRFLOW-001: purpose must be non-empty str")

        rows = _validate_observations(snapshot.get("observations"), v_findings)
        for row in rows:
            if row["flow_state"] in _OBSERVED_STATES_SET:
                counts_by_state[row["flow_state"]] += 1
            if row["check_status"] in _CHECK_STATUSES_SET:
                counts_by_check[row["check_status"]] += 1
            if row["review_status"] in _REVIEW_STATUSES_SET:
                counts_by_review[row["review_status"]] += 1

    v_findings = sorted(set(v_findings))
    valid = not v_findings
    status = "HOLD" if valid else "FAIL"
    queued_vs_failed = {
        "queued": counts_by_state["QUEUED"],
        "failed": counts_by_state["FAILED"],
        "unknown": counts_by_state["UNKNOWN"],
    }
    accepted_independent_count = sum(
        1
        for row in rows
        if (
            row["flow_state"] == "ACCEPTED_INDEPENDENT"
            or row["review_status"] == "ACCEPTED_INDEPENDENT"
        )
        and _is_nonempty_str(row["evidence_reference"])
        and _is_nonempty_str(row["acceptance_actor"])
    )
    safe_digest = None if has_hygiene else source_digest
    markdown = _render_markdown(
        status=status,
        valid=valid,
        purpose=purpose,
        source_digest=safe_digest,
        counts_by_state=counts_by_state,
        queued_vs_failed=queued_vs_failed,
        accepted_independent_count=accepted_independent_count,
        rows=rows,
        findings=v_findings,
        redact=has_hygiene,
    )
    return {
        "schema": PR_FLOW_HEALTH_REPORT_SCHEMA,
        "valid": valid,
        "status": status,
        "observation_count": len(rows),
        "counts_by_state": counts_by_state,
        "counts_by_check_status": counts_by_check,
        "counts_by_review_status": counts_by_review,
        "queued_vs_failed": queued_vs_failed,
        "accepted_independent_count": accepted_independent_count,
        "source_snapshot_digest": safe_digest,
        "validation_findings": v_findings,
        "markdown_digest": "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        "markdown": markdown,
        "authority": AUTHORITY,
        "grants_execution_authority": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "can_dispatch_or_retry": False,
        "can_merge_or_approve": False,
        "production_gate": "HOLD",
    }
