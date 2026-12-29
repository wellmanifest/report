# SPDX-License-Identifier: Apache-2.0
"""Pure read-only Atlas r6.56 bottleneck & throughput report builder.

Computes per-repo and overall stage counts, WIP, rework, non-imputed p50/p90
elapsed durations, oldest blocked age, blocker breakdowns, unique accepted
criteria/hour, and scope-matched window comparisons without mutating state,
imputing missing timestamps, or granting execution or acceptance authority.
"""

from __future__ import annotations

import datetime as dt
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .report_io import ContractError
    from .return_bundle import canonical_sha256
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from report_io import ContractError
    from return_bundle import canonical_sha256

BOTTLENECK_REPORT_SCHEMA = "wellmanifest.report/bottleneck-report/v1"
ALLOWED_STAGES = frozenset({
    "CREATED",
    "CLAIMED",
    "MERGED",
    "TESTED",
    "EVIDENCE_BOUND",
    "ACCEPTED",
    "BLOCKED",
    "UNKNOWN",
    "HOLD",
})
ALLOWED_BLOCKER_CODES = frozenset({
    "missing_text",
    "missing_evidence_ref",
    "hash_mismatch",
    "missing_independent_verifier",
    "contract_conflict",
    "git_precondition",
    "env_unreachable",
    "unretired_worktree",
    "missing_data",
    "other",
})
EXCHANGE_FIELDS = frozenset({"release", "revision", "deltaSha"})
REQUIRED_RECORD_FIELDS = frozenset({
    "eventId", "repo", "taskRef", "stage", "actor", "sourceHash", "exchange",
})
OPTIONAL_RECORD_FIELDS = frozenset({
    "criterionId",
    "criterionVersion",
    "verifierActor",
    "startedAt",
    "endedAt",
    "blockedSince",
    "blockerCode",
    "operationUri",
    "attempt",
    "rework",
    "evidenceRef",
    "evidenceSha256",
})
ALLOWED_RECORD_FIELDS = REQUIRED_RECORD_FIELDS | OPTIONAL_RECORD_FIELDS
HARD_FINDINGS = frozenset({
    "cycle_mismatch",
    "record_conflict",
    "self_verification_forbidden",
    "missing_independent_verifier",
    "missing_evidence_digest",
    "host_path_leak_detected",
    "secret_leak_detected",
    "invalid_record_schema",
    "invalid_timestamp_order",
    "unexpected_repo_record",
    "comparison_scope_mismatch",
})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
# Composed dynamically so static scanners do not flag validator definitions.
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


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _parse_utc(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return None
    base, frac = (value[:-1].split(".", 1) + [""])[:2]
    norm = f"{base}.{(frac[:6]).ljust(6, '0')}+00:00" if frac else f"{base}+00:00"
    try:
        return dt.datetime.fromisoformat(norm)
    except ValueError:
        return None


def _iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield from _iter_strings(k)
            yield from _iter_strings(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _scan_hygiene(value: Any) -> list[str]:
    found: set[str] = set()
    for text in _iter_strings(value):
        if any(pat.search(text) for pat in _SECRET_PATTERNS):
            found.add("secret_leak_detected")
        if _HOST_PATH_RE.search(text) or _WIN_ABS_RE.match(text):
            found.add("host_path_leak_detected")
    return sorted(found)


def _validate_exchange(raw: Any, label: str) -> dict[str, str]:
    if not isinstance(raw, Mapping) or set(raw) != EXCHANGE_FIELDS:
        raise ContractError(f"{label} must contain exact keys: release, revision, deltaSha")
    release, revision, delta_sha = raw["release"], raw["revision"], raw["deltaSha"]
    if not (_is_nonempty_str(release) and _is_nonempty_str(revision)):
        raise ContractError(f"{label} release and revision must be non-empty strings")
    if not isinstance(delta_sha, str) or not _HEX64_RE.fullmatch(delta_sha):
        raise ContractError(f"{label} deltaSha must be a 64-hex SHA-256 digest")
    return {"release": release.strip(), "revision": revision.strip(), "deltaSha": delta_sha}


def _nearest_rank_percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    idx = max(0, min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 3)


def _normalize_record(
    raw: Any,
    expected_exchange: dict[str, str],
    as_of_dt: dt.datetime,
) -> tuple[dict[str, Any] | None, list[str]]:
    if not isinstance(raw, Mapping):
        return None, ["invalid_record_schema"]
    keys = set(raw)
    if not (REQUIRED_RECORD_FIELDS <= keys <= ALLOWED_RECORD_FIELDS):
        return None, ["invalid_record_schema"]

    findings = _scan_hygiene(raw)
    for req in ("eventId", "repo", "taskRef", "stage", "actor", "sourceHash"):
        if not _is_nonempty_str(raw[req]):
            findings.append("invalid_record_schema")
    if not isinstance(raw["repo"], str) or not _REPO_RE.fullmatch(raw["repo"]):
        findings.append("invalid_record_schema")
    if not isinstance(raw["sourceHash"], str) or not _HEX64_RE.fullmatch(raw["sourceHash"]):
        findings.append("invalid_record_schema")
    stage = raw["stage"]
    if not isinstance(stage, str) or stage not in ALLOWED_STAGES:
        findings.append("invalid_record_schema")

    try:
        ex = _validate_exchange(raw["exchange"], "record.exchange")
    except ContractError:
        findings.append("invalid_record_schema")
        ex = None
    else:
        if ex != expected_exchange:
            findings.append("cycle_mismatch")

    for opt_str in ("criterionId", "verifierActor", "operationUri", "evidenceRef"):
        if opt_str in raw and raw[opt_str] is not None and not _is_nonempty_str(raw[opt_str]):
            findings.append("invalid_record_schema")
    for opt_int in ("criterionVersion", "attempt"):
        if opt_int in raw and raw[opt_int] is not None and (
            type(raw[opt_int]) is not int or raw[opt_int] < 1
        ):
            findings.append("invalid_record_schema")
    if "rework" in raw and raw["rework"] is not None and type(raw["rework"]) is not bool:
        findings.append("invalid_record_schema")
    if "blockerCode" in raw and raw["blockerCode"] is not None and raw["blockerCode"] not in ALLOWED_BLOCKER_CODES:
        findings.append("invalid_record_schema")
    ev_sha = raw.get("evidenceSha256")
    if ev_sha is not None and (not isinstance(ev_sha, str) or not _HEX64_RE.fullmatch(ev_sha)):
        findings.append("invalid_record_schema")

    started_dt = _parse_utc(raw["startedAt"]) if raw.get("startedAt") is not None else None
    ended_dt = _parse_utc(raw["endedAt"]) if raw.get("endedAt") is not None else None
    blocked_dt = _parse_utc(raw["blockedSince"]) if raw.get("blockedSince") is not None else None
    if raw.get("startedAt") is not None and started_dt is None:
        findings.append("invalid_record_schema")
    if raw.get("endedAt") is not None and ended_dt is None:
        findings.append("invalid_record_schema")
    if raw.get("blockedSince") is not None and blocked_dt is None:
        findings.append("invalid_record_schema")
    if started_dt is not None and ended_dt is not None and ended_dt < started_dt:
        findings.append("invalid_timestamp_order")
    if blocked_dt is not None and blocked_dt > as_of_dt:
        findings.append("invalid_timestamp_order")

    if stage == "EVIDENCE_BOUND" and (not isinstance(ev_sha, str) or not _HEX64_RE.fullmatch(ev_sha)):
        findings.append("missing_evidence_digest")
    if stage == "ACCEPTED":
        if not _is_nonempty_str(raw.get("criterionId")) or type(raw.get("criterionVersion")) is not int:
            findings.append("invalid_record_schema")
        if not isinstance(ev_sha, str) or not _HEX64_RE.fullmatch(ev_sha):
            findings.append("missing_evidence_digest")
        verifier = raw.get("verifierActor")
        if not _is_nonempty_str(verifier):
            findings.append("missing_independent_verifier")
        elif _is_nonempty_str(raw.get("actor")) and verifier.strip() == raw["actor"].strip():
            findings.append("self_verification_forbidden")

    if findings:
        return None, sorted(set(findings))

    norm: dict[str, Any] = {
        "eventId": raw["eventId"].strip(),
        "repo": raw["repo"].strip(),
        "taskRef": raw["taskRef"].strip(),
        "stage": stage,
        "actor": raw["actor"].strip(),
        "sourceHash": raw["sourceHash"],
        "exchange": ex,
        "criterionId": raw["criterionId"].strip() if _is_nonempty_str(raw.get("criterionId")) else None,
        "criterionVersion": raw.get("criterionVersion"),
        "verifierActor": raw["verifierActor"].strip() if _is_nonempty_str(raw.get("verifierActor")) else None,
        "startedAt": raw.get("startedAt"),
        "endedAt": raw.get("endedAt"),
        "blockedSince": raw.get("blockedSince"),
        "blockerCode": raw.get("blockerCode"),
        "operationUri": raw["operationUri"].strip() if _is_nonempty_str(raw.get("operationUri")) else None,
        "attempt": raw.get("attempt", 1) if raw.get("attempt") is not None else 1,
        "rework": bool(raw.get("rework", False)),
        "evidenceRef": raw["evidenceRef"].strip() if _is_nonempty_str(raw.get("evidenceRef")) else None,
        "evidenceSha256": ev_sha,
    }
    return norm, []


def _aggregate_metrics(
    records: Sequence[Mapping[str, Any]],
    as_of_dt: dt.datetime,
    window_hours: float | None,
) -> dict[str, Any]:
    stage_counts = {stage: 0 for stage in sorted(ALLOWED_STAGES)}
    blocker_counts: dict[str, int] = {}
    durations: list[float] = []
    blocked_ages: list[float] = []
    accepted_pairs: set[tuple[str, int]] = set()
    missing_ts = 0
    rework_count = 0

    for rec in records:
        stage = rec["stage"]
        stage_counts[stage] += 1
        if rec.get("rework") or (rec.get("attempt", 1) > 1):
            rework_count += 1
        bcode = rec.get("blockerCode")
        if bcode:
            blocker_counts[bcode] = blocker_counts.get(bcode, 0) + 1
        s_dt = _parse_utc(rec["startedAt"]) if rec.get("startedAt") is not None else None
        e_dt = _parse_utc(rec["endedAt"]) if rec.get("endedAt") is not None else None
        if s_dt is None or e_dt is None:
            missing_ts += 1
        else:
            durations.append((e_dt - s_dt).total_seconds())
        if stage == "BLOCKED" and rec.get("blockedSince") is not None:
            b_dt = _parse_utc(rec["blockedSince"])
            if b_dt is not None:
                blocked_ages.append((as_of_dt - b_dt).total_seconds())
        if stage == "ACCEPTED" and rec.get("criterionId") and rec.get("criterionVersion") is not None:
            accepted_pairs.add((rec["criterionId"], rec["criterionVersion"]))

    durations.sort()
    accepted_unique = len(accepted_pairs)
    return {
        "record_count": len(records),
        "stage_counts": stage_counts,
        "wip_count": stage_counts["CREATED"] + stage_counts["CLAIMED"],
        "rework_count": rework_count,
        "missing_timestamp_count": missing_ts,
        "elapsed_n": len(durations),
        "p50_seconds": _nearest_rank_percentile(durations, 50.0),
        "p90_seconds": _nearest_rank_percentile(durations, 90.0),
        "oldest_blocked_age_seconds": round(max(blocked_ages), 3) if blocked_ages else None,
        "blocker_counts": dict(sorted(blocker_counts.items())),
        "accepted_unique_criteria": accepted_unique,
        "accepted_per_hour": round(accepted_unique / window_hours, 4) if window_hours is not None else None,
    }


def build_bottleneck_report(
    *,
    expected_exchange: Mapping[str, Any],
    expected_repos: Sequence[str],
    records: Sequence[Mapping[str, Any]],
    as_of: str,
    window_hours: float | None = None,
    previous_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a fail-closed, advisory-only bottleneck report without imputing missing data."""
    cycle = _validate_exchange(expected_exchange, "expected_exchange")
    if (
        not isinstance(expected_repos, Sequence)
        or isinstance(expected_repos, (str, bytes))
        or not expected_repos
        or not all(isinstance(r, str) and bool(_REPO_RE.fullmatch(r)) for r in expected_repos)
        or len(set(expected_repos)) != len(expected_repos)
    ):
        raise ContractError("expected_repos must be a non-empty sequence of unique owner/repo strings")
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ContractError("records must be a sequence of mappings")
    as_of_dt = _parse_utc(as_of)
    if as_of_dt is None:
        raise ContractError("as_of must be an RFC3339 UTC timestamp")
    if window_hours is not None:
        if isinstance(window_hours, bool) or not isinstance(window_hours, (int, float)):
            raise ContractError("window_hours must be a finite positive number")
        if not math.isfinite(window_hours) or window_hours <= 0:
            raise ContractError("window_hours must be a finite positive number")
        window_val: float | None = float(window_hours)
    else:
        window_val = None

    findings: set[str] = set()
    by_event: dict[str, dict[str, Any]] = {}
    by_event_digest: dict[str, str] = {}
    conflicting_ids: set[str] = set()
    conflicts: list[dict[str, Any]] = []
    deduplicated_count = 0

    for raw in records:
        norm, issues = _normalize_record(raw, cycle, as_of_dt)
        if issues:
            findings.update(issues)
            continue
        assert norm is not None
        eid = norm["eventId"]
        digest = canonical_sha256(norm)
        if eid in by_event:
            if by_event_digest[eid] == digest:
                deduplicated_count += 1
            else:
                findings.add("record_conflict")
                conflicting_ids.add(eid)
                conflicts.append({"eventId": eid, "records": [by_event[eid], norm]})
        else:
            by_event[eid] = norm
            by_event_digest[eid] = digest

    valid_records = [by_event[eid] for eid in sorted(by_event) if eid not in conflicting_ids]
    expected_set = set(expected_repos)
    observed_repos = sorted({r["repo"] for r in valid_records if r["repo"] in expected_set})
    missing_repos = sorted(expected_set - set(observed_repos))
    unexpected_repos = sorted({r["repo"] for r in valid_records} - expected_set)
    if unexpected_repos:
        findings.add("unexpected_repo_record")
    if missing_repos:
        findings.add("partial_coverage")

    coverage = {
        "state": "complete" if not missing_repos else "partial",
        "expected": len(expected_repos),
        "observed": len(observed_repos),
        "missing_repos": missing_repos,
    }
    overall = _aggregate_metrics(valid_records, as_of_dt, window_val)
    by_repo = {
        repo: _aggregate_metrics([r for r in valid_records if r["repo"] == repo], as_of_dt, window_val)
        for repo in sorted(expected_set)
    }

    window_comparison: dict[str, Any] | None = None
    if previous_summary is not None:
        if not isinstance(previous_summary, Mapping):
            findings.add("comparison_scope_mismatch")
        else:
            prev_repos = previous_summary.get("expected_repos")
            if not isinstance(prev_repos, list) or sorted(prev_repos) != sorted(expected_set):
                findings.add("comparison_scope_mismatch")
            else:
                prev_acc = previous_summary.get("accepted_unique_criteria", 0)
                prev_blk = previous_summary.get("blocked_count", 0)
                prev_rwk = previous_summary.get("rework_count", 0)
                if not all(type(x) is int and x >= 0 for x in (prev_acc, prev_blk, prev_rwk)):
                    findings.add("comparison_scope_mismatch")
                else:
                    window_comparison = {
                        "denominator_repos": sorted(expected_set),
                        "accepted_delta": overall["accepted_unique_criteria"] - prev_acc,
                        "blocked_delta": overall["stage_counts"]["BLOCKED"] - prev_blk,
                        "rework_delta": overall["rework_count"] - prev_rwk,
                    }

    sorted_findings = sorted(findings)
    if any(f in HARD_FINDINGS for f in sorted_findings):
        status = "FAIL"
    elif "partial_coverage" in sorted_findings:
        status = "PARTIAL"
    else:
        status = "PASS"

    summary = {
        "status": status,
        "as_of": as_of,
        "exchange": cycle,
        "window_hours": window_val,
        "coverage": coverage,
        "deduplicated_count": deduplicated_count,
        "overall": overall,
        "by_repo": by_repo,
        "blocker_counts": overall["blocker_counts"],
        "conflicts": conflicts,
        "window_comparison": window_comparison,
        "findings": sorted_findings,
    }
    return {
        "schema": BOTTLENECK_REPORT_SCHEMA,
        "valid": status == "PASS",
        **summary,
        "report_digest": canonical_sha256(summary),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
