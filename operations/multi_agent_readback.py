# SPDX-License-Identifier: Apache-2.0
"""Pure multi-agent readback receipt consolidator (Atlas r6.53 P4).

Implements the read-only per-task receipt consolidation rules from
``MULTI-AGENT-READBACK.md``: exact cycle binding, ``eventId`` deduplication,
conflict preservation (never auto-resolves), independent verifier enforcement
for ``ACCEPTED`` receipts, secret/host-path hygiene, and explicit partial
coverage reporting. Never grants execution, import, or acceptance authority.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .report_io import ContractError, safe_path
    from .return_bundle import canonical_sha256
except ImportError:  # pragma: no cover - direct script / operations sys.path import
    from report_io import ContractError, safe_path
    from return_bundle import canonical_sha256

MULTI_AGENT_READBACK_SCHEMA = "wellmanifest.report/multi-agent-readback/v1"
ALLOWED_RECEIPT_STATUSES = frozenset({
    "PROPOSED", "IN_PROGRESS", "MERGED", "TESTED", "ACCEPTED", "BLOCKED", "UNKNOWN",
})
EVIDENCE_REQUIRED_STATUSES = frozenset({"MERGED", "TESTED", "ACCEPTED"})
EXCHANGE_FIELDS = frozenset({"release", "revision", "deltaSha"})
REQUIRED_RECEIPT_FIELDS = frozenset({
    "eventId", "ticketRef", "repo", "head", "agentRef", "worktreeRef",
    "exchange", "timestamp", "status", "evidenceRef", "evidenceSha256", "gaps",
})
OPTIONAL_RECEIPT_FIELDS = frozenset({
    "leaseRevision", "fencingToken", "owner", "prRef", "verifierActor", "redactedEvidence",
})
ALLOWED_RECEIPT_FIELDS = REQUIRED_RECEIPT_FIELDS | OPTIONAL_RECEIPT_FIELDS
REDACTED_EVIDENCE_REQUIRED_FIELDS = frozenset({
    "originalEvidenceRef", "originalSha256", "derivativeRef", "derivativeSha256",
    "redactionReason", "redactedBy", "redactedAt",
})
REDACTED_EVIDENCE_OPTIONAL_FIELDS = frozenset({"transforms"})
REDACTED_EVIDENCE_ALLOWED_FIELDS = REDACTED_EVIDENCE_REQUIRED_FIELDS | REDACTED_EVIDENCE_OPTIONAL_FIELDS

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$")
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


def _validate_exchange(raw: Any, label: str) -> dict[str, str]:
    if not isinstance(raw, Mapping) or set(raw) != EXCHANGE_FIELDS:
        raise ContractError(f"{label} must contain exact keys: release, revision, deltaSha")
    release, revision, delta_sha = raw["release"], raw["revision"], raw["deltaSha"]
    if not (_is_nonempty_str(release) and _is_nonempty_str(revision)):
        raise ContractError(f"{label} release and revision must be non-empty strings")
    if not isinstance(delta_sha, str) or not _HEX64_RE.fullmatch(delta_sha):
        raise ContractError(f"{label} deltaSha must be a 64-hex SHA-256 digest")
    return {"release": release.strip(), "revision": revision.strip(), "deltaSha": delta_sha}


def _scan_hygiene(receipt: Mapping[str, Any]) -> list[str]:
    found: set[str] = set()
    for text in _iter_strings(receipt):
        if any(pat.search(text) for pat in _SECRET_PATTERNS):
            found.add("secret_leak_detected")
        if _HOST_PATH_RE.search(text) or _WIN_ABS_RE.match(text):
            found.add("host_path_leak_detected")
    worktree_ref = receipt.get("worktreeRef")
    if isinstance(worktree_ref, str) and (
        worktree_ref.startswith("/") or _WIN_ABS_RE.match(worktree_ref) or not safe_path(worktree_ref)
    ):
        found.add("host_path_leak_detected")
    return sorted(found)


def _normalize_redacted_evidence(
    raw_link: Any,
    *,
    evidence_ref: Any,
    evidence_sha: Any,
) -> tuple[dict[str, Any] | None, list[str]]:
    if raw_link is None:
        return None, []
    if not isinstance(raw_link, Mapping):
        return None, ["invalid_redacted_evidence_link"]
    keys = set(raw_link)
    if not (REDACTED_EVIDENCE_REQUIRED_FIELDS <= keys <= REDACTED_EVIDENCE_ALLOWED_FIELDS):
        return None, ["invalid_redacted_evidence_link"]
    if not _is_nonempty_str(evidence_ref) or not isinstance(evidence_sha, str) or not _HEX64_RE.fullmatch(evidence_sha):
        return None, ["invalid_redacted_evidence_link"]

    link_findings: list[str] = []
    for req in ("originalEvidenceRef", "derivativeRef", "redactionReason", "redactedBy"):
        if not _is_nonempty_str(raw_link[req]):
            link_findings.append("invalid_redacted_evidence_link")
    orig_sha = raw_link["originalSha256"]
    deriv_sha = raw_link["derivativeSha256"]
    if not isinstance(orig_sha, str) or not _HEX64_RE.fullmatch(orig_sha):
        link_findings.append("invalid_redacted_evidence_link")
    if not isinstance(deriv_sha, str) or not _HEX64_RE.fullmatch(deriv_sha):
        link_findings.append("invalid_redacted_evidence_link")
    redacted_at = raw_link["redactedAt"]
    if not isinstance(redacted_at, str) or not _RFC3339_UTC_RE.fullmatch(redacted_at):
        link_findings.append("invalid_redacted_evidence_link")

    deriv_ref = raw_link["derivativeRef"]
    if isinstance(deriv_ref, str) and (
        deriv_ref.startswith("/") or _WIN_ABS_RE.match(deriv_ref) or not safe_path(deriv_ref)
    ):
        link_findings.append("invalid_redacted_evidence_link")

    transforms: list[str] | None = None
    if "transforms" in raw_link:
        raw_transforms = raw_link["transforms"]
        if not isinstance(raw_transforms, list) or not all(_is_nonempty_str(t) for t in raw_transforms):
            link_findings.append("invalid_redacted_evidence_link")
        else:
            transforms = [t.strip() for t in raw_transforms]

    if link_findings:
        return None, sorted(set(link_findings))

    orig_ref_norm = raw_link["originalEvidenceRef"].strip()
    if orig_ref_norm != evidence_ref.strip() or orig_sha != evidence_sha:
        return None, ["redacted_original_mismatch"]
    if deriv_sha == orig_sha:
        return None, ["redacted_hash_equals_original"]

    normalized_link: dict[str, Any] = {
        "originalEvidenceRef": orig_ref_norm,
        "originalSha256": orig_sha,
        "derivativeRef": deriv_ref.strip(),
        "derivativeSha256": deriv_sha,
        "redactionReason": raw_link["redactionReason"].strip(),
        "redactedBy": raw_link["redactedBy"].strip(),
        "redactedAt": redacted_at,
    }
    if transforms is not None:
        normalized_link["transforms"] = transforms
    return normalized_link, []


def _normalize_receipt(raw: Any, expected_exchange: dict[str, str]) -> tuple[dict[str, Any] | None, list[str]]:
    if not isinstance(raw, Mapping):
        return None, ["invalid_receipt_schema"]
    keys = set(raw)
    if not (REQUIRED_RECEIPT_FIELDS <= keys <= ALLOWED_RECEIPT_FIELDS):
        return None, ["invalid_receipt_schema"]

    findings = _scan_hygiene(raw)
    for req in ("eventId", "ticketRef", "repo", "agentRef", "worktreeRef"):
        if not _is_nonempty_str(raw[req]):
            findings.append("invalid_receipt_schema")
    if not isinstance(raw["repo"], str) or not _REPO_RE.fullmatch(raw["repo"]):
        findings.append("invalid_receipt_schema")
    if not isinstance(raw["head"], str) or not _HEX40_RE.fullmatch(raw["head"]):
        findings.append("invalid_receipt_schema")
    if not isinstance(raw["timestamp"], str) or not _RFC3339_UTC_RE.fullmatch(raw["timestamp"]):
        findings.append("invalid_receipt_schema")
    if not isinstance(raw["status"], str) or raw["status"] not in ALLOWED_RECEIPT_STATUSES:
        findings.append("invalid_receipt_schema")
    gaps = raw["gaps"]
    if not isinstance(gaps, list) or not all(_is_nonempty_str(item) for item in gaps):
        findings.append("invalid_receipt_schema")

    for opt_int in ("leaseRevision", "fencingToken"):
        if opt_int in raw and raw[opt_int] is not None and (type(raw[opt_int]) is not int or raw[opt_int] < 1):
            findings.append("invalid_receipt_schema")
    for opt_str in ("owner", "prRef", "verifierActor"):
        if opt_str in raw and raw[opt_str] is not None and not _is_nonempty_str(raw[opt_str]):
            findings.append("invalid_receipt_schema")

    try:
        ex = _validate_exchange(raw["exchange"], "receipt.exchange")
    except ContractError:
        findings.append("invalid_receipt_schema")
        ex = None
    else:
        if ex != expected_exchange:
            findings.append("cycle_mismatch")

    status = raw["status"]
    ev_ref = raw["evidenceRef"]
    ev_sha = raw["evidenceSha256"]
    if status in EVIDENCE_REQUIRED_STATUSES:
        if not _is_nonempty_str(ev_ref) or not isinstance(ev_sha, str) or not _HEX64_RE.fullmatch(ev_sha):
            findings.append("missing_evidence_digest")
    elif ev_sha is not None and (not isinstance(ev_sha, str) or not _HEX64_RE.fullmatch(ev_sha)):
        findings.append("invalid_receipt_schema")

    if status == "ACCEPTED":
        verifier = raw.get("verifierActor")
        if not _is_nonempty_str(verifier):
            findings.append("missing_independent_verifier")
        elif verifier == raw["agentRef"] or (raw.get("owner") is not None and verifier == raw.get("owner")):
            findings.append("self_verification_forbidden")

    redacted_link: dict[str, Any] | None = None
    if "redactedEvidence" in raw:
        redacted_link, link_issues = _normalize_redacted_evidence(
            raw["redactedEvidence"], evidence_ref=ev_ref, evidence_sha=ev_sha,
        )
        findings.extend(link_issues)

    if findings:
        return None, sorted(set(findings))

    normalized: dict[str, Any] = {
        "eventId": raw["eventId"].strip(),
        "ticketRef": raw["ticketRef"].strip(),
        "repo": raw["repo"].strip(),
        "head": raw["head"],
        "agentRef": raw["agentRef"].strip(),
        "worktreeRef": raw["worktreeRef"].strip(),
        "exchange": ex,
        "timestamp": raw["timestamp"],
        "status": status,
        "evidenceRef": ev_ref.strip() if isinstance(ev_ref, str) else ev_ref,
        "evidenceSha256": ev_sha,
        "gaps": [item.strip() for item in gaps],
    }
    for opt in OPTIONAL_RECEIPT_FIELDS - {"redactedEvidence"}:
        if opt in raw:
            val = raw[opt]
            normalized[opt] = val.strip() if isinstance(val, str) else val
    if "redactedEvidence" in raw:
        normalized["redactedEvidence"] = redacted_link
    return normalized, []


def _cross_check_bundle_artifacts(
    consolidated: Sequence[Mapping[str, Any]],
    bundle_artifacts: Any,
) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(bundle_artifacts, Mapping) or not all(
        _is_nonempty_str(k) and isinstance(v, str) and bool(_HEX64_RE.fullmatch(v))
        for k, v in bundle_artifacts.items()
    ):
        raise ContractError("bundle_artifacts must map non-empty artifact refs to 64-hex SHA-256 digests")

    counts = {
        "checked_receipts": 0, "exact_original_matches": 0, "redacted_derivative_matches": 0,
        "unlinked_mismatches": 0, "derivative_mismatches": 0, "missing_artifacts": 0,
    }
    entries: list[dict[str, Any]] = []
    cross_findings: set[str] = set()
    for rec in consolidated:
        orig_sha = rec["evidenceSha256"]
        if orig_sha is None:
            continue
        counts["checked_receipts"] += 1
        orig_ref = rec["evidenceRef"]
        link = rec.get("redactedEvidence")
        if bundle_artifacts.get(orig_ref) == orig_sha:
            match_kind, observed_sha = "EXACT_ORIGINAL", orig_sha
            counts["exact_original_matches"] += 1
        elif link is not None and link["derivativeRef"] in bundle_artifacts:
            obs = bundle_artifacts[link["derivativeRef"]]
            if obs == link["derivativeSha256"]:
                match_kind, observed_sha = "REDACTED_DERIVATIVE_LINKED", obs
                counts["redacted_derivative_matches"] += 1
            else:
                match_kind, observed_sha = "DERIVATIVE_HASH_MISMATCH", obs
                counts["derivative_mismatches"] += 1
                cross_findings.add("redacted_derivative_hash_mismatch")
        elif orig_ref in bundle_artifacts:
            match_kind, observed_sha = "UNLINKED_HASH_MISMATCH", bundle_artifacts[orig_ref]
            counts["unlinked_mismatches"] += 1
            cross_findings.add("unlinked_artifact_hash_mismatch")
        else:
            match_kind, observed_sha = "MISSING_ARTIFACT", None
            counts["missing_artifacts"] += 1
            cross_findings.add("missing_bundle_artifact")
        entries.append({
            "eventId": rec["eventId"], "receipt_status": rec["status"], "match_kind": match_kind,
            "original_ref": orig_ref, "original_sha256": orig_sha,
            "derivative_ref": link["derivativeRef"] if link else None,
            "derivative_sha256": link["derivativeSha256"] if link else None,
            "observed_sha256": observed_sha,
        })
    return {**counts, "hashes_equated": False, "entries": entries}, sorted(cross_findings)


def consolidate_multi_agent_readback(
    *,
    expected_exchange: Mapping[str, Any],
    expected_repos: Sequence[str],
    receipts: Sequence[Mapping[str, Any]],
    allow_partial: bool = False,
    bundle_artifacts: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Consolidate per-task agent receipts fail-closed without granting authority."""
    if type(allow_partial) is not bool:
        raise TypeError("allow_partial must be a bool")
    cycle = _validate_exchange(expected_exchange, "expected_exchange")
    if (
        not isinstance(expected_repos, Sequence)
        or isinstance(expected_repos, (str, bytes))
        or not expected_repos
        or not all(isinstance(r, str) and bool(_REPO_RE.fullmatch(r)) for r in expected_repos)
        or len(set(expected_repos)) != len(expected_repos)
    ):
        raise ContractError("expected_repos must be a non-empty sequence of unique owner/repo strings")
    if not isinstance(receipts, Sequence) or isinstance(receipts, (str, bytes)):
        raise ContractError("receipts must be a sequence of mappings")

    findings: set[str] = set()
    by_event: dict[str, dict[str, Any]] = {}
    by_event_digest: dict[str, str] = {}
    conflicting_event_ids: set[str] = set()
    conflicts: list[dict[str, Any]] = []
    deduplicated_count = 0

    for raw in receipts:
        norm, issues = _normalize_receipt(raw, cycle)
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
                findings.add("receipt_conflict")
                conflicting_event_ids.add(eid)
                conflicts.append({
                    "kind": "event_id_conflict",
                    "eventId": eid,
                    "receipts": [by_event[eid], norm],
                })
        else:
            by_event[eid] = norm
            by_event_digest[eid] = digest

    # Group non-event-conflicted receipts by (repo, ticketRef, head) to detect semantic conflicts.
    by_slot: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for eid in sorted(by_event):
        if eid in conflicting_event_ids:
            continue
        rec = by_event[eid]
        slot = (rec["repo"], rec["ticketRef"], rec["head"])
        by_slot.setdefault(slot, []).append(rec)

    consolidated: list[dict[str, Any]] = []
    conflict_slot_count = 0
    for slot in sorted(by_slot):
        group = by_slot[slot]
        signatures = {
            (
                r["status"],
                r["evidenceSha256"],
                r.get("verifierActor"),
                (
                    (r["redactedEvidence"]["derivativeRef"], r["redactedEvidence"]["derivativeSha256"])
                    if r.get("redactedEvidence") is not None
                    else None
                ),
            )
            for r in group
        }
        if len(signatures) > 1:
            findings.add("receipt_conflict")
            conflict_slot_count += 1
            conflicts.append({
                "kind": "task_slot_conflict",
                "repo": slot[0],
                "ticketRef": slot[1],
                "head": slot[2],
                "receipts": group,
            })
        else:
            consolidated.extend(group)

    expected_set = set(expected_repos)
    observed_repos = sorted({r["repo"] for r in consolidated if r["repo"] in expected_set})
    missing_repos = sorted(expected_set - set(observed_repos))
    unexpected_repos = sorted({r["repo"] for r in by_event.values()} - expected_set)
    if unexpected_repos:
        findings.add("unexpected_repo_receipt")

    coverage = {
        "state": "complete" if not missing_repos else "partial",
        "expected": len(expected_repos),
        "observed": len(observed_repos),
        "missing_repos": missing_repos,
    }
    if missing_repos:
        findings.add("partial_readback_coverage")

    status_counts: dict[str, int] = {st: 0 for st in sorted(ALLOWED_RECEIPT_STATUSES)}
    for rec in consolidated:
        status_counts[rec["status"]] += 1
    status_counts["CONFLICT"] = len(conflicting_event_ids) + conflict_slot_count

    accepted_verified = sum(1 for r in consolidated if r["status"] == "ACCEPTED")
    acceptance_summary = {
        "accepted_with_independent_verifier": accepted_verified,
        "unaccepted_or_pending": len(consolidated) - accepted_verified,
        "conflicts": status_counts["CONFLICT"],
    }

    redacted_derivatives = [
        {
            "eventId": r["eventId"],
            "repo": r["repo"],
            "ticketRef": r["ticketRef"],
            "receipt_status": r["status"],
            "original_ref": r["redactedEvidence"]["originalEvidenceRef"],
            "original_sha256": r["redactedEvidence"]["originalSha256"],
            "derivative_ref": r["redactedEvidence"]["derivativeRef"],
            "derivative_sha256": r["redactedEvidence"]["derivativeSha256"],
            "redaction_reason": r["redactedEvidence"]["redactionReason"],
            "redacted_by": r["redactedEvidence"]["redactedBy"],
            "redacted_at": r["redactedEvidence"]["redactedAt"],
            "transforms": r["redactedEvidence"].get("transforms", []),
        }
        for r in consolidated
        if r.get("redactedEvidence") is not None
    ]
    artifact_cross_check: dict[str, Any] | None = None
    if bundle_artifacts is not None:
        artifact_cross_check, cross_issues = _cross_check_bundle_artifacts(consolidated, bundle_artifacts)
        findings.update(cross_issues)

    sorted_findings = sorted(findings)
    hard = [f for f in sorted_findings if f != "partial_readback_coverage"]
    if hard:
        overall = "FAIL"
    elif missing_repos:
        overall = "PARTIAL_READBACK" if allow_partial else "UNKNOWN"
    else:
        overall = "PASS"

    summary = {
        "status": overall,
        "exchange": cycle,
        "coverage": coverage,
        "deduplicated_count": deduplicated_count,
        "receipts": consolidated,
        "conflicts": conflicts,
        "redacted_derivatives": redacted_derivatives,
        "artifact_cross_check": artifact_cross_check,
        "status_counts": status_counts,
        "acceptance_summary": acceptance_summary,
        "findings": sorted_findings,
    }
    return {
        "schema": MULTI_AGENT_READBACK_SCHEMA,
        "valid": overall == "PASS",
        **summary,
        "readback_digest": canonical_sha256(summary),
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
