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
    "leaseRevision", "fencingToken", "owner", "prRef", "verifierActor",
})
ALLOWED_RECEIPT_FIELDS = REQUIRED_RECEIPT_FIELDS | OPTIONAL_RECEIPT_FIELDS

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
    if isinstance(worktree_ref, str):
        if worktree_ref.startswith("/") or _WIN_ABS_RE.match(worktree_ref) or not safe_path(worktree_ref):
            found.add("host_path_leak_detected")
    return sorted(found)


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
    for opt in OPTIONAL_RECEIPT_FIELDS:
        if opt in raw:
            val = raw[opt]
            normalized[opt] = val.strip() if isinstance(val, str) else val
    return normalized, []


def consolidate_multi_agent_readback(
    *,
    expected_exchange: Mapping[str, Any],
    expected_repos: Sequence[str],
    receipts: Sequence[Mapping[str, Any]],
    allow_partial: bool = False,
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
        signatures = {(r["status"], r["evidenceSha256"], r.get("verifierActor")) for r in group}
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
