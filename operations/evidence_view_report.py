# SPDX-License-Identifier: Apache-2.0
"""Fail-closed validator and Markdown renderer for URI Bus evidence metadata views.

Consumes ``uritime.uribus.evidence-metadata-view/v1`` payloads, verifies canonical
SHA-256 digest, authority boundaries, entry schemas, counts, ambiguity/capability
projections, and status consistency, redacts sensitive payloads on hygiene hits,
and renders a deterministic read-only Markdown report without granting authority.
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

URIBUS_EVIDENCE_VIEW_SCHEMA = "uritime.uribus.evidence-metadata-view/v1"
EVIDENCE_VIEW_REPORT_SCHEMA = "wellmanifest.report/evidence-view-markdown/v1"
AUTHORITY = "observation_only_no_execution_grant"
QUALIFICATION_STATES: tuple[str, ...] = (
    "declared",
    "source_tested",
    "native_tested",
    "unknown_or_not_run",
    "independent_acceptance",
)
FRESHNESS_STATES: tuple[str, ...] = ("fresh", "stale", "unknown")
_ALLOWED_VIEW_STATUSES = frozenset({"READY", "HOLD", "FAIL"})
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$")
_URI_NS_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://[^\s]+|urn:[a-z0-9][a-z0-9-]{0,31}:[^\s]+)$"
)
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)
_BOOL_FALSE_FIELDS = (
    "grants_execution_authority",
    "execution_allowed",
    "auto_import",
    "acceptance_granted",
)


def _is_non_neg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_bounded_text(value: Any, *, max_len: int = 256) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= max_len
        and not any(ord(ch) < 32 for ch in value)
    )


def _md_cell(value: Any, *, redact: bool = False) -> str:
    if redact:
        return "<redacted>"
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def _validate_digest(view: Mapping[str, Any], errors: list[str]) -> str | None:
    raw_digest = view.get("view_digest")
    if not isinstance(raw_digest, str) or not _SHA256_RE.fullmatch(raw_digest):
        errors.append("RPT-EVIDENCE-001: view_digest must match sha256:<64 hex>")
        return None
    unsigned = {k: v for k, v in view.items() if k != "view_digest"}
    try:
        encoded = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError):
        errors.append("RPT-EVIDENCE-001: view payload is not canonical JSON")
        return None
    if raw_digest != "sha256:" + hashlib.sha256(encoded).hexdigest():
        errors.append("RPT-EVIDENCE-001: view_digest does not match canonical payload")
    return raw_digest


def _validate_string_list(
    value: Any, label: str, errors: list[str], *, require_nonempty: bool = False
) -> list[str] | None:
    if not isinstance(value, list):
        errors.append(f"RPT-EVIDENCE-001: {label} must be a list of strings")
        return None
    for idx, item in enumerate(value):
        if not isinstance(item, str) or (require_nonempty and not item.strip()):
            kind = "non-empty string" if require_nonempty else "string"
            errors.append(f"RPT-EVIDENCE-001: {label}[{idx}] must be a {kind}")
            return None
    return list(value)


def _validate_entries(
    view: Mapping[str, Any], errors: list[str]
) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, int], list[str], list[str]]:
    raw_entries = view.get("entries")
    counts_s = {s: 0 for s in QUALIFICATION_STATES}
    counts_f = {s: 0 for s in FRESHNESS_STATES}
    if not isinstance(raw_entries, list):
        errors.append("RPT-EVIDENCE-001: entries must be a list")
        return [], counts_s, counts_f, [], []

    rows: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], set[tuple[str | None, str]]] = {}
    all_caps: set[str] = set()
    for idx, entry in enumerate(raw_entries):
        if not isinstance(entry, Mapping):
            errors.append(f"RPT-EVIDENCE-001: entries[{idx}] must be a mapping")
            continue
        src, ver = entry.get("source_identity"), entry.get("schema_version")
        scope, ns = entry.get("scope"), entry.get("uri_namespace")
        rev, digest = entry.get("observed_revision"), entry.get("evidence_digest")
        q_state, fresh = entry.get("qualification_state"), entry.get("freshness")

        ok = True
        for name, val in (("source_identity", src), ("schema_version", ver), ("scope", scope)):
            if not _is_bounded_text(val):
                errors.append(f"RPT-EVIDENCE-001: entries[{idx}].{name} is invalid")
                ok = False
        if not isinstance(ns, str) or _URI_NS_RE.fullmatch(ns) is None:
            errors.append(f"RPT-EVIDENCE-001: entries[{idx}].uri_namespace is invalid")
            ok = False
        if rev is not None and (not isinstance(rev, str) or _REVISION_RE.fullmatch(rev) is None):
            errors.append(f"RPT-EVIDENCE-001: entries[{idx}].observed_revision is invalid")
            ok = False
        if digest is not None and (not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None):
            errors.append(f"RPT-EVIDENCE-001: entries[{idx}].evidence_digest is invalid")
            ok = False
        if not isinstance(q_state, str) or q_state not in QUALIFICATION_STATES:
            errors.append(f"RPT-EVIDENCE-001: entries[{idx}].qualification_state is invalid")
            ok = False
        else:
            counts_s[q_state] += 1
        if not isinstance(fresh, str) or fresh not in FRESHNESS_STATES:
            errors.append(f"RPT-EVIDENCE-001: entries[{idx}].freshness is invalid")
            ok = False
        else:
            counts_f[fresh] += 1

        caps = _validate_string_list(
            entry.get("missing_capabilities"),
            f"entries[{idx}].missing_capabilities",
            errors,
            require_nonempty=True,
        )
        caps_out = sorted(set(caps)) if caps is not None else []
        if caps is None:
            ok = False
        if ok:
            by_key.setdefault((src, ns), set()).add((rev, ver))
            all_caps.update(caps_out)
        rows.append(
            {
                "source_identity": src if isinstance(src, str) else "",
                "uri_namespace": ns if isinstance(ns, str) else "",
                "scope": scope if isinstance(scope, str) else "",
                "schema_version": ver if isinstance(ver, str) else "",
                "observed_revision": rev if isinstance(rev, str) else None,
                "qualification_state": q_state if isinstance(q_state, str) else "",
                "freshness": fresh if isinstance(fresh, str) else "",
                "missing_capabilities": caps_out,
                "evidence_digest": digest if isinstance(digest, str) else None,
            }
        )

    rows.sort(
        key=lambda r: (
            r["source_identity"],
            r["uri_namespace"],
            r["scope"],
            r["schema_version"],
            r["observed_revision"] or "",
        )
    )
    ambig = sorted(f"{s}::{n}" for (s, n), vs in by_key.items() if len(vs) > 1)
    return rows, counts_s, counts_f, ambig, sorted(all_caps)


def _validate_counts_mapping(
    raw: Any, label: str, expected: Mapping[str, int], errors: list[str]
) -> None:
    if not isinstance(raw, Mapping):
        errors.append(f"RPT-EVIDENCE-001: {label} must be a mapping")
        return
    if set(raw.keys()) != set(expected.keys()):
        errors.append(f"RPT-EVIDENCE-001: {label} keys do not match expected schema")
        return
    for key, exp_val in expected.items():
        val = raw.get(key)
        if not _is_non_neg_int(val):
            errors.append(f"RPT-EVIDENCE-001: {label}.{key} must be non-negative int")
        elif val != exp_val:
            errors.append(f"RPT-EVIDENCE-001: {label}.{key} mismatches entries count")


def _validate_status_consistency(
    raw_status: str,
    upstream_valid: bool,
    upstream_findings: list[str],
    entry_len: int,
    counts_s: Mapping[str, int],
    counts_f: Mapping[str, int],
    ambig: list[str],
    caps: list[str],
    errors: list[str],
) -> None:
    if raw_status == "READY":
        checks = (
            (upstream_valid is True, "READY status requires valid=true"),
            (entry_len > 0, "READY status requires entries"),
            (not upstream_findings, "READY status requires empty findings"),
            (counts_s["unknown_or_not_run"] == 0, "READY status forbids unknown_or_not_run entries"),
            (counts_f["stale"] == 0, "READY status forbids stale entries"),
            (not ambig, "READY status forbids ambiguous_mappings"),
            (not caps, "READY status forbids missing_capabilities"),
        )
        for ok, msg in checks:
            if not ok:
                errors.append(f"RPT-EVIDENCE-001: {msg}")
    elif raw_status == "HOLD":
        has_reason = (
            entry_len == 0
            or bool(upstream_findings)
            or counts_s["unknown_or_not_run"] > 0
            or counts_f["stale"] > 0
            or bool(ambig)
            or bool(caps)
        )
        if not has_reason:
            errors.append("RPT-EVIDENCE-001: HOLD status requires a holding condition")
        exp_valid = (not upstream_findings) and entry_len > 0
        if upstream_valid is not exp_valid:
            errors.append(f"RPT-EVIDENCE-001: HOLD status requires valid={str(exp_valid).lower()}")
    elif raw_status == "FAIL":
        if upstream_valid is not False:
            errors.append("RPT-EVIDENCE-001: FAIL status requires valid=false")
        if not upstream_findings:
            errors.append("RPT-EVIDENCE-001: FAIL status requires non-empty findings")


def _md_bullet_section(title: str, items: list[str], *, redact: bool) -> list[str]:
    lines = ["", f"## {title}", ""]
    if items:
        lines.extend(f"- `{_md_cell(item, redact=redact)}`" for item in items)
    else:
        lines.append("_none_")
    return lines


def _render_markdown(
    *,
    status: str,
    valid: bool,
    view_status: str,
    upstream_valid: bool | None,
    entry_count: int,
    excluded_scope_count: int,
    source_digest: str | None,
    counts_s: Mapping[str, int],
    counts_f: Mapping[str, int],
    rows: list[dict[str, Any]],
    ambig: list[str],
    caps: list[str],
    all_findings: list[str],
    redact: bool,
) -> str:
    state_str = " ".join(f"{s}={counts_s[s]}" for s in QUALIFICATION_STATES)
    fresh_str = " ".join(f"{s}={counts_f[s]}" for s in FRESHNESS_STATES)
    up_cell = "-" if upstream_valid is None else _md_cell(upstream_valid)
    lines = [
        "# URI Bus Evidence Metadata View Report",
        "",
        (
            f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}`"
            f" | `view_status`: `{view_status}` | `upstream_valid`: `{up_cell}`"
        ),
        f"- `entry_count`: {entry_count} | `excluded_scope_count`: {excluded_scope_count}",
        f"- `source_view_digest`: `{_md_cell(source_digest, redact=redact)}`",
        f"- `qualification_states`: {state_str}",
        f"- `freshness`: {fresh_str}",
        "",
        "## Entries",
        "",
    ]
    if rows:
        lines.extend(
            [
                "| Source | Namespace | Scope | Schema | Revision"
                " | Qualification | Freshness | Missing Capabilities |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for r in rows:
            rc = r["missing_capabilities"]
            caps_txt = "<redacted>" if (redact and rc) else (", ".join(rc) if rc else "-")
            cols = (
                f"`{_md_cell(r['source_identity'], redact=redact)}`",
                f"`{_md_cell(r['uri_namespace'], redact=redact)}`",
                f"`{_md_cell(r['scope'], redact=redact)}`",
                f"`{_md_cell(r['schema_version'], redact=redact)}`",
                f"`{_md_cell(r['observed_revision'], redact=redact)}`",
                f"`{_md_cell(r['qualification_state'], redact=redact)}`",
                f"`{_md_cell(r['freshness'], redact=redact)}`",
                caps_txt,
            )
            lines.append("| " + " | ".join(cols) + " |")
    else:
        lines.append("_none_")

    lines.extend(_md_bullet_section("Ambiguous Mappings", ambig, redact=redact))
    lines.extend(_md_bullet_section("Missing Capabilities", caps, redact=redact))
    lines.extend(_md_bullet_section("Findings", all_findings, redact=False))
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
            "- `production_gate`: `HOLD`",
        ]
    )
    return "\n".join(lines) + "\n"


def render_evidence_view_report(view: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a URI Bus evidence metadata view fail-closed and render Markdown."""
    sec_findings: list[str] = []
    _scan_payload(view if isinstance(view, Mapping) else {"payload": view}, sec_findings)
    unique_sec = sorted(set(sec_findings))
    has_hygiene = any(code in _HYGIENE_CODES for code in unique_sec)

    v_findings = [f"RPT-HYGIENE-001: Hygiene finding: {code}" for code in unique_sec]
    rows: list[dict[str, Any]] = []
    counts_s = {s: 0 for s in QUALIFICATION_STATES}
    counts_f = {s: 0 for s in FRESHNESS_STATES}
    ambig: list[str] = []
    caps: list[str] = []
    up_findings: list[str] = []
    source_digest: str | None = None
    raw_status: str | None = None
    upstream_valid: bool | None = None
    excluded_count = 0

    if not isinstance(view, Mapping):
        v_findings.append("RPT-EVIDENCE-001: view must be a mapping")
    else:
        if view.get("schema") != URIBUS_EVIDENCE_VIEW_SCHEMA:
            v_findings.append(f"RPT-EVIDENCE-001: schema must be {URIBUS_EVIDENCE_VIEW_SCHEMA}")
        if view.get("authority") != AUTHORITY:
            v_findings.append(f"RPT-EVIDENCE-001: authority must be {AUTHORITY}")
        for flag in _BOOL_FALSE_FIELDS:
            if view.get(flag) is not False:
                v_findings.append(f"RPT-EVIDENCE-001: {flag} must be false")
        if view.get("production_gate") != "HOLD":
            v_findings.append("RPT-EVIDENCE-001: production_gate must be HOLD")

        source_digest = _validate_digest(view, v_findings)
        cand_status = view.get("status")
        if isinstance(cand_status, str) and cand_status in _ALLOWED_VIEW_STATUSES:
            raw_status = cand_status
        else:
            v_findings.append("RPT-EVIDENCE-001: status is invalid")
        cand_valid = view.get("valid")
        if isinstance(cand_valid, bool):
            upstream_valid = cand_valid
        else:
            v_findings.append("RPT-EVIDENCE-001: valid must be bool")

        raw_ec = view.get("entry_count")
        if not _is_non_neg_int(raw_ec):
            v_findings.append("RPT-EVIDENCE-001: entry_count must be non-negative int")
        raw_ex = view.get("excluded_scope_count")
        if _is_non_neg_int(raw_ex):
            excluded_count = raw_ex
        else:
            v_findings.append("RPT-EVIDENCE-001: excluded_scope_count must be non-negative int")

        parsed_f = _validate_string_list(view.get("findings"), "findings", v_findings)
        if parsed_f is not None:
            up_findings = parsed_f
        raw_ambig = _validate_string_list(
            view.get("ambiguous_mappings"), "ambiguous_mappings", v_findings, require_nonempty=True
        )
        raw_caps = _validate_string_list(
            view.get("missing_capabilities"),
            "missing_capabilities",
            v_findings,
            require_nonempty=True,
        )

        rows, counts_s, counts_f, ambig, caps = _validate_entries(view, v_findings)
        if _is_non_neg_int(raw_ec) and raw_ec != len(rows):
            v_findings.append("RPT-EVIDENCE-001: entry_count mismatches entries length")
        _validate_counts_mapping(view.get("counts_by_state"), "counts_by_state", counts_s, v_findings)
        _validate_counts_mapping(
            view.get("counts_by_freshness"), "counts_by_freshness", counts_f, v_findings
        )
        if raw_ambig is not None and sorted(raw_ambig) != ambig:
            v_findings.append("RPT-EVIDENCE-001: ambiguous_mappings mismatches entries projection")
        if raw_caps is not None and sorted(raw_caps) != caps:
            v_findings.append("RPT-EVIDENCE-001: missing_capabilities mismatches entries union")
        if raw_status is not None and upstream_valid is not None:
            _validate_status_consistency(
                raw_status, upstream_valid, up_findings, len(rows), counts_s, counts_f, ambig, caps, v_findings
            )

    v_findings = sorted(set(v_findings))
    valid = not v_findings
    status, view_status_out = (raw_status, raw_status) if valid and raw_status else ("FAIL", "invalid")
    safe_digest = None if has_hygiene else source_digest
    rendered_up = ["<redacted>"] * len(up_findings) if has_hygiene else up_findings
    markdown = _render_markdown(
        status=status,
        valid=valid,
        view_status=view_status_out,
        upstream_valid=upstream_valid,
        entry_count=len(rows),
        excluded_scope_count=excluded_count,
        source_digest=safe_digest,
        counts_s=counts_s,
        counts_f=counts_f,
        rows=rows,
        ambig=ambig,
        caps=caps,
        all_findings=sorted(rendered_up + v_findings),
        redact=has_hygiene,
    )
    return {
        "schema": EVIDENCE_VIEW_REPORT_SCHEMA,
        "valid": valid,
        "upstream_valid": upstream_valid,
        "status": status,
        "view_status": view_status_out,
        "source_view_digest": safe_digest,
        "entry_count": len(rows),
        "excluded_scope_count": excluded_count,
        "counts_by_state": counts_s,
        "counts_by_freshness": counts_f,
        "ambiguous_mappings": [] if has_hygiene else ambig,
        "missing_capabilities": [] if has_hygiene else caps,
        "validation_findings": v_findings,
        "markdown_digest": "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        "markdown": markdown,
        "authority": AUTHORITY,
        "grants_execution_authority": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
