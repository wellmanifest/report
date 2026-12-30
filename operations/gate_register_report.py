# SPDX-License-Identifier: Apache-2.0
"""Fail-closed verifier and Markdown renderer for Atlas gate registers.

Validates ``atlas.gate-register/v1-draft`` and ``atlas.gate-register/v1``
documents, enforces non-authoritative boundaries, verifies unique gate IDs,
dependency references, acyclicity, and transitive dependency closure (no
downstream ``PASS``/``READY``/``ACCEPTED`` gate may depend on an unsatisfied
upstream gate), redacts hygiene violations, and renders deterministic read-only
Markdown without granting execution or acceptance authority.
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

ALLOWED_GATE_REGISTER_SCHEMAS = frozenset(
    {"atlas.gate-register/v1-draft", "atlas.gate-register/v1"}
)
GATE_REGISTER_REPORT_SCHEMA = "wellmanifest.report/gate-register-markdown/v1"
AUTHORITY = "observation_only_no_execution_grant"
_GATE_ID_RE = re.compile(r"^G\d{2,4}$")
_REPO_RE = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")
_STATUS_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_PASS_STATUSES = frozenset({"PASS", "READY", "ACCEPTED"})
_ALLOWED_STATUS_PREFIXES = (
    "PASS",
    "HOLD",
    "FAIL",
    "UNKNOWN",
    "DEFERRED",
    "NOT_RUN",
    "READY",
    "ACCEPTED",
)
_HYGIENE_CODES = frozenset(
    {"host_path_leak", "secret_pattern_detected", "payment_card_pan_forbidden"}
)
_CATEGORY_KEYS = (
    "pass_source",
    "pass_accepted",
    "hold",
    "fail",
    "unknown",
    "deferred",
    "not_run",
)


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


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


def _has_allowed_status_prefix(status: str) -> bool:
    return any(
        status == prefix or status.startswith(f"{prefix}_")
        for prefix in _ALLOWED_STATUS_PREFIXES
    )


def _classify_status(status: str) -> str:
    if status in _PASS_STATUSES:
        return "pass_accepted"
    if status == "PASS" or status.startswith("PASS_"):
        return "pass_source"
    if status == "HOLD" or status.startswith("HOLD_"):
        return "hold"
    if status == "FAIL" or status.startswith("FAIL_"):
        return "fail"
    if status == "UNKNOWN" or status.startswith("UNKNOWN_"):
        return "unknown"
    if status == "NOT_RUN" or status.startswith("NOT_RUN_"):
        return "not_run"
    return "deferred"


def _validate_gates(
    raw_gates: Any, errors: list[str]
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    if not isinstance(raw_gates, list) or not raw_gates:
        errors.append("RPT-GATE-001: gates must be a non-empty list")
        return [], {}

    parsed: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for idx, gate in enumerate(raw_gates):
        if not isinstance(gate, Mapping):
            errors.append(f"RPT-GATE-001: gates[{idx}] must be a mapping")
            continue
        gid = gate.get("id")
        if not isinstance(gid, str) or _GATE_ID_RE.fullmatch(gid) is None:
            errors.append(f"RPT-GATE-001: gates[{idx}].id is invalid")
            continue
        if gid in by_id:
            errors.append(f"RPT-GATE-001: duplicate gate id {gid}")
            continue

        title = gate.get("title")
        repo = gate.get("responsible_repo")
        status = gate.get("status")
        evidence = gate.get("observed_evidence")
        cond = gate.get("acceptance_condition")
        deps = gate.get("dependencies")

        if not _is_nonempty_str(title):
            errors.append(f"RPT-GATE-001: {gid}.title must be non-empty str")
        if not isinstance(repo, str) or _REPO_RE.fullmatch(repo) is None:
            errors.append(f"RPT-GATE-001: {gid}.responsible_repo must be owner/repo")
        if (
            not isinstance(status, str)
            or _STATUS_RE.fullmatch(status) is None
            or not _has_allowed_status_prefix(status)
        ):
            errors.append(f"RPT-GATE-001: {gid}.status is invalid")
        if not _is_nonempty_str(evidence):
            errors.append(f"RPT-GATE-001: {gid}.observed_evidence must be non-empty str")
        if not _is_nonempty_str(cond):
            errors.append(f"RPT-GATE-001: {gid}.acceptance_condition must be non-empty str")

        deps_out: list[str] = []
        if not isinstance(deps, list):
            errors.append(f"RPT-GATE-001: {gid}.dependencies must be a list")
        else:
            for dep in deps:
                if not isinstance(dep, str) or _GATE_ID_RE.fullmatch(dep) is None:
                    errors.append(f"RPT-GATE-001: {gid}.dependencies contains invalid id")
                elif dep == gid:
                    errors.append(f"RPT-GATE-001: {gid} cannot depend on itself")
                else:
                    deps_out.append(dep)

        row = {
            "id": gid,
            "title": title if isinstance(title, str) else "",
            "responsible_repo": repo if isinstance(repo, str) else "",
            "status": status if isinstance(status, str) else "",
            "dependencies": sorted(set(deps_out)),
            "observed_evidence": evidence if isinstance(evidence, str) else "",
            "acceptance_condition": cond if isinstance(cond, str) else "",
        }
        parsed.append(row)
        by_id[gid] = row

    parsed.sort(key=lambda item: item["id"])
    return parsed, by_id


def _validate_dependency_graph(
    by_id: Mapping[str, dict[str, Any]], errors: list[str]
) -> list[str]:
    for gid, gate in sorted(by_id.items()):
        for dep in gate["dependencies"]:
            if dep not in by_id:
                errors.append(f"RPT-GATE-001: unknown dependency {dep} referenced by {gid}")

    # 3-color DFS cycle detection: 0=unvisited, 1=visiting, 2=done
    color: dict[str, int] = {gid: 0 for gid in by_id}
    cycle_found = False

    def _visit(node: str) -> None:
        nonlocal cycle_found
        color[node] = 1
        for dep in by_id[node]["dependencies"]:
            if dep not in by_id:
                continue
            if color[dep] == 1:
                cycle_found = True
            elif color[dep] == 0:
                _visit(dep)
        color[node] = 2

    for gid in sorted(by_id):
        if color[gid] == 0:
            _visit(gid)
    if cycle_found:
        errors.append("RPT-GATE-001: dependency cycle detected")
        return []

    def _transitive_deps(node: str) -> set[str]:
        seen: set[str] = set()
        stack = list(by_id[node]["dependencies"])
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in by_id:
                continue
            seen.add(cur)
            stack.extend(by_id[cur]["dependencies"])
        return seen

    blocked: list[str] = []
    for gid in sorted(by_id):
        gate = by_id[gid]
        trans = _transitive_deps(gid)
        unsatisfied = sorted(dep for dep in trans if by_id[dep]["status"] not in _PASS_STATUSES)
        if unsatisfied:
            blocked.append(gid)
            if gate["status"] in _PASS_STATUSES:
                for dep in unsatisfied:
                    errors.append(
                        f"RPT-GATE-001: gate {gid} claims {gate['status']}"
                        f" while dependency {dep} is {by_id[dep]['status']}"
                    )
    return blocked


def _render_markdown(
    *,
    status: str,
    valid: bool,
    as_of: str | None,
    purpose: str | None,
    source_digest: str | None,
    counts: Mapping[str, int],
    blocked: list[str],
    gates: list[dict[str, Any]],
    findings: list[str],
    redact: bool,
) -> str:
    counts_str = " ".join(f"{key}={counts[key]}" for key in _CATEGORY_KEYS)
    blocked_str = ", ".join(blocked) if blocked else "-"
    lines = [
        "# Atlas Gate Register Report",
        "",
        f"- `status`: `{status}` | `valid`: `{_md_cell(valid)}` | `gate_count`: {len(gates)}",
        f"- `as_of`: `{_md_cell(as_of, redact=redact)}` | `purpose`: `{_md_cell(purpose, redact=redact)}`",
        f"- `source_register_digest`: `{_md_cell(source_digest, redact=redact)}`",
        f"- `counts_by_category`: {counts_str}",
        f"- `blocked_gate_ids`: {blocked_str}",
        "",
        "## Gates",
        "",
    ]
    if gates:
        lines.extend(
            [
                "| ID | Title | Repository | Status | Dependencies | Observed Evidence |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for gate in gates:
            deps_cell = ", ".join(gate["dependencies"]) if gate["dependencies"] else "-"
            cols = (
                f"`{_md_cell(gate['id'], redact=redact)}`",
                _md_cell(gate["title"], redact=redact),
                f"`{_md_cell(gate['responsible_repo'], redact=redact)}`",
                f"`{_md_cell(gate['status'], redact=redact)}`",
                deps_cell if not redact else ("<redacted>" if gate["dependencies"] else "-"),
                _md_cell(gate["observed_evidence"], redact=redact),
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
            "- `production_gate`: `HOLD`",
        ]
    )
    return "\n".join(lines) + "\n"


def render_gate_register_report(register: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an Atlas gate register fail-closed and render read-only Markdown."""
    sec_findings: list[str] = []
    _scan_payload(register if isinstance(register, Mapping) else {"payload": register}, sec_findings)
    unique_sec = sorted(set(sec_findings))
    has_hygiene = any(code in _HYGIENE_CODES for code in unique_sec)

    v_findings = [f"RPT-HYGIENE-001: Hygiene finding: {code}" for code in unique_sec]
    gates: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    blocked: list[str] = []
    counts = {key: 0 for key in _CATEGORY_KEYS}
    source_digest: str | None = None
    as_of: str | None = None
    purpose: str | None = None

    if not isinstance(register, Mapping):
        v_findings.append("RPT-GATE-001: register must be a mapping")
    else:
        try:
            source_digest = _canonical_sha256(register)
        except (TypeError, ValueError):
            v_findings.append("RPT-GATE-001: register payload is not canonical JSON")

        if register.get("schema") not in ALLOWED_GATE_REGISTER_SCHEMAS:
            v_findings.append("RPT-GATE-001: unsupported gate register schema")
        if register.get("execution_authority") is not False:
            v_findings.append("RPT-GATE-001: execution_authority must be false")
        if register.get("auto_import") is not False:
            v_findings.append("RPT-GATE-001: auto_import must be false")
        if register.get("production_gate") != "HOLD":
            v_findings.append("RPT-GATE-001: production_gate must be HOLD")

        raw_as_of = register.get("as_of")
        if _is_nonempty_str(raw_as_of):
            as_of = raw_as_of.strip()
        else:
            v_findings.append("RPT-GATE-001: as_of must be non-empty str")

        raw_purpose = register.get("purpose")
        if _is_nonempty_str(raw_purpose):
            purpose = raw_purpose.strip()
        else:
            v_findings.append("RPT-GATE-001: purpose must be non-empty str")

        gates, by_id = _validate_gates(register.get("gates"), v_findings)
        if by_id:
            blocked = _validate_dependency_graph(by_id, v_findings)
        for gate in gates:
            if (
                gate["status"]
                and _STATUS_RE.fullmatch(gate["status"]) is not None
                and _has_allowed_status_prefix(gate["status"])
            ):
                counts[_classify_status(gate["status"])] += 1

    v_findings = sorted(set(v_findings))
    valid = not v_findings
    status = "HOLD" if valid else "FAIL"
    safe_digest = None if has_hygiene else source_digest
    markdown = _render_markdown(
        status=status,
        valid=valid,
        as_of=as_of,
        purpose=purpose,
        source_digest=safe_digest,
        counts=counts,
        blocked=[] if has_hygiene else blocked,
        gates=gates,
        findings=v_findings,
        redact=has_hygiene,
    )
    return {
        "schema": GATE_REGISTER_REPORT_SCHEMA,
        "valid": valid,
        "status": status,
        "gate_count": len(gates),
        "counts_by_category": counts,
        "blocked_gate_ids": [] if has_hygiene else blocked,
        "source_register_digest": safe_digest,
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
