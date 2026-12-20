"""Terminal, JSON, and SARIF 2.1.0 reporters plus baseline fingerprinting helpers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from src.models import Finding, Severity

TOOL_NAME = "iac-auditor"
TOOL_VERSION = "0.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def _normalize_path(file_path: str) -> str:
    """Normalize path separators to forward slashes and strip redundant leading './'."""
    posix = file_path.replace("\\", "/")
    normalized = str(PurePosixPath(posix))
    return normalized


def _normalize_relative_path(file_path: str) -> str:
    """Return a stable normalized relative path string for fingerprinting."""
    candidate = Path(file_path)
    if candidate.is_absolute():
        try:
            rel = candidate.resolve().relative_to(Path.cwd().resolve())
            return _normalize_path(rel.as_posix())
        except (OSError, ValueError):
            return _normalize_path(candidate.as_posix())
    return _normalize_path(file_path)


def format_terminal(
    findings: list[Finding],
    score_info: dict[str, Any],
    baseline_suppressed: int = 0,
) -> str:
    """Format findings and heuristic score as plain terminal text."""
    lines: list[str] = []

    if not findings:
        lines.append("No findings detected.")
    else:
        for finding in findings:
            refs: list[str] = []
            if finding.cwe_id:
                refs.append(finding.cwe_id)
            if finding.cis_id:
                refs.append(f"CIS {finding.cis_id}")
            ref_str = ", ".join(refs) if refs else "-"
            location = f"{_normalize_path(finding.file_path)}:{finding.line}"
            lines.append(
                f"[{finding.severity.value}] {finding.rule_id} {location} "
                f"resource={finding.resource} ({ref_str})"
            )
            lines.append(f"  {finding.message}")

    counts = score_info.get("counts", {})
    total = len(findings)
    lines.append("")
    lines.append(
        f"Summary: {total} finding(s) "
        f"(CRITICAL={counts.get('CRITICAL', 0)}, "
        f"HIGH={counts.get('HIGH', 0)}, "
        f"MEDIUM={counts.get('MEDIUM', 0)}, "
        f"LOW={counts.get('LOW', 0)})"
    )
    score = float(score_info.get("score", 0.0))
    raw_score = float(score_info.get("raw_score", score))
    heuristic_note = str(
        score_info.get(
            "heuristic_note",
            "configurable prioritization heuristic (capped at 100)",
        )
    )
    lines.append(
        f"Risk Score: {score:.2f}/100 (raw={raw_score:.2f}; {heuristic_note})"
    )
    if baseline_suppressed > 0:
        lines.append(f"Baseline suppressed: {baseline_suppressed} finding(s)")

    return "\n".join(lines)


def format_json(
    findings: list[Finding],
    score_info: dict[str, Any],
    baseline_suppressed: int = 0,
) -> str:
    """Format findings, counts, and heuristic score as structured JSON."""
    payload: dict[str, Any] = {
        "tool": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
        },
        "score": float(score_info.get("score", 0.0)),
        "raw_score": float(score_info.get("raw_score", 0.0)),
        "heuristic_note": str(
            score_info.get(
                "heuristic_note",
                "configurable prioritization heuristic (capped at 100)",
            )
        ),
        "counts": dict(score_info.get("counts", {})),
        "baseline_suppressed": baseline_suppressed,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity.value,
                "file_path": _normalize_path(finding.file_path),
                "line": finding.line,
                "resource": finding.resource,
                "message": finding.message,
                "remediation": finding.remediation,
                "cwe_id": finding.cwe_id,
                "cis_id": finding.cis_id,
                "correlated_resources": list(finding.correlated_resources),
            }
            for finding in findings
        ],
    }
    return json.dumps(payload, indent=2)


def format_sarif(findings: list[Finding], tool_version: str = TOOL_VERSION) -> str:
    """Format findings as a SARIF 2.1.0 JSON document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        level = _SARIF_LEVEL[finding.severity]
        if finding.rule_id not in rules_by_id:
            tags = ["security"]
            if finding.cwe_id:
                tags.append(finding.cwe_id)
            if finding.cis_id:
                tags.append(f"CIS-{finding.cis_id}")
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": tags},
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _normalize_path(finding.file_path),
                            },
                            "region": {
                                "startLine": max(1, finding.line),
                            },
                        }
                    }
                ],
                "properties": {
                    "resource": finding.resource,
                    "severity": finding.severity.value,
                    "cwe_id": finding.cwe_id,
                    "cis_id": finding.cis_id,
                    "correlated_resources": list(finding.correlated_resources),
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version,
                        "rules": [rules_by_id[rid] for rid in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def finding_fingerprint(finding: Finding) -> str:
    """Return a stable SHA-256 fingerprint for a finding."""
    norm_path = _normalize_relative_path(finding.file_path)
    identity = f"{finding.rule_id}\0{norm_path}\0{finding.resource}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def save_baseline(findings: list[Finding], path: Path) -> None:
    """Write sorted unique finding fingerprints to a JSON baseline file."""
    fingerprints = sorted({finding_fingerprint(finding) for finding in findings})
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "fingerprints": fingerprints,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    """Load finding fingerprints from a JSON baseline file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON in {path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise ValueError(f"Baseline file {path} must contain a 'fingerprints' list.")

    return {str(fp) for fp in data["fingerprints"] if isinstance(fp, str) and fp}


def apply_baseline(
    findings: list[Finding],
    baseline_fps: set[str],
) -> tuple[list[Finding], int]:
    """Filter out findings whose fingerprints are present in baseline_fps."""
    remaining: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if finding_fingerprint(finding) in baseline_fps:
            suppressed += 1
        else:
            remaining.append(finding)
    return remaining, suppressed
