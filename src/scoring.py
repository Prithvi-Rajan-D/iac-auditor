"""Configurable prioritization heuristic scoring and policy loading.

Weights and multipliers represent a project-defined prioritization heuristic,
not a formal industry risk standard such as CVSS or CIS scoring.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.models import Finding, Severity

DEFAULT_FAIL_ON = Severity.HIGH
DEFAULT_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
}
DEFAULT_COMPOUND_MULTIPLIER = 1.25
HEURISTIC_NOTE = "configurable prioritization heuristic (capped at 100)"

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class PolicyConfig:
    """Policy settings controlling rule filtering, heuristic weights, and exit thresholds."""

    fail_on: Severity
    weights: dict[Severity, int]
    compound_multiplier: float
    disabled_rules: frozenset[str]


def _parse_severity(value: Any, field_name: str) -> Severity:
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name} value: {value!r}")
    normalized = value.strip().upper()
    try:
        return Severity[normalized]
    except KeyError as exc:
        raise ValueError(f"Unknown severity for {field_name}: {value!r}") from exc


def load_policy(path: Path | None = None) -> PolicyConfig:
    """Load scoring policy from YAML, or return built-in defaults if path is None."""
    if path is None:
        return PolicyConfig(
            fail_on=DEFAULT_FAIL_ON,
            weights=dict(DEFAULT_WEIGHTS),
            compound_multiplier=DEFAULT_COMPOUND_MULTIPLIER,
            disabled_rules=frozenset(),
        )

    raw_text = path.read_text(encoding="utf-8")
    try:
        data: Any = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid policy YAML in {path}: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError(f"Policy YAML in {path} must be a mapping.")

    fail_on = (
        _parse_severity(data["fail_on"], "fail_on")
        if "fail_on" in data and data["fail_on"] is not None
        else DEFAULT_FAIL_ON
    )

    weights = dict(DEFAULT_WEIGHTS)
    raw_weights = data.get("weights")
    if raw_weights is not None:
        if not isinstance(raw_weights, dict):
            raise ValueError("Policy 'weights' must be a mapping.")
        for sev_key, weight_val in raw_weights.items():
            severity = _parse_severity(sev_key, "weights key")
            if isinstance(weight_val, bool) or not isinstance(weight_val, int) or weight_val < 0:
                raise ValueError(
                    f"Weight for {severity.value} must be a non-negative integer, got {weight_val!r}."
                )
            weights[severity] = weight_val

    raw_multiplier = data.get("compound_multiplier", DEFAULT_COMPOUND_MULTIPLIER)
    if (
        isinstance(raw_multiplier, bool)
        or not isinstance(raw_multiplier, (int, float))
        or raw_multiplier < 0
    ):
        raise ValueError(
            f"Policy 'compound_multiplier' must be a non-negative number, got {raw_multiplier!r}."
        )
    compound_multiplier = float(raw_multiplier)

    raw_disabled = data.get("disabled_rules", [])
    if raw_disabled is None:
        disabled_rules: frozenset[str] = frozenset()
    elif isinstance(raw_disabled, list):
        disabled_rules = frozenset(str(rule).strip() for rule in raw_disabled if str(rule).strip())
    else:
        raise ValueError("Policy 'disabled_rules' must be a list of rule IDs.")

    return PolicyConfig(
        fail_on=fail_on,
        weights=weights,
        compound_multiplier=compound_multiplier,
        disabled_rules=disabled_rules,
    )


def filter_findings(findings: list[Finding], policy: PolicyConfig) -> list[Finding]:
    """Exclude findings whose rule IDs are listed in policy.disabled_rules."""
    return [finding for finding in findings if finding.rule_id not in policy.disabled_rules]


def calculate_risk_score(findings: list[Finding], policy: PolicyConfig) -> dict[str, Any]:
    """Compute a capped 0-100 prioritization heuristic score for the supplied findings."""
    counts: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }
    raw_score = 0.0

    for finding in findings:
        counts[finding.severity.value] += 1
        base = float(policy.weights.get(finding.severity, 0))
        if finding.rule_id.startswith("CORR-"):
            raw_score += base * policy.compound_multiplier
        else:
            raw_score += base

    raw_rounded = round(raw_score, 2)
    capped_score = round(min(100.0, raw_score), 2)
    return {
        "score": capped_score,
        "raw_score": raw_rounded,
        "counts": counts,
        "heuristic_note": HEURISTIC_NOTE,
    }


def exceeds_threshold(findings: list[Finding], threshold: Severity) -> bool:
    """Return True if any finding meets or exceeds the given severity threshold."""
    min_level = _SEVERITY_ORDER[threshold]
    return any(_SEVERITY_ORDER[finding.severity] >= min_level for finding in findings)
