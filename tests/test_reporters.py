"""Unit tests for terminal/JSON/SARIF reporters, baseline suppression, and CLI exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.cli import main, run_scan
from src.models import Finding, Severity
from src.reporters import (
    apply_baseline,
    finding_fingerprint,
    format_json,
    format_sarif,
    format_terminal,
    load_baseline,
    save_baseline,
)
from src.scoring import load_policy

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            rule_id="CORR-001",
            title="Exposed Compose service built from vulnerable Dockerfile",
            severity=Severity.CRITICAL,
            file_path="docker-compose.yml",
            line=2,
            resource="service/web",
            message="Service publishes external port 80:8000 with vulnerable Dockerfile.",
            remediation="Remediate Dockerfile and restrict exposed ports.",
            cwe_id="CWE-284",
            correlated_resources=("service/web", "Dockerfile"),
        ),
        Finding(
            rule_id="DF-001",
            title="Container runs without non-root USER",
            severity=Severity.HIGH,
            file_path="Dockerfile",
            line=1,
            resource="Dockerfile",
            message="Final build stage does not declare a non-root USER instruction.",
            remediation="Set a non-root USER.",
            cwe_id="CWE-250",
            cis_id="4.1",
        ),
        Finding(
            rule_id="DF-001",
            title="Container runs without non-root USER",
            severity=Severity.HIGH,
            file_path="sub/Dockerfile",
            line=1,
            resource="Dockerfile",
            message="Final build stage does not declare a non-root USER instruction.",
            remediation="Set a non-root USER.",
            cwe_id="CWE-250",
            cis_id="4.1",
        ),
        Finding(
            rule_id="DF-002",
            title="Unpinned base image tag",
            severity=Severity.MEDIUM,
            file_path="Dockerfile",
            line=1,
            resource="FROM python:latest",
            message="Base image uses :latest.",
            remediation="Pin the base image tag or digest.",
            cis_id="4.7",
        ),
        Finding(
            rule_id="DF-003",
            title="Missing HEALTHCHECK instruction",
            severity=Severity.LOW,
            file_path="Dockerfile",
            line=1,
            resource="Dockerfile",
            message="Dockerfile omits HEALTHCHECK.",
            remediation="Add a HEALTHCHECK instruction.",
            cis_id="4.6",
        ),
    ]


def test_format_terminal_output_and_suppressed_count() -> None:
    findings = _sample_findings()
    score_info = {
        "score": 66.0,
        "raw_score": 66.0,
        "counts": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 1},
        "heuristic_note": "configurable prioritization heuristic (capped at 100)",
    }

    plain = format_terminal(findings, score_info, baseline_suppressed=0)
    assert "[CRITICAL] CORR-001 docker-compose.yml:2" in plain
    assert "resource=service/web" in plain
    assert "CWE-250, CIS 4.1" in plain
    assert "Summary: 5 finding(s)" in plain
    assert "configurable prioritization heuristic" in plain
    assert "Baseline suppressed:" not in plain

    with_suppressed = format_terminal(findings[:1], score_info, baseline_suppressed=4)
    assert "Baseline suppressed: 4 finding(s)" in with_suppressed


def test_format_json_structure() -> None:
    findings = _sample_findings()[:2]
    score_info = {
        "score": 46.25,
        "raw_score": 46.25,
        "counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
        "heuristic_note": "configurable prioritization heuristic (capped at 100)",
    }

    parsed = json.loads(format_json(findings, score_info, baseline_suppressed=3))
    assert parsed["tool"]["name"] == "iac-auditor"
    assert parsed["score"] == 46.25
    assert parsed["counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0}
    assert parsed["baseline_suppressed"] == 3
    assert len(parsed["findings"]) == 2
    assert parsed["findings"][0]["correlated_resources"] == ["service/web", "Dockerfile"]
    assert parsed["findings"][1]["cwe_id"] == "CWE-250"
    assert parsed["findings"][1]["cis_id"] == "4.1"
    assert parsed["findings"][1]["remediation"]


def test_format_sarif_2_1_0_schema_and_level_mapping() -> None:
    findings = _sample_findings()
    sarif = json.loads(format_sarif(findings, tool_version="0.1.0"))

    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "iac-auditor"
    assert driver["version"] == "0.1.0"

    # Two DF-001 findings must produce a single deduplicated rule entry.
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == ["CORR-001", "DF-001", "DF-002", "DF-003"]

    levels = [result["level"] for result in run["results"]]
    assert levels == ["error", "error", "error", "warning", "note"]

    first_loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert first_loc["artifactLocation"]["uri"] == "docker-compose.yml"
    assert first_loc["region"]["startLine"] == 2


def test_baseline_helpers_round_trip(tmp_path: Path) -> None:
    findings = _sample_findings()[:2]
    baseline_path = tmp_path / "baseline.json"
    save_baseline(findings, baseline_path)

    loaded = load_baseline(baseline_path)
    assert loaded == {finding_fingerprint(f) for f in findings}

    new_finding = _sample_findings()[3]
    remaining, suppressed = apply_baseline(findings + [new_finding], loaded)
    assert suppressed == 2
    assert remaining == [new_finding]

    bad_baseline = tmp_path / "bad.json"
    bad_baseline.write_text('{"wrong": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="fingerprints"):
        load_baseline(bad_baseline)


def test_cli_baseline_suppresses_legacy_and_fails_on_new_finding(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    scan_dir = tmp_path / "stack"
    scan_dir.mkdir()
    (scan_dir / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    # Initial scan writes baseline and still fails because findings are unsuppressed.
    rc_initial = main(
        [
            "scan",
            str(scan_dir),
            "--format",
            "json",
            "--write-baseline",
            str(baseline_file),
        ]
    )
    assert rc_initial == 1
    initial_payload = json.loads(capsys.readouterr().out)
    assert len(initial_payload["findings"]) == 3

    # Re-scan with baseline suppresses legacy findings and passes.
    rc_clean = main(
        [
            "scan",
            str(scan_dir),
            "--format",
            "json",
            "--baseline",
            str(baseline_file),
        ]
    )
    assert rc_clean == 0
    clean_payload = json.loads(capsys.readouterr().out)
    assert clean_payload["findings"] == []
    assert clean_payload["baseline_suppressed"] == 3
    assert clean_payload["score"] == 0.0

    # Adding a new vulnerable file must fail even with the existing baseline.
    (scan_dir / "docker-compose.yml").write_text(
        "services:\n  api:\n    image: alpine:3.19\n    privileged: true\n",
        encoding="utf-8",
    )
    rc_new = main(
        [
            "scan",
            str(scan_dir),
            "--format",
            "json",
            "--baseline",
            str(baseline_file),
        ]
    )
    assert rc_new == 1
    new_payload = json.loads(capsys.readouterr().out)
    new_rules = {f["rule_id"] for f in new_payload["findings"]}
    assert "DC-001" in new_rules
    assert new_payload["baseline_suppressed"] == 3


def test_cli_example_stacks_exit_codes_and_options(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vuln_dir = REPO_ROOT / "examples" / "vulnerable"
    hardened_dir = REPO_ROOT / "examples" / "hardened"
    policy_path = REPO_ROOT / "policy.yml"

    rc_vuln = main(["scan", str(vuln_dir), "--policy", str(policy_path)])
    assert rc_vuln == 1
    vuln_out = capsys.readouterr().out
    assert "CORR-001" in vuln_out
    assert "CORR-002" in vuln_out
    assert "configurable prioritization heuristic" in vuln_out

    rc_hardened = main(["scan", str(hardened_dir), "--policy", str(policy_path)])
    assert rc_hardened == 0
    hardened_out = capsys.readouterr().out
    assert "No findings detected." in hardened_out

    # --fail-on NONE exits 0 even on vulnerable stack, and --output writes the report file.
    report_file = tmp_path / "report.sarif"
    rc_none = main(
        [
            "scan",
            str(vuln_dir),
            "--format",
            "sarif",
            "--fail-on",
            "NONE",
            "--output",
            str(report_file),
        ]
    )
    assert rc_none == 0
    sarif_data = json.loads(report_file.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) > 0

    # Invalid target path exits 2.
    rc_missing = main(["scan", str(tmp_path / "does-not-exist")])
    assert rc_missing == 2
    assert "error:" in capsys.readouterr().err

    # Reusable run_scan returns normalized relative file paths.
    findings, score_info = run_scan(vuln_dir, load_policy(policy_path))
    assert score_info["score"] == 100.0
    assert all(not Path(f.file_path).is_absolute() for f in findings)
