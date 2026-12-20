"""Command-line interface for iac-auditor."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
import sys
from typing import Any

from src.correlate import correlate_findings
from src.fixer import fix_file
from src.models import (
    Finding,
    ParsedComposeService,
    ParsedDockerfile,
    ParsedK8sResource,
    Severity,
)
from src.parsers import (
    classify_iac_file,
    discover_iac_files,
    parse_compose,
    parse_dockerfile,
    parse_kubernetes,
)
from src.reporters import (
    apply_baseline,
    format_json,
    format_sarif,
    format_terminal,
    load_baseline,
    save_baseline,
)
from src.rules import (
    audit_compose_service,
    audit_dockerfile,
    audit_k8s_resource,
)
from src.scoring import (
    PolicyConfig,
    calculate_risk_score,
    exceeds_threshold,
    filter_findings,
    load_policy,
)

_SEVERITY_SORT_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def _relativize_path(raw_path: str, base_dir: Path) -> str:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        return raw_path.replace("\\", "/")
    try:
        return candidate.resolve().relative_to(base_dir.resolve()).as_posix()
    except (OSError, ValueError):
        return raw_path.replace("\\", "/")


def _normalize_finding_paths(findings: list[Finding], base_dir: Path) -> list[Finding]:
    normalized: list[Finding] = []
    for finding in findings:
        rel_file = _relativize_path(finding.file_path, base_dir)
        rel_corr = tuple(
            _relativize_path(item, base_dir) if Path(item).is_absolute() else item
            for item in finding.correlated_resources
        )
        normalized.append(
            replace(
                finding,
                file_path=rel_file,
                correlated_resources=rel_corr,
            )
        )
    return normalized


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_SORT_RANK[f.severity],
            f.rule_id,
            f.file_path,
            f.line,
            f.resource,
        ),
    )


def run_scan(target: Path, policy: PolicyConfig) -> tuple[list[Finding], dict[str, Any]]:
    """Scan an IaC file or directory, apply correlation and policy filters, and score findings."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    dockerfiles: list[ParsedDockerfile] = []
    compose_services: list[ParsedComposeService] = []
    k8s_resources: list[ParsedK8sResource] = []

    if target.is_dir():
        base_dir = target.resolve()
        discovered = discover_iac_files(base_dir)
        dockerfiles = [parse_dockerfile(path) for path in discovered["dockerfile"]]
        for path in discovered["compose"]:
            compose_services.extend(parse_compose(path))
        for path in discovered["kubernetes"]:
            k8s_resources.extend(parse_kubernetes(path))
    elif target.is_file():
        resolved_file = target.resolve()
        base_dir = resolved_file.parent
        file_type = classify_iac_file(resolved_file)
        if file_type == "dockerfile":
            dockerfiles.append(parse_dockerfile(resolved_file))
        elif file_type == "compose":
            compose_services.extend(parse_compose(resolved_file))
        elif file_type == "kubernetes":
            k8s_resources.extend(parse_kubernetes(resolved_file))
        else:
            raise ValueError(f"Unsupported IaC file type: {target}")
    else:
        raise ValueError(f"Target path is neither a file nor a directory: {target}")

    findings: list[Finding] = []
    for df in dockerfiles:
        findings.extend(audit_dockerfile(df))
    for svc in compose_services:
        findings.extend(audit_compose_service(svc))
    for res in k8s_resources:
        findings.extend(audit_k8s_resource(res))

    findings.extend(
        correlate_findings(dockerfiles, compose_services, k8s_resources, findings)
    )

    normalized = _normalize_finding_paths(findings, base_dir)
    filtered = _sort_findings(filter_findings(normalized, policy))
    score_info = calculate_risk_score(filtered, policy)
    return filtered, score_info


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iac-auditor",
        description="Static security auditor for Dockerfile, Compose, and Kubernetes manifests.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan an IaC file or directory.")
    scan_parser.add_argument("target", help="Path to an IaC file or directory to scan.")
    scan_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("terminal", "json", "sarif"),
        default="terminal",
        help="Report output format (default: terminal).",
    )
    scan_parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Path to policy YAML file.",
    )
    scan_parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default=None,
        help="Severity threshold that triggers exit code 1 (overrides policy).",
    )
    scan_parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Path to JSON baseline file used to suppress existing findings.",
    )
    scan_parser.add_argument(
        "--write-baseline",
        dest="write_baseline",
        type=Path,
        default=None,
        help="Write current finding fingerprints to a JSON baseline file.",
    )
    scan_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write report output to a file instead of stdout.",
    )
    scan_parser.add_argument(
        "--fix",
        action="store_true",
        help="Preview validated auto-remediation unified diffs without modifying files.",
    )
    return parser


def _render_fix_output(target: Path, policy: PolicyConfig) -> str:
    entries: list[tuple[Path, str, str]] = []
    if target.is_dir():
        base_dir = target.resolve()
        discovered = discover_iac_files(base_dir)
        for file_type in ("dockerfile", "compose", "kubernetes"):
            for path in discovered[file_type]:
                rel = path.resolve().relative_to(base_dir).as_posix()
                entries.append((path, file_type, rel))
    elif target.is_file():
        resolved_file = target.resolve()
        file_type = classify_iac_file(resolved_file)
        if file_type is None:
            raise ValueError(f"Unsupported IaC file type: {target}")
        entries.append((resolved_file, file_type, resolved_file.name))
    else:
        raise ValueError(f"Target path is neither a file nor a directory: {target}")

    sections: list[str] = []
    for path, file_type, display in entries:
        _, diff, validation = fix_file(
            path,
            policy=policy,
            file_type=file_type,
            display_path=display,
        )
        block_lines = [f"=== {display} ({file_type}) ==="]
        if diff:
            block_lines.append(diff.rstrip("\n"))
        else:
            block_lines.append("No auto-remediation changes proposed.")
        block_lines.append(
            f"Validation: syntax_valid={validation.syntax_valid}, "
            f"score_before={validation.score_before:.2f}, "
            f"score_after={validation.score_after:.2f}, "
            f"security_improved={validation.security_improved}"
        )
        block_lines.append(f"Note: {validation.runtime_compatibility_note}")
        sections.append("\n".join(block_lines))

    return "\n\n".join(sections) if sections else "No IaC files found."


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (pass), 1 (policy failure), or 2 (error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2

    if args.command != "scan":
        return 2

    try:
        policy = load_policy(args.policy)
        target = Path(args.target)
        findings, score_info = run_scan(target, policy)

        if args.write_baseline is not None:
            save_baseline(findings, args.write_baseline)

        suppressed_count = 0
        if args.baseline is not None:
            baseline_fps = load_baseline(args.baseline)
            findings, suppressed_count = apply_baseline(findings, baseline_fps)
            score_info = calculate_risk_score(findings, policy)

        if args.fix:
            rendered = _render_fix_output(target, policy)
        elif args.output_format == "terminal":
            rendered = format_terminal(findings, score_info, baseline_suppressed=suppressed_count)
        elif args.output_format == "json":
            rendered = format_json(findings, score_info, baseline_suppressed=suppressed_count)
        else:
            rendered = format_sarif(findings)

        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)

        if args.fail_on == "NONE":
            return 0
        threshold = Severity[args.fail_on] if args.fail_on is not None else policy.fail_on
        return 1 if exceeds_threshold(findings, threshold) else 0
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
