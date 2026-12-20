"""Accuracy and remediation evaluation harness for iac-auditor."""

from __future__ import annotations

import csv
from pathlib import Path
import sys
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.cli import run_scan
from src.correlate import correlate_findings
from src.fixer import fix_content
from src.models import (
    Finding,
    ParsedComposeService,
    ParsedDockerfile,
    ParsedK8sResource,
)
from src.parsers import (
    discover_iac_files,
    parse_compose,
    parse_dockerfile,
    parse_kubernetes,
)
from src.rules import (
    audit_compose_service,
    audit_dockerfile,
    audit_k8s_resource,
)
from src.scoring import (
    PolicyConfig,
    calculate_risk_score,
    filter_findings,
    load_policy,
)

EXPECTED_VULNERABLE_RULES: frozenset[str] = frozenset(
    {
        "DF-001",
        "DF-002",
        "DF-003",
        "DF-004",
        "DF-005",
        "DC-001",
        "DC-002",
        "DC-003",
        "DC-004",
        "DC-005",
        "K8S-001",
        "K8S-002",
        "K8S-003",
        "K8S-004",
        "K8S-005",
        "K8S-006",
        "K8S-007",
        "CORR-001",
        "CORR-002",
        "CORR-003",
    }
)
EXPECTED_HARDENED_RULES: frozenset[str] = frozenset()


def _evaluate_post_fix(target_dir: Path, policy: PolicyConfig) -> tuple[list[Finding], dict[str, Any]]:
    discovered = discover_iac_files(target_dir.resolve())
    dockerfiles: list[ParsedDockerfile] = []
    compose_services: list[ParsedComposeService] = []
    k8s_resources: list[ParsedK8sResource] = []

    for path in discovered["dockerfile"]:
        original = path.read_text(encoding="utf-8")
        fixed, _, report = fix_content(original, str(path), "dockerfile", policy=policy)
        if not report.syntax_valid:
            raise RuntimeError(f"Post-fix syntax validation failed for {path}")
        dockerfiles.append(parse_dockerfile(fixed, file_path=str(path)))

    for path in discovered["compose"]:
        original = path.read_text(encoding="utf-8")
        fixed, _, report = fix_content(original, str(path), "compose", policy=policy)
        if not report.syntax_valid:
            raise RuntimeError(f"Post-fix syntax validation failed for {path}")
        compose_services.extend(parse_compose(fixed, file_path=str(path)))

    for path in discovered["kubernetes"]:
        original = path.read_text(encoding="utf-8")
        fixed, _, report = fix_content(original, str(path), "kubernetes", policy=policy)
        if not report.syntax_valid:
            raise RuntimeError(f"Post-fix syntax validation failed for {path}")
        k8s_resources.extend(parse_kubernetes(fixed, file_path=str(path)))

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
    filtered = filter_findings(findings, policy)
    return filtered, calculate_risk_score(filtered, policy)


def compute_metrics() -> dict[str, Any]:
    policy = load_policy(REPO_ROOT / "policy.yml")
    vuln_dir = REPO_ROOT / "examples" / "vulnerable"
    hardened_dir = REPO_ROOT / "examples" / "hardened"

    vuln_findings, vuln_score = run_scan(vuln_dir, policy)
    post_fix_findings, post_fix_score = _evaluate_post_fix(vuln_dir, policy)
    hardened_findings, hardened_score = run_scan(hardened_dir, policy)

    detected_vuln = {f.rule_id for f in vuln_findings}
    detected_hardened = {f.rule_id for f in hardened_findings}

    tp = len(detected_vuln & EXPECTED_VULNERABLE_RULES)
    fn = len(EXPECTED_VULNERABLE_RULES - detected_vuln)
    fp = len(detected_vuln - EXPECTED_VULNERABLE_RULES) + len(
        detected_hardened - EXPECTED_HARDENED_RULES
    )

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2.0 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "vulnerable_findings": len(vuln_findings),
        "vulnerable_raw_score": float(vuln_score["raw_score"]),
        "vulnerable_capped_score": float(vuln_score["score"]),
        "post_fix_findings": len(post_fix_findings),
        "post_fix_raw_score": float(post_fix_score["raw_score"]),
        "post_fix_capped_score": float(post_fix_score["score"]),
        "hardened_findings": len(hardened_findings),
        "hardened_raw_score": float(hardened_score["raw_score"]),
        "hardened_capped_score": float(hardened_score["score"]),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def write_metrics_csv(metrics: dict[str, Any], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "value"])
        for key, value in metrics.items():
            writer.writerow([key, value])


def generate_chart(metrics: dict[str, Any], chart_path: Path) -> None:
    chart_path.parent.mkdir(parents=True, exist_ok=True)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.8), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel 1: Heuristic Risk Score (raw score shown alongside cap threshold).
    score_labels = ["Vulnerable", "Post--fix", "Hardened"]
    raw_values = [
        metrics["vulnerable_raw_score"],
        metrics["post_fix_raw_score"],
        metrics["hardened_raw_score"],
    ]
    capped_values = [
        metrics["vulnerable_capped_score"],
        metrics["post_fix_capped_score"],
        metrics["hardened_capped_score"],
    ]
    bar_colors = ["#9E5A52", "#B58D5B", "#5B8A72"]
    x_pos_1 = [0, 1, 2]
    bars1 = ax1.bar(x_pos_1, raw_values, width=0.58, color=bar_colors, edgecolor="#3F4448", linewidth=0.6)
    ax1.axhline(100.0, color="#4A6572", linestyle="--", linewidth=1.1, label="Score cap (100.0)")
    ax1.set_xticks(x_pos_1)
    ax1.set_xticklabels(score_labels, fontsize=9)
    ax1.set_ylabel("Raw Heuristic Risk Score", fontsize=9, color="#2E3436")
    ax1.set_title("Heuristic Risk Score Comparison", fontsize=11, fontweight="bold", pad=12)
    y_max = max(raw_values + [120.0]) * 1.18
    ax1.set_ylim(0, y_max)
    ax1.grid(axis="y", linestyle=":", linewidth=0.6, color="#CBD5E1")
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper right", frameon=True, facecolor="#F8FAFC", edgecolor="#CBD5E1", fontsize=8)

    for bar, raw_val, cap_val in zip(bars1, raw_values, capped_values):
        label = f"{raw_val:.2f}\n(cap: {cap_val:.0f})" if raw_val > 100.0 else f"{raw_val:.2f}"
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + y_max * 0.025,
            label,
            ha="center",
            va="bottom",
            fontsize=8,
            color="#2E3436",
        )

    # Panel 2: Rule-level detection counts (left axis) and Precision/Recall (right axis).
    count_labels = ["TP", "FP", "FN"]
    count_values = [
        metrics["true_positives"],
        metrics["false_positives"],
        metrics["false_negatives"],
    ]
    ratio_labels = ["Precision", "Recall"]
    ratio_values = [metrics["precision"], metrics["recall"]]

    count_x = [0, 1, 2]
    ratio_x = [3.4, 4.4]
    count_bars = ax2.bar(
        count_x,
        count_values,
        width=0.62,
        color="#4A6572",
        edgecolor="#3F4448",
        linewidth=0.6,
        label="Count (left axis)",
    )
    ax2_right = ax2.twinx()
    ratio_bars = ax2_right.bar(
        ratio_x,
        ratio_values,
        width=0.62,
        color="#5B8A72",
        edgecolor="#3F4448",
        linewidth=0.6,
        label="Ratio (right axis)",
    )

    ax2.set_xticks(count_x + ratio_x)
    ax2.set_xticklabels(count_labels + ratio_labels, fontsize=9)
    ax2.set_ylabel("Rule Count", fontsize=9, color="#2E3436")
    ax2_right.set_ylabel("Score (0.0 - 1.0)", fontsize=9, color="#2E3436")
    ax2.set_title("Detection Accuracy Metrics", fontsize=11, fontweight="bold", pad=12)

    count_max = max(count_values + [5]) * 1.28
    ax2.set_ylim(0, count_max)
    ax2_right.set_ylim(0, 1.28)
    ax2.grid(axis="y", linestyle=":", linewidth=0.6, color="#CBD5E1")
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2_right.spines["top"].set_visible(False)
    ax2.axvline(2.7, color="#CBD5E1", linestyle="-", linewidth=0.9)

    for bar, val in zip(count_bars, count_values):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + count_max * 0.025,
            str(val),
            ha="center",
            va="bottom",
            fontsize=8.5,
            color="#2E3436",
        )
    for bar, val in zip(ratio_bars, ratio_values):
        ax2_right.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + 0.03,
            f"{val:.2f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            color="#2E3436",
        )

    handles1, labels1 = ax2.get_legend_handles_labels()
    handles2, labels2 = ax2_right.get_legend_handles_labels()
    ax2_right.legend(
        handles1 + handles2,
        labels1 + labels2,
        loc="upper center",
        ncol=2,
        frameon=True,
        framealpha=1.0,
        facecolor="#F8FAFC",
        edgecolor="#CBD5E1",
        fontsize=8,
    )

    fig.suptitle(
        "iac-auditor Evaluation (Configurable Prioritization Heuristic — Not CVSS/CIS Score)",
        fontsize=10.5,
        color="#374151",
        y=0.99,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(chart_path, dpi=300)
    plt.close(fig)


def main() -> int:
    eval_dir = REPO_ROOT / "evaluation"
    metrics = compute_metrics()
    csv_path = eval_dir / "metrics.csv"
    chart_path = eval_dir / "risk_comparison.png"

    write_metrics_csv(metrics, csv_path)
    generate_chart(metrics, chart_path)

    for key, value in metrics.items():
        print(f"{key}={value}")
    print(f"metrics_csv={csv_path}")
    print(f"chart_png={chart_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
