"""Unit tests for cross-file correlation, scoring heuristic, policy loading, and example stacks."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.correlate import correlate_findings
from src.models import Finding, Severity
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
    exceeds_threshold,
    filter_findings,
    load_policy,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _scan_directory(target_dir: Path) -> list[Finding]:
    discovered = discover_iac_files(target_dir)
    dockerfiles = [parse_dockerfile(p) for p in discovered["dockerfile"]]
    compose_services = [
        svc for p in discovered["compose"] for svc in parse_compose(p)
    ]
    k8s_resources = [
        res for p in discovered["kubernetes"] for res in parse_kubernetes(p)
    ]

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
    return findings


def test_corr_001_triggers_on_external_port_and_vulnerable_dockerfile(tmp_path: Path) -> None:
    df_path = tmp_path / "Dockerfile"
    df_path.write_text(
        "FROM python:3.11.9-slim\nENV API_KEY=AKIA0000000000DUMMY3\n",
        encoding="utf-8",
    )
    compose_path = tmp_path / "docker-compose.yml"
    compose_path.write_text(
        """
services:
  public_api:
    build: .
    ports:
      - "0.0.0.0:8080:8000"
  local_only:
    build: .
    ports:
      - "127.0.0.1:8081:8000"
""",
        encoding="utf-8",
    )

    df = parse_dockerfile(df_path)
    services = parse_compose(compose_path)
    base_findings = audit_dockerfile(df)
    for svc in services:
        base_findings.extend(audit_compose_service(svc))

    correlated = correlate_findings([df], services, [], base_findings)

    assert len(correlated) == 1
    finding = correlated[0]
    assert finding.rule_id == "CORR-001"
    assert finding.severity == Severity.CRITICAL
    assert finding.cwe_id == "CWE-284"
    assert finding.correlated_resources == ("service/public_api", str(df_path))
    assert "DF-001" in finding.message
    assert "DF-004" in finding.message


def test_corr_002_triggers_and_respects_selectors_and_netpol() -> None:
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: payments
        tier: backend
    spec:
      containers:
        - name: app
          image: myorg/payments:1.0.0
---
apiVersion: v1
kind: Service
metadata:
  name: payments-np
  namespace: prod
spec:
  type: NodePort
  selector:
    app: payments
    tier: backend
  ports:
    - port: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: mismatch-lb
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: payments
    tier: frontend
  ports:
    - port: 80
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: unrelated-policy
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: other
"""
    k8s_resources = parse_kubernetes(manifest, file_path="stack.yml")
    base_findings = [f for r in k8s_resources for f in audit_k8s_resource(r)]

    correlated = correlate_findings([], [], k8s_resources, base_findings)
    corr_002 = [f for f in correlated if f.rule_id == "CORR-002"]

    assert len(corr_002) == 1
    assert corr_002[0].severity == Severity.CRITICAL
    assert corr_002[0].cwe_id == "CWE-284"
    assert corr_002[0].correlated_resources == (
        "prod/Service/payments-np",
        "prod/Deployment/payments",
    )

    # Adding a matching NetworkPolicy in the same namespace suppresses CORR-002.
    matching_netpol = parse_kubernetes(
        """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-payments
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: payments
""",
        file_path="netpol.yml",
    )
    suppressed = correlate_findings([], [], k8s_resources + matching_netpol, base_findings)
    assert [f for f in suppressed if f.rule_id == "CORR-002"] == []

    # A NetworkPolicy with empty podSelector selects all pods in that namespace.
    catch_all_netpol = parse_kubernetes(
        """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
spec:
  podSelector: {}
""",
        file_path="default-deny.yml",
    )
    suppressed_all = correlate_findings([], [], k8s_resources + catch_all_netpol, base_findings)
    assert [f for f in suppressed_all if f.rule_id == "CORR-002"] == []


def test_corr_002_label_mismatch_and_namespace_mismatch_no_false_positive() -> None:
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: team-a
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: myorg/api:1.0.0
---
apiVersion: v1
kind: Service
metadata:
  name: api-lb
  namespace: team-b
spec:
  type: LoadBalancer
  selector:
    app: api
---
apiVersion: v1
kind: Service
metadata:
  name: wrong-label-lb
  namespace: team-a
spec:
  type: LoadBalancer
  selector:
    app: different
"""
    resources = parse_kubernetes(manifest, file_path="mismatch.yml")
    base_findings = [f for r in resources for f in audit_k8s_resource(r)]

    assert correlate_findings([], [], resources, base_findings) == []


def test_corr_003_triggers_for_ingress_to_privileged_deployment() -> None:
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: admin-ui
  namespace: web
spec:
  template:
    metadata:
      labels:
        app: admin-ui
    spec:
      containers:
        - name: ui
          image: myorg/admin-ui:1.0.0
          securityContext:
            privileged: true
            runAsNonRoot: true
            runAsUser: 1000
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            limits:
              cpu: "200m"
              memory: "128Mi"
---
apiVersion: v1
kind: Service
metadata:
  name: admin-svc
  namespace: web
spec:
  type: ClusterIP
  selector:
    app: admin-ui
  ports:
    - port: 80
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: admin-ingress
  namespace: web
spec:
  rules:
    - host: admin.internal.test
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: admin-svc
                port:
                  number: 80
"""
    resources = parse_kubernetes(manifest, file_path="ingress.yml")
    base_findings = [f for r in resources for f in audit_k8s_resource(r)]

    correlated = correlate_findings([], [], resources, base_findings)
    corr_003 = [f for f in correlated if f.rule_id == "CORR-003"]

    assert len(corr_003) == 1
    assert corr_003[0].severity == Severity.HIGH
    assert corr_003[0].cwe_id == "CWE-250"
    assert corr_003[0].correlated_resources == (
        "web/Ingress/admin-ingress",
        "web/Service/admin-svc",
        "web/Deployment/admin-ui",
    )
    assert "K8S-001" in corr_003[0].message


def test_example_stacks_scoring_and_correlation() -> None:
    policy = load_policy(REPO_ROOT / "policy.yml")
    assert policy.fail_on == Severity.HIGH
    assert policy.compound_multiplier == 1.25

    vuln_findings = filter_findings(_scan_directory(REPO_ROOT / "examples" / "vulnerable"), policy)
    vuln_rules = {f.rule_id for f in vuln_findings}
    assert {"CORR-001", "CORR-002", "CORR-003"}.issubset(vuln_rules)
    assert {"DF-001", "DF-002", "DF-003", "DF-004", "DF-005"}.issubset(vuln_rules)
    assert {"DC-001", "DC-002", "DC-003", "DC-004", "DC-005"}.issubset(vuln_rules)
    assert {"K8S-001", "K8S-002", "K8S-003", "K8S-004", "K8S-005", "K8S-006", "K8S-007"}.issubset(
        vuln_rules
    )

    vuln_score = calculate_risk_score(vuln_findings, policy)
    assert vuln_score["score"] == 100.0
    assert vuln_score["raw_score"] > 100.0
    assert vuln_score["heuristic_note"] == "configurable prioritization heuristic (capped at 100)"
    assert exceeds_threshold(vuln_findings, policy.fail_on) is True

    hardened_findings = filter_findings(_scan_directory(REPO_ROOT / "examples" / "hardened"), policy)
    assert hardened_findings == []
    hardened_score = calculate_risk_score(hardened_findings, policy)
    assert hardened_score["score"] == 0.0
    assert hardened_score["raw_score"] == 0.0
    assert exceeds_threshold(hardened_findings, Severity.LOW) is False


def test_custom_policy_weights_multiplier_and_disabled_rules(tmp_path: Path) -> None:
    policy_file = tmp_path / "custom-policy.yml"
    policy_file.write_text(
        """
fail_on: CRITICAL
weights:
  CRITICAL: 20
  HIGH: 10
  MEDIUM: 5
  LOW: 2
compound_multiplier: 1.5
disabled_rules:
  - DF-003
""",
        encoding="utf-8",
    )
    policy = load_policy(policy_file)

    sample = [
        Finding(
            rule_id="DF-003",
            title="Missing healthcheck",
            severity=Severity.LOW,
            file_path="Dockerfile",
            line=1,
            resource="Dockerfile",
            message="Missing HEALTHCHECK.",
            remediation="Add HEALTHCHECK.",
        ),
        Finding(
            rule_id="DF-001",
            title="Root user",
            severity=Severity.HIGH,
            file_path="Dockerfile",
            line=1,
            resource="Dockerfile",
            message="Runs as root.",
            remediation="Use non-root user.",
        ),
        Finding(
            rule_id="CORR-001",
            title="Compound risk",
            severity=Severity.CRITICAL,
            file_path="docker-compose.yml",
            line=2,
            resource="service/web",
            message="Exposed service with vulnerable Dockerfile.",
            remediation="Fix both.",
        ),
    ]

    filtered = filter_findings(sample, policy)
    assert [f.rule_id for f in filtered] == ["DF-001", "CORR-001"]

    score = calculate_risk_score(filtered, policy)
    # 10 (HIGH) + 20 * 1.5 (CRITICAL CORR-001) = 40.0
    assert score["raw_score"] == 40.0
    assert score["score"] == 40.0
    assert score["counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0}
    assert exceeds_threshold(filtered, policy.fail_on) is True
    assert exceeds_threshold([filtered[0]], Severity.CRITICAL) is False
    assert exceeds_threshold([filtered[0]], Severity.HIGH) is True


def test_load_policy_defaults_and_validation(tmp_path: Path) -> None:
    defaults = load_policy(None)
    assert defaults == PolicyConfig(
        fail_on=Severity.HIGH,
        weights={
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
        },
        compound_multiplier=1.25,
        disabled_rules=frozenset(),
    )

    bad_policy = tmp_path / "bad.yml"
    bad_policy.write_text("fail_on: UNKNOWN\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown severity"):
        load_policy(bad_policy)
