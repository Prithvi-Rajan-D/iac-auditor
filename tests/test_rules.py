"""Unit tests for Dockerfile, Docker Compose, and Kubernetes security rules."""

from __future__ import annotations

from pathlib import Path

from src.models import Severity
from src.parsers import parse_compose, parse_dockerfile, parse_kubernetes
from src.rules import (
    audit_compose_service,
    audit_dockerfile,
    audit_file,
    audit_k8s_resource,
)


def test_dockerfile_rules_fire_on_vulnerable_input() -> None:
    vulnerable = """
    FROM python:latest
    ENV AWS_ACCESS_KEY_ID=AKIA9X2K4M7P8Q1R3T5V
    EXPOSE 22 2375 2376 3306 5432 6379 27017
    USER root
    """
    findings = audit_dockerfile(parse_dockerfile(vulnerable, file_path="Dockerfile"))
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    assert set(by_rule) == {"DF-001", "DF-002", "DF-003", "DF-004", "DF-005"}
    assert by_rule["DF-001"][0].severity == Severity.HIGH
    assert by_rule["DF-001"][0].cwe_id == "CWE-250"
    assert by_rule["DF-001"][0].cis_id == "4.1"
    assert by_rule["DF-002"][0].severity == Severity.MEDIUM
    assert by_rule["DF-002"][0].cis_id == "4.7"
    assert by_rule["DF-003"][0].severity == Severity.LOW
    assert by_rule["DF-003"][0].cis_id == "4.6"
    assert by_rule["DF-004"][0].severity == Severity.HIGH
    assert by_rule["DF-004"][0].cwe_id == "CWE-798"
    assert by_rule["DF-004"][0].cis_id == "4.10"
    assert "AKIA9X2K4M7P8Q1R3T5V" not in by_rule["DF-004"][0].message
    assert len(by_rule["DF-005"]) == 7
    assert all(f.cwe_id == "CWE-250" for f in by_rule["DF-005"])


def test_dockerfile_multistage_missing_user_and_untagged_image() -> None:
    content = """
    FROM python:3.11-slim AS builder
    USER appuser
    FROM python
    HEALTHCHECK CMD ["python", "-c", "print(1)"]
    """
    rule_ids = {f.rule_id for f in audit_dockerfile(parse_dockerfile(content))}
    assert rule_ids == {"DF-001", "DF-002"}


def test_dockerfile_hardened_has_no_findings() -> None:
    hardened = """
    FROM localhost:5000/app:1.4.2 AS builder
    FROM python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    ENV API_TOKEN=${API_TOKEN}
    EXPOSE 8080
    USER 10001:10001
    HEALTHCHECK --interval=30s CMD python -c "print('ok')"
    """
    assert audit_dockerfile(parse_dockerfile(hardened)) == []


def test_compose_rules_fire_on_vulnerable_service() -> None:
    compose = """
services:
  app:
    image: myorg/app:1.0.0
    privileged: true
    user: "0"
    cap_add:
      - ALL
      - CAP_SYS_ADMIN
      - NET_ADMIN
    environment:
      - GITHUB_TOKEN=ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8
"""
    services = parse_compose(compose, file_path="docker-compose.yml")
    findings = audit_compose_service(services[0])
    by_rule = {f.rule_id: f for f in findings}

    assert set(by_rule) == {"DC-001", "DC-002", "DC-003", "DC-004", "DC-005"}
    assert by_rule["DC-001"].severity == Severity.CRITICAL
    assert (by_rule["DC-001"].cwe_id, by_rule["DC-001"].cis_id) == ("CWE-250", "5.4")
    assert by_rule["DC-002"].severity == Severity.HIGH
    assert (by_rule["DC-002"].cwe_id, by_rule["DC-002"].cis_id) == ("CWE-250", "5.10")
    assert by_rule["DC-003"].severity == Severity.MEDIUM
    assert (by_rule["DC-003"].cwe_id, by_rule["DC-003"].cis_id) == ("CWE-770", "5.10")
    assert by_rule["DC-004"].severity == Severity.HIGH
    assert (by_rule["DC-004"].cwe_id, by_rule["DC-004"].cis_id) == ("CWE-250", "5.3")
    assert by_rule["DC-005"].severity == Severity.HIGH
    assert by_rule["DC-005"].cwe_id == "CWE-798"
    assert "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" not in by_rule["DC-005"].message


def test_compose_hardened_service_has_no_findings() -> None:
    compose = """
services:
  app:
    image: myorg/app:1.0.0
    user: "1000:1000"
    privileged: false
    cap_add:
      - CHOWN
    deploy:
      resources:
        limits:
          cpus: "0.50"
          memory: 256M
    environment:
      API_KEY: "${API_KEY}"
  legacy:
    image: myorg/legacy:1.0.0
    user: appuser
    mem_limit: 512m
    cpus: 1.0
    environment:
      DB_PASSWORD: "{{ .Values.dbPassword }}"
"""
    for service in parse_compose(compose):
        assert audit_compose_service(service) == []


def test_kubernetes_rules_fire_on_vulnerable_deployment() -> None:
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-api
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: api
          image: myorg/api:latest
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            readOnlyRootFilesystem: false
            capabilities:
              add:
                - SYS_ADMIN
          env:
            - name: DB_PASSWORD
              value: "Str0ng!Pass#2026"
"""
    resources = parse_kubernetes(manifest, file_path="deploy.yaml")
    findings = audit_k8s_resource(resources[0])
    by_rule: dict[str, list] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    assert set(by_rule) == {
        "K8S-001",
        "K8S-002",
        "K8S-003",
        "K8S-004",
        "K8S-005",
        "K8S-006",
        "K8S-007",
    }
    assert by_rule["K8S-001"][0].severity == Severity.CRITICAL
    assert by_rule["K8S-001"][0].cwe_id == "CWE-250"
    assert by_rule["K8S-002"][0].severity == Severity.HIGH
    assert by_rule["K8S-002"][0].cwe_id == "CWE-250"
    assert by_rule["K8S-003"][0].severity == Severity.MEDIUM
    assert by_rule["K8S-003"][0].cwe_id == "CWE-770"
    assert by_rule["K8S-004"][0].severity == Severity.MEDIUM
    assert by_rule["K8S-004"][0].cwe_id == "CWE-732"
    assert by_rule["K8S-005"][0].severity == Severity.MEDIUM
    assert len(by_rule["K8S-006"]) == 2
    assert all(f.severity == Severity.HIGH and f.cwe_id == "CWE-250" for f in by_rule["K8S-006"])
    assert by_rule["K8S-007"][0].severity == Severity.HIGH
    assert by_rule["K8S-007"][0].cwe_id == "CWE-798"
    assert "Str0ng!Pass#2026" not in by_rule["K8S-007"][0].message


def test_kubernetes_hardened_and_valuefrom_have_no_findings() -> None:
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-api
  namespace: prod
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: api
          image: myorg/api:2.3.1
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: api-secrets
                  key: db-password
            - name: LOG_LEVEL
              value: info
"""
    resources = parse_kubernetes(manifest, file_path="hardened.yaml")
    assert audit_k8s_resource(resources[0]) == []


def test_audit_file_end_to_end(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM alpine:latest\n", encoding="utf-8")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx:1.25\n    privileged: true\n", encoding="utf-8")
    k8s = tmp_path / "deployment.yaml"
    k8s.write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"
        "spec:\n  template:\n    spec:\n      containers:\n"
        "        - name: web\n          image: nginx\n",
        encoding="utf-8",
    )

    df_rules = {f.rule_id for f in audit_file(dockerfile)}
    dc_rules = {f.rule_id for f in audit_file(compose)}
    k8s_rules = {f.rule_id for f in audit_file(k8s)}

    assert {"DF-001", "DF-002", "DF-003"} == df_rules
    assert {"DC-001", "DC-003"} == dc_rules
    assert {"K8S-002", "K8S-003", "K8S-004", "K8S-005", "K8S-006"} == k8s_rules
