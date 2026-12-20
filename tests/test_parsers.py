"""Unit tests for Dockerfile, Docker Compose, and Kubernetes parsers."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.parsers import (
    discover_iac_files,
    parse_compose,
    parse_dockerfile,
    parse_kubernetes,
)


def test_parse_dockerfile_multiline_and_instructions() -> None:
    content = """
    # Build stage comment
    from --platform=linux/amd64 python:3.11-slim as builder
    env APP_ENV="production" \\
        # inline continuation comment
        WORKERS=4 \\
        GREETING="hello world"
    ENV LEGACY_KEY legacy=value
    run apt-get update \\
        && apt-get install -y curl
    expose 8080/tcp 5432
    user appuser
    healthcheck --interval=30s CMD curl -f http://localhost:8080/health || exit 1
    """
    parsed = parse_dockerfile(content, file_path="Dockerfile")

    assert parsed.file_path == "Dockerfile"
    assert parsed.base_images == [("python:3.11-slim", 3)]
    assert parsed.user_instructions == [("appuser", 12)]
    assert parsed.exposed_ports == [(8080, 11), (5432, 11)]
    assert parsed.env_vars == [
        ("APP_ENV", "production", 4),
        ("WORKERS", "4", 4),
        ("GREETING", "hello world", 4),
        ("LEGACY_KEY", "legacy=value", 8),
    ]
    assert parsed.has_healthcheck is True
    assert [ins.instruction for ins in parsed.instructions] == [
        "FROM",
        "ENV",
        "ENV",
        "RUN",
        "EXPOSE",
        "USER",
        "HEALTHCHECK",
    ]


def test_parse_dockerfile_healthcheck_none_and_empty() -> None:
    disabled = parse_dockerfile("FROM alpine:3.19\nHEALTHCHECK NONE\n")
    assert disabled.has_healthcheck is False

    empty = parse_dockerfile("  # comment only\n\n")
    assert empty.instructions == []
    assert empty.base_images == []
    assert empty.user_instructions == []
    assert empty.exposed_ports == []
    assert empty.env_vars == []
    assert empty.has_healthcheck is False


def test_parse_compose_services_and_lines() -> None:
    content = """version: "3.9"
services:
  api:
    image: myorg/api:1.2.3
    ports:
      - "8000:8000"
  worker:
    image: myorg/worker:1.2.3
  stub:
volumes:
  data:
"""
    services = parse_compose(content, file_path="docker-compose.yml")

    assert [s.name for s in services] == ["api", "worker", "stub"]
    assert [s.line for s in services] == [3, 7, 9]
    assert services[0].raw["image"] == "myorg/api:1.2.3"
    assert services[2].raw == {}


def test_parse_kubernetes_multidoc_with_empty_and_unsupported_docs() -> None:
    content = """---
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: ignored-config
data:
  key: value
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.25.4
---
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
...
"""
    resources = parse_kubernetes(content, file_path="k8s.yaml")

    assert [(r.kind, r.name, r.namespace) for r in resources] == [
        ("Deployment", "web", "prod"),
        ("Service", "web-svc", "default"),
        ("NetworkPolicy", "allow-web", "default"),
        ("Ingress", "web-ingress", "default"),
    ]
    assert resources[0].line == 11
    assert resources[1].line == 24
    assert resources[2].line == 29
    assert resources[3].line == 34


def test_parse_yaml_malformed_and_non_mapping_inputs() -> None:
    with pytest.raises(ValueError, match="Invalid Compose YAML"):
        parse_compose("services:\n  api: [unclosed", file_path="broken.yml")

    with pytest.raises(ValueError, match="Invalid Kubernetes YAML"):
        parse_kubernetes("kind: Deployment\nmetadata: {bad", file_path="broken-k8s.yaml")

    assert parse_compose("") == []
    assert parse_compose("- just\n- a\n- list\n") == []
    assert parse_compose("version: '3.9'\nvolumes: {}\n") == []
    assert parse_kubernetes("   # empty document\n---\n---\n") == []
    assert parse_kubernetes("- scalar-list\n") == []


def test_discover_iac_files_classification(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.19\n", encoding="utf-8")
    (tmp_path / "Dockerfile.prod").write_text("FROM python:3.11-slim\n", encoding="utf-8")
    (tmp_path / "Dockerfile.md").write_text("# notes\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text("services:\n  app:\n    image: alpine:3.19\n", encoding="utf-8")
    (tmp_path / "compose.yaml").write_text("services:\n  db:\n    image: postgres:16\n", encoding="utf-8")
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n",
        encoding="utf-8",
    )
    (tmp_path / "ci.yml").write_text("name: CI\non: push\n", encoding="utf-8")
    venv_dir = tmp_path / ".venv"
    venv_dir.mkdir()
    (venv_dir / "Dockerfile").write_text("FROM alpine:3.19\n", encoding="utf-8")

    discovered = discover_iac_files(tmp_path)

    assert [p.name for p in discovered["dockerfile"]] == ["Dockerfile", "Dockerfile.prod"]
    assert [p.name for p in discovered["compose"]] == ["compose.yaml", "docker-compose.yml"]
    assert [p.name for p in discovered["kubernetes"]] == ["deploy.yaml"]
