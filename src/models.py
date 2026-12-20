"""Data models for findings and parsed infrastructure-as-code resources."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels assigned to security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class Finding:
    """Immutable security finding produced by a rule or secret check."""

    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str
    cwe_id: str | None = None
    cis_id: str | None = None
    correlated_resources: tuple[str, ...] = ()


@dataclass
class DockerfileInstruction:
    """Single logical instruction parsed from a Dockerfile."""

    instruction: str
    value: str
    line: int


@dataclass
class ParsedDockerfile:
    """Structured representation of a Dockerfile."""

    file_path: str
    instructions: list[DockerfileInstruction]
    base_images: list[tuple[str, int]]
    user_instructions: list[tuple[str, int]]
    exposed_ports: list[tuple[int, int]]
    env_vars: list[tuple[str, str, int]]
    has_healthcheck: bool


@dataclass
class ParsedComposeService:
    """Service definition extracted from a Docker Compose file."""

    name: str
    file_path: str
    line: int
    raw: dict[str, Any]


@dataclass
class ParsedK8sResource:
    """Supported Kubernetes resource extracted from a YAML manifest."""

    kind: str
    name: str
    namespace: str
    file_path: str
    line: int
    raw: dict[str, Any]
