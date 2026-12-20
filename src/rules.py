"""Structured CIS/CWE security rules for Dockerfile, Compose, and Kubernetes manifests."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import re
from typing import Any

from src.models import (
    Finding,
    ParsedComposeService,
    ParsedDockerfile,
    ParsedK8sResource,
    Severity,
)
from src.parsers import (
    classify_iac_file,
    parse_compose,
    parse_dockerfile,
    parse_kubernetes,
)
from src.secrets import scan_value_for_secret

SENSITIVE_PORTS: frozenset[int] = frozenset({22, 2375, 2376, 3306, 5432, 6379, 27017})
COMPOSE_DANGEROUS_CAPS: frozenset[str] = frozenset({"ALL", "SYS_ADMIN", "NET_ADMIN"})
K8S_DANGEROUS_CAPS: frozenset[str] = frozenset({"ALL", "SYS_ADMIN"})
_VARIABLE_IMAGE_RE = re.compile(r"^\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_]*)$")


def _is_unpinned_image(image: str) -> bool:
    """Return True if an image reference lacks a digest and uses :latest or no tag."""
    cleaned = image.strip()
    if not cleaned or cleaned.lower() == "scratch":
        return False
    if _VARIABLE_IMAGE_RE.fullmatch(cleaned):
        return False
    if "@" in cleaned:
        _, digest = cleaned.split("@", 1)
        return not digest.strip()
    image_name = cleaned.rsplit("/", 1)[-1]
    if ":" not in image_name:
        return True
    tag = image_name.rsplit(":", 1)[1].strip()
    return not tag or tag.lower() == "latest"


def _normalize_capability(cap: str) -> str:
    upper = cap.strip().upper()
    if upper.startswith("CAP_"):
        return upper[4:]
    return upper


def _is_root_user(user_spec: str) -> bool:
    user_part = user_spec.strip().split(":", 1)[0].strip().lower()
    return user_part in {"root", "0"}


def audit_dockerfile(parsed: ParsedDockerfile) -> list[Finding]:
    """Evaluate Dockerfile security rules DF-001 through DF-005."""
    findings: list[Finding] = []
    if not parsed.instructions:
        return findings

    # DF-001: check USER instructions in the final build stage.
    final_stage_line = parsed.base_images[-1][1] if parsed.base_images else 1
    stage_users = [
        (user, line) for user, line in parsed.user_instructions if line >= final_stage_line
    ]
    if not stage_users:
        findings.append(
            Finding(
                rule_id="DF-001",
                title="Container runs without non-root USER",
                severity=Severity.HIGH,
                file_path=parsed.file_path,
                line=final_stage_line,
                resource="Dockerfile",
                message="Final build stage does not declare a non-root USER instruction.",
                remediation="Create an unprivileged user and set USER <non-root> in the final stage.",
                cwe_id="CWE-250",
                cis_id="4.1",
            )
        )
    else:
        effective_user, user_line = stage_users[-1]
        if _is_root_user(effective_user):
            findings.append(
                Finding(
                    rule_id="DF-001",
                    title="Container runs as root USER",
                    severity=Severity.HIGH,
                    file_path=parsed.file_path,
                    line=user_line,
                    resource=f"USER {effective_user}",
                    message=f"Final effective USER is '{effective_user}', granting root privileges.",
                    remediation="Switch to a dedicated non-root user or UID in the final stage.",
                    cwe_id="CWE-250",
                    cis_id="4.1",
                )
            )

    # DF-002: unpinned base images.
    for image, line in parsed.base_images:
        if _is_unpinned_image(image):
            findings.append(
                Finding(
                    rule_id="DF-002",
                    title="Unpinned base image tag",
                    severity=Severity.MEDIUM,
                    file_path=parsed.file_path,
                    line=line,
                    resource=f"FROM {image}",
                    message=f"Base image '{image}' uses ':latest' or omits a specific tag or digest.",
                    remediation="Pin the base image to an explicit version tag or SHA-256 digest.",
                    cis_id="4.7",
                )
            )

    # DF-003: missing HEALTHCHECK.
    if not parsed.has_healthcheck:
        findings.append(
            Finding(
                rule_id="DF-003",
                title="Missing HEALTHCHECK instruction",
                severity=Severity.LOW,
                file_path=parsed.file_path,
                line=final_stage_line,
                resource="Dockerfile",
                message="Dockerfile does not define an active HEALTHCHECK instruction.",
                remediation="Add a HEALTHCHECK instruction to detect unhealthy container states.",
                cis_id="4.6",
            )
        )

    # DF-004: hardcoded secrets in ENV.
    for key, value, line in parsed.env_vars:
        secret_finding = scan_value_for_secret(
            key=key,
            value=value,
            file_path=parsed.file_path,
            line=line,
            resource=f"ENV {key}",
        )
        if secret_finding is not None:
            findings.append(
                replace(
                    secret_finding,
                    rule_id="DF-004",
                    title="Hardcoded secret in Dockerfile ENV",
                    cis_id="4.10",
                    remediation=(
                        "Remove the secret from ENV and supply it at runtime via secret "
                        "mounts or orchestrator secrets."
                    ),
                )
            )

    # DF-005: sensitive ports exposed.
    for port, line in parsed.exposed_ports:
        if port in SENSITIVE_PORTS:
            findings.append(
                Finding(
                    rule_id="DF-005",
                    title="Sensitive port exposed",
                    severity=Severity.MEDIUM,
                    file_path=parsed.file_path,
                    line=line,
                    resource=f"EXPOSE {port}",
                    message=f"Dockerfile exposes sensitive administrative or database port {port}.",
                    remediation=(
                        "Remove unnecessary EXPOSE directives for sensitive ports or restrict "
                        "access to internal networks."
                    ),
                    cwe_id="CWE-250",
                )
            )

    return findings


def _compose_has_limit(raw: dict[str, Any], limit_name: str) -> bool:
    deploy = raw.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict):
                val = limits.get(limit_name)
                if val is not None and str(val).strip() != "":
                    return True

    if limit_name == "memory":
        legacy = raw.get("mem_limit")
        return legacy is not None and str(legacy).strip() != ""
    if limit_name == "cpus":
        legacy_cpus = raw.get("cpus")
        legacy_quota = raw.get("cpu_quota")
        return (legacy_cpus is not None and str(legacy_cpus).strip() != "") or (
            legacy_quota is not None and str(legacy_quota).strip() != ""
        )
    return False


def _iter_compose_env(raw: dict[str, Any]) -> list[tuple[str, str]]:
    env = raw.get("environment")
    pairs: list[tuple[str, str]] = []
    if isinstance(env, dict):
        for key, value in env.items():
            if value is not None:
                pairs.append((str(key), str(value)))
    elif isinstance(env, list):
        for entry in env:
            if isinstance(entry, str) and "=" in entry:
                key, value = entry.split("=", 1)
                pairs.append((key.strip(), value))
    return pairs


def audit_compose_service(service: ParsedComposeService) -> list[Finding]:
    """Evaluate Docker Compose security rules DC-001 through DC-005 for one service."""
    findings: list[Finding] = []
    raw = service.raw
    res_label = f"service/{service.name}"

    # DC-001: privileged mode.
    if raw.get("privileged") is True:
        findings.append(
            Finding(
                rule_id="DC-001",
                title="Compose service runs in privileged mode",
                severity=Severity.CRITICAL,
                file_path=service.file_path,
                line=service.line,
                resource=res_label,
                message=f"Service '{service.name}' sets privileged: true.",
                remediation="Remove 'privileged: true' and grant only the minimal required capabilities.",
                cwe_id="CWE-250",
                cis_id="5.4",
            )
        )

    # DC-002: root user.
    user_val = raw.get("user")
    if user_val is not None and not isinstance(user_val, bool):
        user_str = str(user_val).strip()
        if _is_root_user(user_str):
            findings.append(
                Finding(
                    rule_id="DC-002",
                    title="Compose service runs as root user",
                    severity=Severity.HIGH,
                    file_path=service.file_path,
                    line=service.line,
                    resource=res_label,
                    message=f"Service '{service.name}' sets user to '{user_str}'.",
                    remediation="Run the service with a non-root UID/GID.",
                    cwe_id="CWE-250",
                    cis_id="5.10",
                )
            )

    # DC-003: missing memory or CPU limits.
    missing_limits: list[str] = []
    if not _compose_has_limit(raw, "memory"):
        missing_limits.append("memory")
    if not _compose_has_limit(raw, "cpus"):
        missing_limits.append("cpus")
    if missing_limits:
        findings.append(
            Finding(
                rule_id="DC-003",
                title="Compose service missing resource limits",
                severity=Severity.MEDIUM,
                file_path=service.file_path,
                line=service.line,
                resource=res_label,
                message=(
                    f"Service '{service.name}' omits resource limit(s): "
                    f"{', '.join(missing_limits)}."
                ),
                remediation=(
                    "Define deploy.resources.limits.memory and deploy.resources.limits.cpus "
                    "(or mem_limit and cpus)."
                ),
                cwe_id="CWE-770",
                cis_id="5.10",
            )
        )

    # DC-004: dangerous capabilities in cap_add.
    cap_add = raw.get("cap_add")
    if isinstance(cap_add, list):
        dangerous = sorted(
            {
                _normalize_capability(str(cap))
                for cap in cap_add
                if _normalize_capability(str(cap)) in COMPOSE_DANGEROUS_CAPS
            }
        )
        if dangerous:
            findings.append(
                Finding(
                    rule_id="DC-004",
                    title="Compose service adds dangerous Linux capabilities",
                    severity=Severity.HIGH,
                    file_path=service.file_path,
                    line=service.line,
                    resource=res_label,
                    message=(
                        f"Service '{service.name}' grants dangerous cap_add value(s): "
                        f"{', '.join(dangerous)}."
                    ),
                    remediation=(
                        "Drop all capabilities by default and avoid adding ALL, SYS_ADMIN, "
                        "or NET_ADMIN."
                    ),
                    cwe_id="CWE-250",
                    cis_id="5.3",
                )
            )

    # DC-005: hardcoded secrets in environment.
    for key, value in _iter_compose_env(raw):
        secret_finding = scan_value_for_secret(
            key=key,
            value=value,
            file_path=service.file_path,
            line=service.line,
            resource=f"{res_label}:env/{key}",
        )
        if secret_finding is not None:
            findings.append(
                replace(
                    secret_finding,
                    rule_id="DC-005",
                    title="Hardcoded secret in Compose environment",
                    remediation=(
                        "Replace literal secrets with Docker secrets or variable references "
                        "resolved from a secure runtime source."
                    ),
                )
            )

    return findings


def _get_dict(mapping: dict[str, Any], key: str) -> dict[str, Any]:
    val = mapping.get(key)
    return val if isinstance(val, dict) else {}


def _is_non_empty_limit(val: Any) -> bool:
    return val is not None and not isinstance(val, bool) and str(val).strip() != ""


def audit_k8s_resource(resource: ParsedK8sResource) -> list[Finding]:
    """Evaluate Kubernetes security rules K8S-001 through K8S-007 for one resource."""
    findings: list[Finding] = []
    if resource.kind != "Deployment":
        return findings

    spec = _get_dict(resource.raw, "spec")
    template = _get_dict(spec, "template")
    pod_spec = _get_dict(template, "spec")
    pod_sc = _get_dict(pod_spec, "securityContext")

    containers: list[dict[str, Any]] = []
    for key in ("containers", "initContainers"):
        items = pod_spec.get(key)
        if isinstance(items, list):
            containers.extend(item for item in items if isinstance(item, dict))

    base_label = f"{resource.namespace}/{resource.kind}/{resource.name}"

    for container in containers:
        cname = str(container.get("name", "unnamed"))
        res_label = f"{base_label}:{cname}"
        sc = _get_dict(container, "securityContext")

        # K8S-001: privileged container.
        if sc.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="K8S-001",
                    title="Kubernetes container runs in privileged mode",
                    severity=Severity.CRITICAL,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=res_label,
                    message=f"Container '{cname}' sets securityContext.privileged: true.",
                    remediation="Set securityContext.privileged to false or omit it.",
                    cwe_id="CWE-250",
                )
            )

        # K8S-002: missing runAsNonRoot: true or runAsUser: 0.
        run_as_non_root = (
            sc.get("runAsNonRoot")
            if "runAsNonRoot" in sc and sc.get("runAsNonRoot") is not None
            else pod_sc.get("runAsNonRoot")
        )
        run_as_user = (
            sc.get("runAsUser")
            if "runAsUser" in sc and sc.get("runAsUser") is not None
            else pod_sc.get("runAsUser")
        )
        is_uid_zero = (
            run_as_user is not None
            and not isinstance(run_as_user, bool)
            and str(run_as_user).strip() == "0"
        )
        if is_uid_zero or run_as_non_root is not True:
            reasons: list[str] = []
            if is_uid_zero:
                reasons.append("runAsUser is 0")
            if run_as_non_root is not True:
                reasons.append("runAsNonRoot is not true")
            findings.append(
                Finding(
                    rule_id="K8S-002",
                    title="Kubernetes container may run as root",
                    severity=Severity.HIGH,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=res_label,
                    message=f"Container '{cname}' fails non-root policy ({'; '.join(reasons)}).",
                    remediation=(
                        "Set securityContext.runAsNonRoot to true and use a non-zero runAsUser."
                    ),
                    cwe_id="CWE-250",
                )
            )

        # K8S-003: missing CPU or memory limits.
        resources_cfg = _get_dict(container, "resources")
        limits = _get_dict(resources_cfg, "limits")
        missing_limits: list[str] = []
        if not _is_non_empty_limit(limits.get("cpu")):
            missing_limits.append("cpu")
        if not _is_non_empty_limit(limits.get("memory")):
            missing_limits.append("memory")
        if missing_limits:
            findings.append(
                Finding(
                    rule_id="K8S-003",
                    title="Kubernetes container missing resource limits",
                    severity=Severity.MEDIUM,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=res_label,
                    message=(
                        f"Container '{cname}' omits resources.limits: "
                        f"{', '.join(missing_limits)}."
                    ),
                    remediation="Specify both cpu and memory under resources.limits.",
                    cwe_id="CWE-770",
                )
            )

        # K8S-004: readOnlyRootFilesystem not true.
        if sc.get("readOnlyRootFilesystem") is not True:
            findings.append(
                Finding(
                    rule_id="K8S-004",
                    title="Kubernetes container root filesystem is writable",
                    severity=Severity.MEDIUM,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=res_label,
                    message=(
                        f"Container '{cname}' does not set "
                        "securityContext.readOnlyRootFilesystem: true."
                    ),
                    remediation=(
                        "Set securityContext.readOnlyRootFilesystem to true and mount "
                        "writable volumes only where required."
                    ),
                    cwe_id="CWE-732",
                )
            )

        # K8S-005: unpinned image tag.
        image = container.get("image")
        if isinstance(image, str) and _is_unpinned_image(image):
            findings.append(
                Finding(
                    rule_id="K8S-005",
                    title="Kubernetes container uses unpinned image tag",
                    severity=Severity.MEDIUM,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=res_label,
                    message=(
                        f"Container '{cname}' uses unpinned image '{image}' "
                        "(':latest' or missing tag/digest)."
                    ),
                    remediation="Pin the image to an explicit release tag or SHA-256 digest.",
                )
            )

        # K8S-006: allowPrivilegeEscalation not false or adding ALL/SYS_ADMIN.
        if sc.get("allowPrivilegeEscalation") is not False:
            findings.append(
                Finding(
                    rule_id="K8S-006",
                    title="Kubernetes container allows privilege escalation",
                    severity=Severity.HIGH,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=res_label,
                    message=(
                        f"Container '{cname}' does not set "
                        "securityContext.allowPrivilegeEscalation: false."
                    ),
                    remediation="Set securityContext.allowPrivilegeEscalation to false.",
                    cwe_id="CWE-250",
                )
            )

        caps = _get_dict(sc, "capabilities")
        cap_add = caps.get("add")
        if isinstance(cap_add, list):
            dangerous = sorted(
                {
                    _normalize_capability(str(cap))
                    for cap in cap_add
                    if _normalize_capability(str(cap)) in K8S_DANGEROUS_CAPS
                }
            )
            if dangerous:
                findings.append(
                    Finding(
                        rule_id="K8S-006",
                        title="Kubernetes container adds dangerous capabilities",
                        severity=Severity.HIGH,
                        file_path=resource.file_path,
                        line=resource.line,
                        resource=res_label,
                        message=(
                            f"Container '{cname}' adds dangerous capability value(s): "
                            f"{', '.join(dangerous)}."
                        ),
                        remediation="Drop ALL capabilities and do not add ALL or SYS_ADMIN.",
                        cwe_id="CWE-250",
                    )
                )

        # K8S-007: hardcoded secrets in literal env.value (skip valueFrom refs).
        env_list = container.get("env")
        if isinstance(env_list, list):
            for entry in env_list:
                if not isinstance(entry, dict):
                    continue
                if entry.get("valueFrom") is not None:
                    continue
                if "value" not in entry or entry["value"] is None:
                    continue
                key = str(entry.get("name", ""))
                val = str(entry["value"])
                secret_finding = scan_value_for_secret(
                    key=key,
                    value=val,
                    file_path=resource.file_path,
                    line=resource.line,
                    resource=f"{res_label}:env/{key}",
                )
                if secret_finding is not None:
                    findings.append(
                        replace(
                            secret_finding,
                            rule_id="K8S-007",
                            title="Hardcoded secret in Kubernetes container env",
                            remediation=(
                                "Store the credential in a Kubernetes Secret or external secret "
                                "manager and reference it via valueFrom.secretKeyRef."
                            ),
                        )
                    )

    return findings


def audit_file(path: Path | str, file_type: str | None = None) -> list[Finding]:
    """Parse and audit a single IaC file, returning all detected findings."""
    file_path = Path(path)
    resolved_type = file_type if file_type is not None else classify_iac_file(file_path)

    if resolved_type == "dockerfile":
        return audit_dockerfile(parse_dockerfile(file_path))

    if resolved_type == "compose":
        findings: list[Finding] = []
        for service in parse_compose(file_path):
            findings.extend(audit_compose_service(service))
        return findings

    if resolved_type == "kubernetes":
        findings = []
        for resource in parse_kubernetes(file_path):
            findings.extend(audit_k8s_resource(resource))
        return findings

    if resolved_type is None:
        return []

    raise ValueError(f"Unsupported IaC file type: {resolved_type!r}")
