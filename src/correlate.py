"""Cross-file correlation rules for compound risks across Dockerfile, Compose, and Kubernetes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.models import (
    Finding,
    ParsedComposeService,
    ParsedDockerfile,
    ParsedK8sResource,
    Severity,
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
_EXPOSED_SERVICE_TYPES: frozenset[str] = frozenset({"LoadBalancer", "NodePort"})


def _get_dict(mapping: dict[str, Any], key: str) -> dict[str, Any]:
    val = mapping.get(key)
    return val if isinstance(val, dict) else {}


def _extract_external_ports(service_raw: dict[str, Any]) -> list[str]:
    """Return Compose port bindings exposed beyond loopback interfaces."""
    ports = service_raw.get("ports")
    if not isinstance(ports, list):
        return []

    external: list[str] = []
    for entry in ports:
        if isinstance(entry, dict):
            published = entry.get("published")
            if published is None or str(published).strip() == "":
                continue
            host_ip = str(entry.get("host_ip", "")).strip().strip("[]").lower()
            if host_ip in _LOOPBACK_HOSTS:
                continue
            external.append(f"{host_ip}:{published}" if host_ip else str(published))
        elif isinstance(entry, str):
            spec = entry.split("/", 1)[0].strip()
            if not spec or ":" not in spec:
                continue
            if spec.startswith("["):
                close_idx = spec.find("]")
                if close_idx == -1:
                    continue
                host_ip = spec[1:close_idx].strip().lower()
                if host_ip in _LOOPBACK_HOSTS:
                    continue
                external.append(spec)
            else:
                parts = spec.split(":")
                if len(parts) == 2 and parts[0].strip():
                    external.append(spec)
                elif len(parts) == 3:
                    host_ip = parts[0].strip().lower()
                    if host_ip not in _LOOPBACK_HOSTS:
                        external.append(spec)

    return external


def _resolve_build_dockerfile(service: ParsedComposeService) -> Path | None:
    """Resolve the Dockerfile path referenced by a Compose service build directive."""
    build = service.raw.get("build")
    if build is None:
        return None

    if isinstance(build, str):
        context = build.strip() or "."
        dockerfile_name = "Dockerfile"
    elif isinstance(build, dict):
        context = str(build.get("context", ".")).strip() or "."
        dockerfile_name = str(build.get("dockerfile", "Dockerfile")).strip() or "Dockerfile"
    else:
        return None

    base_dir = Path(service.file_path).parent if service.file_path != "<memory>" else Path(".")
    candidate = base_dir / context / dockerfile_name
    try:
        return candidate.resolve()
    except OSError:
        return candidate


def _service_selects_labels(selector: dict[str, Any], pod_labels: dict[str, Any]) -> bool:
    """Return True if a non-empty Service selector matches all labels on a pod template."""
    if not selector:
        return False
    return all(key in pod_labels and str(pod_labels[key]) == str(val) for key, val in selector.items())


def _match_expressions(expressions: Any, pod_labels: dict[str, Any]) -> bool:
    """Evaluate Kubernetes labelSelector matchExpressions against pod labels."""
    if not isinstance(expressions, list):
        return True

    for expr in expressions:
        if not isinstance(expr, dict):
            return False
        key = expr.get("key")
        operator = expr.get("operator")
        values = expr.get("values") if isinstance(expr.get("values"), list) else []
        str_values = {str(v) for v in values}

        if operator == "In":
            if key not in pod_labels or str(pod_labels[key]) not in str_values:
                return False
        elif operator == "NotIn":
            if key in pod_labels and str(pod_labels[key]) in str_values:
                return False
        elif operator == "Exists":
            if key not in pod_labels:
                return False
        elif operator == "DoesNotExist":
            if key in pod_labels:
                return False
        else:
            return False

    return True


def _netpol_selects_labels(pod_selector: dict[str, Any], pod_labels: dict[str, Any]) -> bool:
    """Return True if a NetworkPolicy podSelector matches the given pod labels."""
    match_labels = pod_selector.get("matchLabels")
    match_expressions = pod_selector.get("matchExpressions")

    # An empty podSelector selects every pod in the namespace.
    if not match_labels and not match_expressions:
        return True

    if isinstance(match_labels, dict):
        if not all(
            key in pod_labels and str(pod_labels[key]) == str(val)
            for key, val in match_labels.items()
        ):
            return False
    elif match_labels is not None:
        return False

    return _match_expressions(match_expressions, pod_labels)


def _get_pod_labels(deployment: ParsedK8sResource) -> dict[str, Any]:
    spec = _get_dict(deployment.raw, "spec")
    template = _get_dict(spec, "template")
    metadata = _get_dict(template, "metadata")
    return _get_dict(metadata, "labels")


def _extract_ingress_service_names(ingress: ParsedK8sResource) -> set[str]:
    """Collect backend Service names referenced by a Kubernetes Ingress."""
    spec = _get_dict(ingress.raw, "spec")
    names: set[str] = set()

    for default_key in ("defaultBackend", "backend"):
        backend = _get_dict(spec, default_key)
        svc_name = _get_dict(backend, "service").get("name") or backend.get("serviceName")
        if isinstance(svc_name, str) and svc_name.strip():
            names.add(svc_name.strip())

    rules = spec.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            paths = _get_dict(rule, "http").get("paths")
            if not isinstance(paths, list):
                continue
            for path_entry in paths:
                if not isinstance(path_entry, dict):
                    continue
                backend = _get_dict(path_entry, "backend")
                svc_name = _get_dict(backend, "service").get("name") or backend.get("serviceName")
                if isinstance(svc_name, str) and svc_name.strip():
                    names.add(svc_name.strip())

    return names


def _deployment_rule_ids(deployment: ParsedK8sResource, findings: list[Finding]) -> set[str]:
    base_label = f"{deployment.namespace}/Deployment/{deployment.name}"
    return {
        f.rule_id
        for f in findings
        if f.file_path == deployment.file_path
        and (f.resource == base_label or f.resource.startswith(f"{base_label}:"))
    }


def correlate_findings(
    dockerfiles: list[ParsedDockerfile],
    compose_services: list[ParsedComposeService],
    k8s_resources: list[ParsedK8sResource],
    findings: list[Finding],
) -> list[Finding]:
    """Detect compound cross-file security risks and return CORR-* findings."""
    correlated: list[Finding] = []

    # Index Dockerfiles by resolved path and their DF-001/DF-004 findings.
    dockerfile_by_path: dict[Path, ParsedDockerfile] = {}
    df_risk_rules: dict[str, set[str]] = {}
    for df in dockerfiles:
        try:
            resolved = Path(df.file_path).resolve()
        except OSError:
            resolved = Path(df.file_path)
        dockerfile_by_path[resolved] = df
        df_risk_rules[df.file_path] = {
            f.rule_id
            for f in findings
            if f.file_path == df.file_path and f.rule_id in {"DF-001", "DF-004"}
        }

    # CORR-001: externally published Compose service built from a vulnerable Dockerfile.
    for service in compose_services:
        external_ports = _extract_external_ports(service.raw)
        if not external_ports:
            continue
        df_path = _resolve_build_dockerfile(service)
        if df_path is None:
            continue
        matched_df = dockerfile_by_path.get(df_path)
        if matched_df is None:
            continue
        triggered = sorted(df_risk_rules.get(matched_df.file_path, set()))
        if not triggered:
            continue

        correlated.append(
            Finding(
                rule_id="CORR-001",
                title="Exposed Compose service built from vulnerable Dockerfile",
                severity=Severity.CRITICAL,
                file_path=service.file_path,
                line=service.line,
                resource=f"service/{service.name}",
                message=(
                    f"Service '{service.name}' publishes external port(s) "
                    f"{', '.join(external_ports)} and builds from '{matched_df.file_path}' "
                    f"with {', '.join(triggered)}."
                ),
                remediation=(
                    "Bind ports to internal interfaces where possible and remediate "
                    "non-root USER (DF-001) and hardcoded ENV secrets (DF-004) in the Dockerfile."
                ),
                cwe_id="CWE-284",
                correlated_resources=(f"service/{service.name}", matched_df.file_path),
            )
        )

    deployments = [res for res in k8s_resources if res.kind == "Deployment"]
    k8s_services = [res for res in k8s_resources if res.kind == "Service"]
    netpols = [res for res in k8s_resources if res.kind == "NetworkPolicy"]
    ingresses = [res for res in k8s_resources if res.kind == "Ingress"]

    services_by_ns_name: dict[tuple[str, str], ParsedK8sResource] = {
        (svc.namespace, svc.name): svc for svc in k8s_services
    }
    deploy_rules: dict[tuple[str, str, str], set[str]] = {
        (dep.file_path, dep.namespace, dep.name): _deployment_rule_ids(dep, findings)
        for dep in deployments
    }

    # CORR-002: LoadBalancer/NodePort Service -> non-hardened Deployment without NetworkPolicy.
    for svc in k8s_services:
        svc_spec = _get_dict(svc.raw, "spec")
        svc_type = str(svc_spec.get("type", "ClusterIP")).strip()
        if svc_type not in _EXPOSED_SERVICE_TYPES:
            continue
        selector = _get_dict(svc_spec, "selector")
        if not selector:
            continue

        for dep in deployments:
            if dep.namespace != svc.namespace:
                continue
            pod_labels = _get_pod_labels(dep)
            if not _service_selects_labels(selector, pod_labels):
                continue
            dep_rule_set = deploy_rules.get((dep.file_path, dep.namespace, dep.name), set())
            if "K8S-002" not in dep_rule_set:
                continue

            has_matching_netpol = any(
                np.namespace == dep.namespace
                and isinstance(_get_dict(np.raw, "spec").get("podSelector"), dict)
                and _netpol_selects_labels(_get_dict(np.raw, "spec")["podSelector"], pod_labels)
                for np in netpols
            )
            if has_matching_netpol:
                continue

            svc_label = f"{svc.namespace}/Service/{svc.name}"
            dep_label = f"{dep.namespace}/Deployment/{dep.name}"
            correlated.append(
                Finding(
                    rule_id="CORR-002",
                    title="Exposed Kubernetes Deployment lacks non-root policy and NetworkPolicy",
                    severity=Severity.CRITICAL,
                    file_path=svc.file_path,
                    line=svc.line,
                    resource=svc_label,
                    message=(
                        f"{svc_type} Service '{svc.name}' routes to Deployment '{dep.name}' "
                        f"with K8S-002 and no matching NetworkPolicy in namespace '{dep.namespace}'."
                    ),
                    remediation=(
                        "Enforce runAsNonRoot: true on the Deployment and add a NetworkPolicy "
                        "matching its pod labels in the same namespace."
                    ),
                    cwe_id="CWE-284",
                    correlated_resources=(svc_label, dep_label),
                )
            )

    # CORR-003: Ingress -> Service -> Deployment with K8S-001 or K8S-006.
    seen_corr_003: set[tuple[str, str, str, str]] = set()
    for ingress in ingresses:
        for svc_name in sorted(_extract_ingress_service_names(ingress)):
            svc = services_by_ns_name.get((ingress.namespace, svc_name))
            if svc is None:
                continue
            selector = _get_dict(_get_dict(svc.raw, "spec"), "selector")
            if not selector:
                continue

            for dep in deployments:
                if dep.namespace != ingress.namespace:
                    continue
                if not _service_selects_labels(selector, _get_pod_labels(dep)):
                    continue
                key = (ingress.namespace, ingress.name, dep.namespace, dep.name)
                if key in seen_corr_003:
                    continue
                dep_rule_set = deploy_rules.get((dep.file_path, dep.namespace, dep.name), set())
                matched_rules = sorted(dep_rule_set & {"K8S-001", "K8S-006"})
                if not matched_rules:
                    continue

                seen_corr_003.add(key)
                ing_label = f"{ingress.namespace}/Ingress/{ingress.name}"
                svc_label = f"{svc.namespace}/Service/{svc.name}"
                dep_label = f"{dep.namespace}/Deployment/{dep.name}"
                correlated.append(
                    Finding(
                        rule_id="CORR-003",
                        title="Ingress-exposed Deployment allows privilege escalation or root caps",
                        severity=Severity.HIGH,
                        file_path=ingress.file_path,
                        line=ingress.line,
                        resource=ing_label,
                        message=(
                            f"Ingress '{ingress.name}' routes via Service '{svc.name}' to "
                            f"Deployment '{dep.name}' with {', '.join(matched_rules)}."
                        ),
                        remediation=(
                            "Remove privileged: true, set allowPrivilegeEscalation: false, "
                            "and drop ALL capabilities on Ingress-exposed workloads."
                        ),
                        cwe_id="CWE-250",
                        correlated_resources=(ing_label, svc_label, dep_label),
                    )
                )

    return correlated
