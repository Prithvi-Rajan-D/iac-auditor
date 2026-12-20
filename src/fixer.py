"""Auto-remediation patch generation with diff output and 3-level static validation."""

from __future__ import annotations

from dataclasses import dataclass
import difflib
from pathlib import Path
import re
from typing import Any

import yaml

from src.models import Finding
from src.parsers import (
    classify_iac_file,
    parse_compose,
    parse_dockerfile,
    parse_kubernetes,
)
from src.rules import (
    COMPOSE_DANGEROUS_CAPS,
    K8S_DANGEROUS_CAPS,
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

RUNTIME_COMPATIBILITY_NOTE = (
    "Static validation verifies syntax and rule score reduction only; "
    "runtime permission and application compatibility require container integration testing."
)
_DEFAULT_NON_ROOT_USER = "10001:10001"
_HEALTHCHECK_TEMPLATE = (
    "# Template healthcheck: adjust endpoint command for your application.\n"
    "HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 "
    "CMD curl -fsS http://127.0.0.1:8000/health || exit 1"
)


@dataclass(frozen=True)
class FixValidationReport:
    """Three-level static validation summary for an auto-generated patch."""

    syntax_valid: bool
    score_before: float
    score_after: float
    security_improved: bool
    runtime_compatibility_note: str
    file_path: str = ""
    file_type: str = ""


def generate_unified_diff(original: str, fixed: str, filename: str) -> str:
    """Return a unified diff between original and fixed content, or empty string if identical."""
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            fixed.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )


def _normalize_cap(cap: str) -> str:
    upper = cap.strip().upper()
    return upper[4:] if upper.startswith("CAP_") else upper


def _is_root_user(user_spec: str) -> bool:
    user_part = user_spec.strip().split(":", 1)[0].strip().lower()
    return user_part in {"root", "0"}


def _fix_dockerfile_text(original: str, file_path: str) -> str:
    parsed = parse_dockerfile(original, file_path=file_path)
    if not parsed.instructions:
        return original

    final_stage_line = parsed.base_images[-1][1] if parsed.base_images else 1
    stage_users = [
        (user, line) for user, line in parsed.user_instructions if line >= final_stage_line
    ]
    needs_user = (not stage_users) or _is_root_user(stage_users[-1][0])
    needs_healthcheck = not parsed.has_healthcheck

    if not needs_user and not needs_healthcheck:
        return original

    lines = original.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"

    # Replace explicit root USER line or HEALTHCHECK NONE line in place when present.
    if needs_user and stage_users and _is_root_user(stage_users[-1][0]):
        user_idx = stage_users[-1][1] - 1
        if 0 <= user_idx < len(lines):
            lines[user_idx] = f"USER {_DEFAULT_NON_ROOT_USER}\n"
            needs_user = False

    if needs_healthcheck:
        for ins in reversed(parsed.instructions):
            if ins.instruction == "HEALTHCHECK" and ins.value.upper().startswith("NONE"):
                hc_idx = ins.line - 1
                if 0 <= hc_idx < len(lines):
                    lines[hc_idx] = f"{_HEALTHCHECK_TEMPLATE}\n"
                    needs_healthcheck = False
                break

    additions: list[str] = []
    if needs_user:
        additions.append(f"USER {_DEFAULT_NON_ROOT_USER}\n")
    if needs_healthcheck:
        additions.append(f"{_HEALTHCHECK_TEMPLATE}\n")

    if additions:
        insert_at = len(lines)
        for idx, raw_line in enumerate(lines):
            if idx + 1 < final_stage_line:
                continue
            if re.match(r"^\s*(?:CMD|ENTRYPOINT)\b", raw_line, flags=re.IGNORECASE):
                insert_at = idx
                break
        block = ["\n"] if insert_at > 0 and lines[insert_at - 1].strip() else []
        block.extend(additions)
        if insert_at < len(lines) and lines[insert_at].strip():
            block.append("\n")
        lines[insert_at:insert_at] = block

    return "".join(lines)


def _has_compose_limit(cfg: dict[str, Any], limit_name: str) -> bool:
    deploy = cfg.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict):
                val = limits.get(limit_name)
                if val is not None and str(val).strip() != "":
                    return True
    if limit_name == "memory":
        legacy = cfg.get("mem_limit")
        return legacy is not None and str(legacy).strip() != ""
    if limit_name == "cpus":
        legacy_cpus = cfg.get("cpus")
        legacy_quota = cfg.get("cpu_quota")
        return (legacy_cpus is not None and str(legacy_cpus).strip() != "") or (
            legacy_quota is not None and str(legacy_quota).strip() != ""
        )
    return False


def _fix_compose_text(original: str, file_path: str) -> str:
    try:
        data: Any = yaml.safe_load(original)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid Compose YAML in {file_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        return original

    changed = False
    for cfg in data["services"].values():
        if not isinstance(cfg, dict):
            continue

        if cfg.get("privileged") is True:
            cfg["privileged"] = False
            changed = True

        user_val = cfg.get("user")
        if user_val is not None and not isinstance(user_val, bool) and _is_root_user(str(user_val)):
            del cfg["user"]
            changed = True

        if not _has_compose_limit(cfg, "memory"):
            cfg["mem_limit"] = "512m"
            changed = True

        if not _has_compose_limit(cfg, "cpus"):
            cfg["cpus"] = "0.5"
            changed = True

        cap_add = cfg.get("cap_add")
        if isinstance(cap_add, list):
            kept = [
                cap
                for cap in cap_add
                if _normalize_cap(str(cap)) not in COMPOSE_DANGEROUS_CAPS
            ]
            if len(kept) != len(cap_add):
                if kept:
                    cfg["cap_add"] = kept
                else:
                    del cfg["cap_add"]
                changed = True

    if not changed:
        return original

    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)


def _fix_k8s_text(original: str, file_path: str) -> str:
    try:
        docs = [doc for doc in yaml.safe_load_all(original) if doc is not None]
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid Kubernetes YAML in {file_path}: {exc}") from exc

    if not docs:
        return original

    changed = False
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
            continue
        spec = doc.get("spec")
        if not isinstance(spec, dict):
            continue
        template = spec.get("template")
        if not isinstance(template, dict):
            continue
        pod_spec = template.get("spec")
        if not isinstance(pod_spec, dict):
            continue
        pod_sc = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}

        for key in ("containers", "initContainers"):
            containers = pod_spec.get(key)
            if not isinstance(containers, list):
                continue
            for container in containers:
                if not isinstance(container, dict):
                    continue

                sc = container.get("securityContext")
                if not isinstance(sc, dict):
                    sc = {}
                    sc_attached = False
                else:
                    sc_attached = True

                sc_changed = False
                if sc.get("privileged") is not False:
                    sc["privileged"] = False
                    sc_changed = True

                eff_non_root = (
                    sc.get("runAsNonRoot")
                    if "runAsNonRoot" in sc and sc.get("runAsNonRoot") is not None
                    else pod_sc.get("runAsNonRoot")
                )
                eff_user = (
                    sc.get("runAsUser")
                    if "runAsUser" in sc and sc.get("runAsUser") is not None
                    else pod_sc.get("runAsUser")
                )
                if eff_non_root is not True:
                    sc["runAsNonRoot"] = True
                    sc_changed = True
                if eff_user is not None and not isinstance(eff_user, bool) and str(eff_user).strip() == "0":
                    sc["runAsUser"] = 10001
                    sc_changed = True

                if sc.get("allowPrivilegeEscalation") is not False:
                    sc["allowPrivilegeEscalation"] = False
                    sc_changed = True

                if sc.get("readOnlyRootFilesystem") is not True:
                    sc["readOnlyRootFilesystem"] = True
                    sc_changed = True

                caps = sc.get("capabilities")
                if not isinstance(caps, dict):
                    caps = {}
                    caps_attached = False
                else:
                    caps_attached = True
                caps_changed = False

                drop_list = caps.get("drop")
                if not isinstance(drop_list, list):
                    caps["drop"] = ["ALL"]
                    caps_changed = True
                elif not any(str(item).strip().upper() == "ALL" for item in drop_list):
                    drop_list.append("ALL")
                    caps_changed = True

                add_list = caps.get("add")
                if isinstance(add_list, list):
                    kept_add = [
                        cap
                        for cap in add_list
                        if _normalize_cap(str(cap)) not in K8S_DANGEROUS_CAPS
                    ]
                    if len(kept_add) != len(add_list):
                        if kept_add:
                            caps["add"] = kept_add
                        else:
                            del caps["add"]
                        caps_changed = True

                if caps_changed:
                    if not caps_attached:
                        sc["capabilities"] = caps
                    sc_changed = True

                if sc_changed:
                    if not sc_attached:
                        container["securityContext"] = sc
                    changed = True

                resources = container.get("resources")
                if not isinstance(resources, dict):
                    resources = {}
                    res_attached = False
                else:
                    res_attached = True
                limits = resources.get("limits")
                if not isinstance(limits, dict):
                    limits = {}
                    limits_attached = False
                else:
                    limits_attached = True

                limits_changed = False
                if limits.get("cpu") is None or str(limits.get("cpu")).strip() == "":
                    limits["cpu"] = "500m"
                    limits_changed = True
                if limits.get("memory") is None or str(limits.get("memory")).strip() == "":
                    limits["memory"] = "256Mi"
                    limits_changed = True

                if limits_changed:
                    if not limits_attached:
                        resources["limits"] = limits
                    if not res_attached:
                        container["resources"] = resources
                    changed = True

    if not changed:
        return original

    return yaml.safe_dump_all(docs, sort_keys=False, default_flow_style=False)


def _audit_text(text: str, file_path: str, file_type: str) -> list[Finding]:
    if file_type == "dockerfile":
        return audit_dockerfile(parse_dockerfile(text, file_path=file_path))
    if file_type == "compose":
        return [
            finding
            for svc in parse_compose(text, file_path=file_path)
            for finding in audit_compose_service(svc)
        ]
    if file_type == "kubernetes":
        return [
            finding
            for res in parse_kubernetes(text, file_path=file_path)
            for finding in audit_k8s_resource(res)
        ]
    raise ValueError(f"Unsupported IaC file type: {file_type!r}")


def fix_content(
    original: str,
    file_path: str,
    file_type: str,
    policy: PolicyConfig | None = None,
) -> tuple[str, str, FixValidationReport]:
    """Generate a hardened patch, unified diff, and 3-level validation report without disk writes."""
    active_policy = policy if policy is not None else load_policy(None)
    before_findings = filter_findings(_audit_text(original, file_path, file_type), active_policy)
    before_score_info = calculate_risk_score(before_findings, active_policy)

    if file_type == "dockerfile":
        fixed = _fix_dockerfile_text(original, file_path)
    elif file_type == "compose":
        fixed = _fix_compose_text(original, file_path)
    elif file_type == "kubernetes":
        fixed = _fix_k8s_text(original, file_path)
    else:
        raise ValueError(f"Unsupported IaC file type: {file_type!r}")

    diff = generate_unified_diff(original, fixed, file_path)

    syntax_valid = True
    score_after = float(before_score_info["score"])
    raw_after = float(before_score_info["raw_score"])
    try:
        after_findings = filter_findings(_audit_text(fixed, file_path, file_type), active_policy)
        after_score_info = calculate_risk_score(after_findings, active_policy)
        score_after = float(after_score_info["score"])
        raw_after = float(after_score_info["raw_score"])
    except ValueError:
        syntax_valid = False

    score_before = float(before_score_info["score"])
    raw_before = float(before_score_info["raw_score"])
    security_improved = syntax_valid and (score_after < score_before or raw_after < raw_before)

    report = FixValidationReport(
        syntax_valid=syntax_valid,
        score_before=score_before,
        score_after=score_after,
        security_improved=security_improved,
        runtime_compatibility_note=RUNTIME_COMPATIBILITY_NOTE,
        file_path=file_path,
        file_type=file_type,
    )
    return fixed, diff, report


def fix_file(
    path: Path | str,
    policy: PolicyConfig | None = None,
    file_type: str | None = None,
    display_path: str | None = None,
) -> tuple[str, str, FixValidationReport]:
    """Read an IaC file and return its patched content, diff, and validation report."""
    target = Path(path)
    resolved_type = file_type if file_type is not None else classify_iac_file(target)
    if resolved_type is None:
        raise ValueError(f"Unsupported IaC file type: {target}")
    original = target.read_text(encoding="utf-8")
    label = display_path if display_path is not None else str(target)
    return fix_content(original, file_path=label, file_type=resolved_type, policy=policy)
