"""Structured parsers and file discovery for Dockerfile, Compose, and Kubernetes YAML."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

import yaml

from src.models import (
    DockerfileInstruction,
    ParsedComposeService,
    ParsedDockerfile,
    ParsedK8sResource,
)

SUPPORTED_K8S_KINDS: frozenset[str] = frozenset(
    {"Deployment", "Service", "Ingress", "NetworkPolicy"}
)
IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}
)
NON_DOCKERFILE_SUFFIXES: frozenset[str] = frozenset(
    {".md", ".txt", ".json", ".py", ".yml", ".yaml", ".sh", ".bat", ".ps1"}
)
_MAX_PORT_RANGE = 1024
_DOC_SEPARATOR_RE = re.compile(r"^---(?:\s|$)")
_DOC_END_RE = re.compile(r"^\.\.\.(?:\s|$)")
_KEY_LINE_RE = re.compile(r"^(\s*)(?:['\"]?)([^'\":\s]+)(?:['\"]?)\s*:")
_KIND_LINE_RE = re.compile(r"^\s*kind\s*:")


def _read_source(path_or_text: str | Path, file_path: str | None) -> tuple[str, str]:
    """Read text from a file path or return raw input text with a resolved label."""
    if isinstance(path_or_text, Path):
        resolved = file_path or str(path_or_text)
        return path_or_text.read_text(encoding="utf-8"), resolved

    if "\n" not in path_or_text and "\r" not in path_or_text:
        try:
            candidate = Path(path_or_text)
            if candidate.is_file():
                resolved = file_path or str(candidate)
                return candidate.read_text(encoding="utf-8"), resolved
        except OSError:
            pass

    return path_or_text, file_path or "<memory>"


def _iter_dockerfile_logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued Dockerfile lines while keeping starting line numbers."""
    logical_lines: list[tuple[int, str]] = []
    buffer_parts: list[str] = []
    start_line = 0

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buffer_parts:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        else:
            # Comments inside a continuation are ignored by BuildKit/Docker.
            if stripped.startswith("#"):
                continue
            if not stripped:
                logical_lines.append((start_line, " ".join(buffer_parts).strip()))
                buffer_parts = []
                continue

        if raw_line.rstrip().endswith("\\"):
            fragment = raw_line.rstrip()[:-1].strip()
            if fragment:
                buffer_parts.append(fragment)
        else:
            if stripped:
                buffer_parts.append(stripped)
            if buffer_parts:
                logical_lines.append((start_line, " ".join(buffer_parts).strip()))
                buffer_parts = []

    if buffer_parts:
        logical_lines.append((start_line, " ".join(buffer_parts).strip()))

    return logical_lines


def _strip_matching_quotes(value: str) -> str:
    """Strip one pair of matching surrounding single or double quotes."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _parse_dockerfile_env(value: str) -> list[tuple[str, str]]:
    """Parse Dockerfile ENV in either KEY=VAL (multiple allowed) or legacy KEY VAL form."""
    stripped = value.strip()
    if not stripped:
        return []

    first_token = stripped.split(None, 1)[0]
    if "=" not in first_token:
        parts = stripped.split(None, 1)
        if len(parts) == 1:
            return [(parts[0], "",)]
        return [(parts[0], _strip_matching_quotes(parts[1].strip()))]

    pairs: list[tuple[str, str]] = []
    i = 0
    length = len(stripped)

    while i < length:
        while i < length and stripped[i].isspace():
            i += 1
        if i >= length:
            break

        eq_pos = stripped.find("=", i)
        if eq_pos == -1:
            break

        key = stripped[i:eq_pos].strip()
        i = eq_pos + 1
        val_chars: list[str] = []
        quote: str | None = None

        while i < length:
            ch = stripped[i]
            if quote is not None:
                if ch == "\\" and quote == '"' and i + 1 < length:
                    val_chars.append(stripped[i + 1])
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                    i += 1
                    continue
                val_chars.append(ch)
                i += 1
            else:
                if ch in {"'", '"'}:
                    quote = ch
                    i += 1
                    continue
                if ch == "\\" and i + 1 < length:
                    val_chars.append(stripped[i + 1])
                    i += 2
                    continue
                if ch.isspace():
                    break
                val_chars.append(ch)
                i += 1

        if key:
            pairs.append((key, "".join(val_chars)))

    return pairs


def _parse_exposed_ports(value: str) -> list[int]:
    """Extract numeric port numbers from a Dockerfile EXPOSE instruction value."""
    ports: list[int] = []
    for token in value.split():
        port_spec = token.split("/", 1)[0].strip()
        if port_spec.isdigit():
            ports.append(int(port_spec))
        elif "-" in port_spec:
            bounds = port_spec.split("-", 1)
            if bounds[0].isdigit() and bounds[1].isdigit():
                start_port, end_port = int(bounds[0]), int(bounds[1])
                if start_port <= end_port and (end_port - start_port) <= _MAX_PORT_RANGE:
                    ports.extend(range(start_port, end_port + 1))
    return ports


def _parse_from_image(value: str) -> str | None:
    """Extract base image reference from a Dockerfile FROM instruction value."""
    tokens = value.split()
    idx = 0
    while idx < len(tokens) and tokens[idx].startswith("--"):
        idx += 1
    if idx >= len(tokens):
        return None
    return tokens[idx]


def parse_dockerfile(
    path_or_text: str | Path,
    file_path: str | None = None,
) -> ParsedDockerfile:
    """Parse a Dockerfile from a file path or raw text string."""
    text, resolved_path = _read_source(path_or_text, file_path)
    instructions: list[DockerfileInstruction] = []
    base_images: list[tuple[str, int]] = []
    user_instructions: list[tuple[str, int]] = []
    exposed_ports: list[tuple[int, int]] = []
    env_vars: list[tuple[str, str, int]] = []
    has_healthcheck = False

    for line_no, logical_line in _iter_dockerfile_logical_lines(text):
        parts = logical_line.split(None, 1)
        instr = parts[0].upper()
        value = parts[1].strip() if len(parts) > 1 else ""
        instructions.append(DockerfileInstruction(instruction=instr, value=value, line=line_no))

        if instr == "FROM":
            image = _parse_from_image(value)
            if image:
                base_images.append((image, line_no))
        elif instr == "USER" and value:
            user_instructions.append((value, line_no))
        elif instr == "EXPOSE" and value:
            for port in _parse_exposed_ports(value):
                exposed_ports.append((port, line_no))
        elif instr == "ENV" and value:
            for key, env_val in _parse_dockerfile_env(value):
                env_vars.append((key, env_val, line_no))
        elif instr == "HEALTHCHECK":
            has_healthcheck = not value.upper().startswith("NONE")

    return ParsedDockerfile(
        file_path=resolved_path,
        instructions=instructions,
        base_images=base_images,
        user_instructions=user_instructions,
        exposed_ports=exposed_ports,
        env_vars=env_vars,
        has_healthcheck=has_healthcheck,
    )


def _find_compose_service_lines(text: str) -> dict[str, int]:
    """Scan raw Compose YAML text to record approximate line numbers for service keys."""
    service_lines: dict[str, int] = {}
    in_services = False
    service_indent: int | None = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_services:
            if indent == 0 and re.match(r"^services\s*:", raw_line):
                in_services = True
            continue

        if indent == 0 and not raw_line.startswith(" "):
            break

        if service_indent is None:
            match = _KEY_LINE_RE.match(raw_line)
            if match:
                service_indent = indent
                service_lines[match.group(2)] = line_no
        elif indent == service_indent:
            match = _KEY_LINE_RE.match(raw_line)
            if match:
                service_lines[match.group(2)] = line_no

    return service_lines


def parse_compose(
    path_or_text: str | Path,
    file_path: str | None = None,
) -> list[ParsedComposeService]:
    """Parse services from a Docker Compose YAML file or raw text string."""
    text, resolved_path = _read_source(path_or_text, file_path)
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid Compose YAML in {resolved_path}: {exc}") from exc

    if not isinstance(data, dict):
        return []

    services = data.get("services")
    if not isinstance(services, dict):
        return []

    line_map = _find_compose_service_lines(text)
    result: list[ParsedComposeService] = []

    for name, cfg in services.items():
        if cfg is None:
            raw_cfg: dict[str, Any] = {}
        elif isinstance(cfg, dict):
            raw_cfg = cfg
        else:
            continue
        svc_name = str(name)
        result.append(
            ParsedComposeService(
                name=svc_name,
                file_path=resolved_path,
                line=line_map.get(svc_name, 1),
                raw=raw_cfg,
            )
        )

    return result


def _find_yaml_doc_lines(text: str) -> list[int]:
    """Return approximate start line numbers for each non-empty YAML document."""
    doc_lines: list[int] = []
    first_content_line: int | None = None
    kind_line: int | None = None

    def flush_segment() -> None:
        nonlocal first_content_line, kind_line
        if first_content_line is not None:
            doc_lines.append(kind_line if kind_line is not None else first_content_line)
        first_content_line = None
        kind_line = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if _DOC_SEPARATOR_RE.match(raw_line) or _DOC_END_RE.match(raw_line):
            flush_segment()
            continue

        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if first_content_line is None:
            first_content_line = line_no
        if kind_line is None and _KIND_LINE_RE.match(raw_line):
            kind_line = line_no

    flush_segment()
    return doc_lines


def parse_kubernetes(
    path_or_text: str | Path,
    file_path: str | None = None,
) -> list[ParsedK8sResource]:
    """Parse supported Kubernetes resources from a single- or multi-document YAML input."""
    text, resolved_path = _read_source(path_or_text, file_path)
    try:
        raw_docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid Kubernetes YAML in {resolved_path}: {exc}") from exc

    non_empty_docs = [doc for doc in raw_docs if doc is not None]
    doc_lines = _find_yaml_doc_lines(text)
    resources: list[ParsedK8sResource] = []

    for idx, doc in enumerate(non_empty_docs):
        if not isinstance(doc, dict):
            continue

        kind = str(doc.get("kind", "")).strip()
        if kind not in SUPPORTED_K8S_KINDS:
            continue

        metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(metadata.get("name", "unnamed")).strip() or "unnamed"
        namespace = str(metadata.get("namespace", "default")).strip() or "default"
        line = doc_lines[idx] if idx < len(doc_lines) else 1

        resources.append(
            ParsedK8sResource(
                kind=kind,
                name=name,
                namespace=namespace,
                file_path=resolved_path,
                line=line,
                raw=doc,
            )
        )

    return resources


def classify_iac_file(path: Path) -> str | None:
    """Classify a single file path as dockerfile, compose, kubernetes, or None."""
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if name_lower == "dockerfile" or name_lower.endswith(".dockerfile"):
        return "dockerfile"
    if name_lower.startswith("dockerfile") and suffix_lower not in NON_DOCKERFILE_SUFFIXES:
        return "dockerfile"

    if suffix_lower in {".yml", ".yaml"}:
        if name_lower.startswith("docker-compose") or name_lower.startswith("compose"):
            return "compose"
        return "kubernetes"

    return None


def discover_iac_files(root: Path) -> dict[str, list[Path]]:
    """Discover and classify IaC files under root into dockerfile, compose, and kubernetes."""
    discovered: dict[str, list[Path]] = {
        "dockerfile": [],
        "compose": [],
        "kubernetes": [],
    }
    if not root.exists():
        return discovered

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.relative_to(root).parts):
            continue

        file_type = classify_iac_file(path)
        if file_type in {"dockerfile", "compose"}:
            discovered[file_type].append(path)
        elif file_type == "kubernetes":
            try:
                if parse_kubernetes(path):
                    discovered["kubernetes"].append(path)
            except (OSError, ValueError):
                continue

    return discovered
