"""Shannon-entropy and pattern-based secret detection with value redaction."""

from __future__ import annotations

from collections import Counter
import math
import re

from src.models import Finding, Severity

_MIN_SECRET_LENGTH = 12
_MIN_STANDALONE_LENGTH = 20
_KEY_ENTROPY_THRESHOLD = 3.5
_STANDALONE_ENTROPY_THRESHOLD = 4.2

_PLACEHOLDER_FULL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^\{\{.*?\}\}$"),
    re.compile(r"^<[^>]+>$"),
)
_PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "changeme",
    "change_me",
    "change-me",
    "example",
    "placeholder",
)

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "AWS access key",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    ),
    (
        "GitHub token",
        re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "private key header",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    (
        "JWT token",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
    ),
)

_SUSPICIOUS_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|"
    r"private[-_]?key|auth[-_]?token|credential|signing[-_]?key|"
    r"encryption[-_]?key|bearer|db[-_]?pass)"
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character for the given string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return 0.0 if entropy == 0.0 else entropy


def _strip_quotes(value: str) -> str:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {"'", '"'}:
        return stripped[1:-1].strip()
    return stripped


def _is_placeholder(value: str) -> bool:
    if not value or len(value) < _MIN_SECRET_LENGTH:
        return True
    if any(pattern.fullmatch(value) for pattern in _PLACEHOLDER_FULL_PATTERNS):
        return True
    lower = value.lower()
    return any(token in lower for token in _PLACEHOLDER_SUBSTRINGS)


def _redact(value: str) -> str:
    """Return a redacted representation that omits secret plaintext."""
    if "PRIVATE KEY-----" in value:
        return "[REDACTED PRIVATE KEY]"
    if len(value) >= 16:
        return f"{value[:4]}...[{len(value)} chars redacted]"
    return f"{value[:2]}...[{len(value)} chars redacted]"


def scan_value_for_secret(
    key: str,
    value: str,
    file_path: str,
    line: int,
    resource: str,
) -> Finding | None:
    """Scan a key/value pair for credential patterns or high-entropy secrets."""
    cleaned = _strip_quotes(value)
    if _is_placeholder(cleaned):
        return None

    for label, pattern in _CREDENTIAL_PATTERNS:
        match = pattern.search(cleaned)
        if match:
            redacted = _redact(match.group(0))
            return Finding(
                rule_id="SEC-001",
                title="Hardcoded secret detected",
                severity=Severity.HIGH,
                file_path=file_path,
                line=line,
                resource=resource,
                message=(
                    f"Key '{key}' matches {label} pattern (value={redacted})."
                ),
                remediation=(
                    "Remove the hardcoded credential and inject it at runtime via a "
                    "secret manager, mounted secret file, or environment reference."
                ),
                cwe_id="CWE-798",
            )

    entropy = shannon_entropy(cleaned)
    is_suspicious_key = bool(_SUSPICIOUS_KEY_RE.search(key))
    if is_suspicious_key and entropy >= _KEY_ENTROPY_THRESHOLD:
        redacted = _redact(cleaned)
        return Finding(
            rule_id="SEC-001",
            title="Hardcoded secret detected",
            severity=Severity.HIGH,
            file_path=file_path,
            line=line,
            resource=resource,
            message=(
                f"Key '{key}' contains a high-entropy value "
                f"(entropy={entropy:.2f}, value={redacted})."
            ),
            remediation=(
                "Remove the hardcoded credential and inject it at runtime via a "
                "secret manager, mounted secret file, or environment reference."
            ),
            cwe_id="CWE-798",
        )

    if len(cleaned) >= _MIN_STANDALONE_LENGTH and entropy >= _STANDALONE_ENTROPY_THRESHOLD:
        redacted = _redact(cleaned)
        return Finding(
            rule_id="SEC-001",
            title="Hardcoded secret detected",
            severity=Severity.HIGH,
            file_path=file_path,
            line=line,
            resource=resource,
            message=(
                f"Key '{key}' contains a high-entropy standalone string "
                f"(entropy={entropy:.2f}, value={redacted})."
            ),
            remediation=(
                "Verify whether this value is a credential; if so, remove it and "
                "load it from a secret store at runtime."
            ),
            cwe_id="CWE-798",
        )

    return None
