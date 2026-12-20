"""Unit tests for Shannon entropy calculation and secret scanning."""

from __future__ import annotations

import math

import pytest

from src.models import Severity
from src.secrets import scan_value_for_secret, shannon_entropy


def test_shannon_entropy_math() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaa") == 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-9)
    assert math.isclose(shannon_entropy("abcd"), 2.0, rel_tol=1e-9)
    assert shannon_entropy("9fK2mP7qX4vL8nR1zB6tW3yC") > 4.2


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("AWS_KEY", "AKIA9X2K4M7P8Q1R3T5V"),
        ("GH_TOKEN", "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
        ("SSH_KEY", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA"),
        (
            "AUTH_HEADER",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        ("DB_PASSWORD", "Str0ng!Pass#2026"),
        ("OPAQUE_SETTING", "xQ9!mK2#vP7@zR4$nL8%tW3&cB6*yH1"),
    ],
)
def test_scan_value_detects_and_redacts_secrets(key: str, value: str) -> None:
    finding = scan_value_for_secret(
        key=key,
        value=value,
        file_path="app.env",
        line=12,
        resource=f"ENV {key}",
    )

    assert finding is not None
    assert finding.severity == Severity.HIGH
    assert finding.cwe_id == "CWE-798"
    assert finding.line == 12
    assert finding.file_path == "app.env"
    # Ensure full plaintext secret never appears in the reported message.
    assert value not in finding.message
    if "PRIVATE KEY" in value:
        assert "[REDACTED PRIVATE KEY]" in finding.message
    else:
        assert "redacted]" in finding.message


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("API_TOKEN", "${API_TOKEN}"),
        ("API_TOKEN", "${API_TOKEN:-default}"),
        ("API_TOKEN", "$RUNTIME_TOKEN"),
        ("DB_PASSWORD", "{{ .Values.dbPassword }}"),
        ("SECRET_KEY", "<placeholder-secret>"),
        ("DB_PASSWORD", "changeme123456"),
        ("API_KEY", "my-example-api-key-value"),
        ("TOKEN", "short123"),
        ("EMPTY", ""),
        ("APP_MODE", "production_mode_only"),
        ("LOG_DIR", "/var/log/service/output"),
    ],
)
def test_scan_value_skips_placeholders_and_benign_values(key: str, value: str) -> None:
    assert (
        scan_value_for_secret(
            key=key,
            value=value,
            file_path="Dockerfile",
            line=5,
            resource=f"ENV {key}",
        )
        is None
    )
