"""Unit tests for auto-remediation patch generation, diffs, and 3-level validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.cli import main
from src.fixer import RUNTIME_COMPATIBILITY_NOTE, fix_file

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    ("rel_path", "file_type"),
    [
        ("Dockerfile", "dockerfile"),
        ("docker-compose.yml", "compose"),
        ("k8s-stack.yml", "kubernetes"),
    ],
)
def test_fixer_improves_vulnerable_files_without_mutation(
    tmp_path: Path,
    rel_path: str,
    file_type: str,
) -> None:
    src_file = REPO_ROOT / "examples" / "vulnerable" / rel_path
    original_content = src_file.read_text(encoding="utf-8")
    copied = tmp_path / rel_path
    copied.write_text(original_content, encoding="utf-8")

    fixed, diff, report = fix_file(copied, file_type=file_type, display_path=rel_path)

    assert copied.read_text(encoding="utf-8") == original_content
    assert fixed != original_content
    assert diff.startswith(f"--- a/{rel_path}")
    assert f"+++ b/{rel_path}" in diff
    assert report.syntax_valid is True
    assert report.score_after < report.score_before
    assert report.security_improved is True
    assert report.runtime_compatibility_note == RUNTIME_COMPATIBILITY_NOTE
    assert "container integration testing" in report.runtime_compatibility_note


@pytest.mark.parametrize(
    ("rel_path", "file_type"),
    [
        ("Dockerfile", "dockerfile"),
        ("docker-compose.yml", "compose"),
        ("k8s-stack.yml", "kubernetes"),
    ],
)
def test_fixer_produces_empty_diff_on_hardened_files(
    rel_path: str,
    file_type: str,
) -> None:
    src_file = REPO_ROOT / "examples" / "hardened" / rel_path
    original_content = src_file.read_text(encoding="utf-8")

    fixed, diff, report = fix_file(src_file, file_type=file_type, display_path=rel_path)

    assert fixed == original_content
    assert diff == ""
    assert report.syntax_valid is True
    assert report.score_before == 0.0
    assert report.score_after == 0.0
    assert report.security_improved is False
    assert report.runtime_compatibility_note == RUNTIME_COMPATIBILITY_NOTE


def test_cli_fix_flag_outputs_diff_and_preserves_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vuln_dir = REPO_ROOT / "examples" / "vulnerable"
    hardened_dir = REPO_ROOT / "examples" / "hardened"
    snapshot = {
        p.name: p.read_text(encoding="utf-8")
        for p in vuln_dir.iterdir()
        if p.is_file()
    }

    rc_vuln = main(["scan", str(vuln_dir), "--fix"])
    assert rc_vuln == 1
    out_vuln = capsys.readouterr().out
    assert "--- a/Dockerfile" in out_vuln
    assert "--- a/docker-compose.yml" in out_vuln
    assert "--- a/k8s-stack.yml" in out_vuln
    assert "syntax_valid=True" in out_vuln
    assert "security_improved=True" in out_vuln
    assert RUNTIME_COMPATIBILITY_NOTE in out_vuln

    # Ensure original files remained completely untouched.
    for name, content in snapshot.items():
        assert (vuln_dir / name).read_text(encoding="utf-8") == content

    rc_hardened = main(["scan", str(hardened_dir), "--fix"])
    assert rc_hardened == 0
    out_hardened = capsys.readouterr().out
    assert "No auto-remediation changes proposed." in out_hardened
    assert "syntax_valid=True" in out_hardened
    assert RUNTIME_COMPATIBILITY_NOTE in out_hardened

    diff_file = tmp_path / "fixes.diff"
    rc_none = main(
        ["scan", str(vuln_dir), "--fix", "--fail-on", "NONE", "--output", str(diff_file)]
    )
    assert rc_none == 0
    assert "+++ b/Dockerfile" in diff_file.read_text(encoding="utf-8")
