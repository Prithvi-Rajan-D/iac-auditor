# iac-auditor

`iac-auditor` is a Python 3.11 static security auditor for Dockerfiles, Docker Compose files, and Kubernetes YAML manifests. It combines structured CIS/CWE-mapped rules, Shannon-entropy secret detection with redaction, cross-file correlation, SARIF 2.1.0 reporting, baseline suppression, and non-destructive `--fix` patch previews.

## Supported Rules & Standards

| Rule ID | Severity | CWE | CIS | Description |
| --- | --- | --- | --- | --- |
| `DF-001` | HIGH | CWE-250 | 4.1 | Missing non-root `USER` in final stage or effective `USER` is `root`/`0` |
| `DF-002` | MEDIUM | - | 4.7 | Base image uses `:latest` or omits an explicit tag or digest |
| `DF-003` | LOW | - | 4.6 | Missing active `HEALTHCHECK` instruction (including `HEALTHCHECK NONE`) |
| `DF-004` | HIGH | CWE-798 | 4.10 | Hardcoded secret detected in `ENV` (value redacted) |
| `DF-005` | MEDIUM | CWE-250 | - | Exposes sensitive port (`22`, `2375`, `2376`, `3306`, `5432`, `6379`, `27017`) |
| `DC-001` | CRITICAL | CWE-250 | 5.4 | Compose service sets `privileged: true` |
| `DC-002` | HIGH | CWE-250 | 5.10 | Compose service sets `user` to `0` or `root` |
| `DC-003` | MEDIUM | CWE-770 | 5.10 | Compose service missing memory or CPU limit (`deploy.resources.limits` or `mem_limit`/`cpus`) |
| `DC-004` | HIGH | CWE-250 | 5.3 | Compose `cap_add` includes `ALL`, `SYS_ADMIN`, or `NET_ADMIN` |
| `DC-005` | HIGH | CWE-798 | - | Hardcoded secret detected in Compose `environment` (value redacted) |
| `K8S-001` | CRITICAL | CWE-250 | - | Container sets `securityContext.privileged: true` |
| `K8S-002` | HIGH | CWE-250 | - | Missing effective `runAsNonRoot: true` or effective `runAsUser: 0` |
| `K8S-003` | MEDIUM | CWE-770 | - | Container missing `resources.limits.cpu` or `resources.limits.memory` |
| `K8S-004` | MEDIUM | CWE-732 | - | `securityContext.readOnlyRootFilesystem` is not `true` |
| `K8S-005` | MEDIUM | - | - | Container image uses `:latest` or omits an explicit tag or digest |
| `K8S-006` | HIGH | CWE-250 | - | `allowPrivilegeEscalation` is not `false` or `capabilities.add` includes `ALL`/`SYS_ADMIN` |
| `K8S-007` | HIGH | CWE-798 | - | Hardcoded secret in literal container `env[].value` (`valueFrom` references are skipped) |
| `CORR-001` | CRITICAL | CWE-284 | - | Compose service publishes an external port and builds from a Dockerfile with `DF-001` or `DF-004` |
| `CORR-002` | CRITICAL | CWE-284 | - | `LoadBalancer`/`NodePort` Service selects a Deployment with `K8S-002` and no matching `NetworkPolicy` in the same namespace |
| `CORR-003` | HIGH | CWE-250 | - | `Ingress` routes via a `Service` to a Deployment with `K8S-001` or `K8S-006` |

## Scoring Heuristic

Risk scoring is driven by `policy.yml`:

- Default severity weights: `CRITICAL=25`, `HIGH=15`, `MEDIUM=8`, `LOW=3`
- Compound multiplier: `compound_multiplier=1.25` (applied to `CORR-*` findings)
- Score cap: `100.0` (both `raw_score` and capped `score` are reported)
- Default fail threshold: `fail_on: HIGH`
- Rule exclusions: `disabled_rules: []`

This score is a **configurable project-defined prioritization heuristic** defined in `policy.yml`. It is not a formal industry risk standard such as CVSS or CIS scoring.

## CLI Usage

Run from the repository root with the virtual environment activated (or invoke `.venv\Scripts\python.exe` on Windows):

```bash
# Terminal summary (uses built-in defaults or pass --policy policy.yml)
python -m src.cli scan examples/vulnerable --policy policy.yml

# JSON report
python -m src.cli scan examples/vulnerable --policy policy.yml --format json --output report.json

# SARIF 2.1.0 report
python -m src.cli scan examples/vulnerable --policy policy.yml --format sarif --output report.sarif

# Write a baseline of existing findings, then suppress those on subsequent scans
python -m src.cli scan examples/vulnerable --policy policy.yml --write-baseline baseline.json
python -m src.cli scan examples/vulnerable --policy policy.yml --baseline baseline.json

# Override exit-code threshold (CRITICAL, HIGH, MEDIUM, LOW, or NONE)
python -m src.cli scan examples/vulnerable --fail-on CRITICAL
python -m src.cli scan examples/vulnerable --fail-on NONE

# Preview non-destructive auto-remediation unified diffs and validation summaries
python -m src.cli scan examples/vulnerable --policy policy.yml --fix
```

Exit codes: `0` when no unsuppressed finding meets the threshold (or `--fail-on NONE`), `1` when the policy gate fails, and `2` on invalid paths, malformed input, or CLI usage errors.

## Validation Levels for `--fix`

`--fix` prints unified diffs without modifying files on disk and produces a `FixValidationReport` with three explicit levels:

1. **Syntax validation (`syntax_valid`)**: Re-parses the patched content using `parse_dockerfile`, `parse_compose`, or `parse_kubernetes`.
2. **Security-rule re-check (`score_before`, `score_after`, `security_improved`)**: Re-runs the rule checks on the original and patched text to verify heuristic score reduction.
3. **Runtime/compatibility caveat (`runtime_compatibility_note`)**: Static checks cannot confirm application permission safety or runtime behavior; non-root UIDs, read-only root filesystems, dropped capabilities, healthcheck commands, and resource limits require container integration testing.

## Evaluation Results

Evaluated using `python evaluation/evaluate.py` against `examples/vulnerable/` and `examples/hardened/` on:

- Machine: ASUS TUF Gaming F15 FX506LHB
- CPU: Intel Core i5-10300H 2.50 GHz (4C/8T)
- Memory: 16 GB RAM
- OS: Windows 11 Home 25H2
- Runtime: Python 3.11.9

Metrics recorded in [evaluation/metrics.csv](evaluation/metrics.csv):

| Metric | Value |
| --- | --- |
| `vulnerable_findings` | `21` |
| `vulnerable_raw_score` | `317.25` |
| `vulnerable_capped_score` | `100.0` |
| `post_fix_findings` | `7` |
| `post_fix_raw_score` | `100.25` |
| `post_fix_capped_score` | `100.0` |
| `hardened_findings` | `0` |
| `hardened_raw_score` | `0.0` |
| `hardened_capped_score` | `0.0` |
| `true_positives` | `20` |
| `false_positives` | `0` |
| `false_negatives` | `0` |
| `precision` | `1.0` |
| `recall` | `1.0` |
| `f1` | `1.0` |

`vulnerable_findings` is `21` while `true_positives` is `20` because `K8S-006` fires twice on `examples/vulnerable/k8s-stack.yml` (once for `allowPrivilegeEscalation: true` and once for `capabilities.add: [SYS_ADMIN]`), while ground-truth accuracy counts distinct rule IDs. After `--fix`, `CORR-002` and `CORR-003` are cleared and `7` findings remain (`DF-002`, `DF-004`, `DF-005`, `DC-005`, `K8S-005`, `K8S-007`, and `CORR-001` driven by `DF-004`), which require manual remediation.

![Evaluation risk comparison](evaluation/risk_comparison.png)

## Project Structure

```text
.github/workflows/ci.yml
.gitignore
Dockerfile
README.md
policy.yml
pyproject.toml
requirements.txt
evaluation/
  evaluate.py
  metrics.csv
  risk_comparison.png
examples/
  hardened/
    Dockerfile
    docker-compose.yml
    k8s-stack.yml
  vulnerable/
    Dockerfile
    docker-compose.yml
    k8s-stack.yml
src/
  __init__.py
  cli.py
  correlate.py
  fixer.py
  models.py
  parsers.py
  reporters.py
  rules.py
  scoring.py
  secrets.py
tests/
  test_correlate.py
  test_fixer.py
  test_parsers.py
  test_reporters.py
  test_rules.py
  test_secrets.py
```

## Known Limitations

- Static analysis cannot confirm runtime exploitability, network reachability, host kernel settings, or container admission controller enforcement.
- Dynamic `ARG` substitutions, Helm/Kustomize templating, variable-referenced base images, and external secret-manager resolution are not evaluated.
- Entropy-based secret scanning uses configurable length and entropy thresholds (`src/secrets.py`) and skips common placeholder formats, so unusual non-secret tokens may still require baseline suppression or policy review.
- YAML line numbers for Compose services and multi-document Kubernetes resources are derived by scanning source text and are approximate.
- Auto-remediation (`--fix`) intentionally does not rotate or delete hardcoded secrets, change base image tags, or remove exposed ports automatically.
- Accuracy metrics above are measured against the curated `examples/vulnerable/` and `examples/hardened/` fixture stacks and do not generalize directly to arbitrary production repositories.
