"""Check registry and shared utilities for deterministic static checks."""

from __future__ import annotations

import hashlib
from pathlib import Path

from preflight.models import Finding, RepoMap


def make_finding_id(rule: str, file: str, line: int) -> str:
    digest = hashlib.sha256(f"{rule}:{file}:{line}".encode("utf-8")).hexdigest()[:10]
    return f"PF-{digest}"


def is_test_file(rel: str) -> bool:
    low = rel.lower().replace("\\", "/")
    parts = set(low.split("/"))
    if parts & {"test", "tests", "__tests__", "spec", "specs", "fixtures"}:
        return True
    name = Path(low).name
    return name.startswith("test_") or name.endswith("_test.py") or ".test." in name or ".spec." in name


def mask_secret(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "***REDACTED***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule, f.file, f.line_start)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def run_all_checks(
    root: Path,
    files: list[Path],
    repo_map: RepoMap,
    run_external_tools: bool = True,
) -> tuple[list[Finding], list[str]]:
    from preflight.checks.code_security import run_code_security_checks
    from preflight.checks.deep_security import run_deep_security_checks
    from preflight.checks.dependencies import run_dependency_checks
    from preflight.checks.saas_hardening import run_saas_hardening_checks
    from preflight.checks.secrets import run_secret_checks
    from preflight.checks.vibe_prod import run_vibe_prod_checks

    findings: list[Finding] = []
    tools_used: list[str] = [
        "preflight-ast-rules",
        "preflight-deep-sast",
        "preflight-saas-hardening",
        "preflight-secrets",
        "preflight-vibe-prod",
    ]

    sec_findings, sec_tools = run_secret_checks(root, files, run_external_tools=run_external_tools)
    findings.extend(sec_findings)
    tools_used.extend(sec_tools)

    code_findings, code_tools = run_code_security_checks(root, files, run_external_tools=run_external_tools)
    findings.extend(code_findings)
    tools_used.extend(code_tools)

    findings.extend(run_deep_security_checks(root, files))
    findings.extend(run_saas_hardening_checks(root, files, repo_map))

    vibe_findings = run_vibe_prod_checks(root, files, repo_map)
    findings.extend(vibe_findings)

    dep_findings, dep_tools = run_dependency_checks(root, repo_map, run_external_tools=run_external_tools)
    findings.extend(dep_findings)
    tools_used.extend(dep_tools)

    return dedupe_findings(findings), sorted(set(tools_used))
