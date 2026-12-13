"""Dependency hygiene and vulnerability audit checks."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from preflight.checks import make_finding_id
from preflight.models import Category, Finding, RepoMap, Severity


def _run_pip_audit(root: Path) -> tuple[list[Finding], bool]:
    exe = shutil.which("pip-audit")
    req = root / "requirements.txt"
    if not exe or not req.is_file():
        return [], False
    try:
        proc = subprocess.run(
            [exe, "-r", str(req), "-f", "json", "--progress-spinner", "off"],
            capture_output=True,
            text=True,
            timeout=90,
        )
        if not proc.stdout.strip():
            return [], True
        data = json.loads(proc.stdout)
        out: list[Finding] = []
        deps = data.get("dependencies", data if isinstance(data, list) else [])
        for dep in deps:
            vulns = dep.get("vulns", [])
            for v in vulns:
                vid = v.get("id", "CVE")
                rule = f"PIP-AUDIT-{vid}"
                out.append(
                    Finding(
                        id=make_finding_id(rule, "requirements.txt", 1),
                        category=Category.DEPENDENCIES,
                        severity=Severity.HIGH,
                        file="requirements.txt",
                        line_start=1,
                        line_end=1,
                        rule=rule,
                        title=f"Vulnerable Python Package `{dep.get('name')}=={dep.get('version')}` ({vid})",
                        message=str(v.get("description", "Known security vulnerability in dependency.")),
                        fix_suggestion=f"Upgrade `{dep.get('name')}` to a fixed version: {', '.join(v.get('fix_versions', [])) or 'latest patched release'}.",
                        source="tool:pip-audit",
                    )
                )
        return out, True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return [], False


def _run_npm_audit(root: Path) -> tuple[list[Finding], bool]:
    exe = shutil.which("npm")
    lock = root / "package-lock.json"
    if not exe or not lock.is_file():
        return [], False
    try:
        proc = subprocess.run(
            [exe, "audit", "--json"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=90,
        )
        if not proc.stdout.strip():
            return [], True
        data = json.loads(proc.stdout)
        out: list[Finding] = []
        sev_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "moderate": Severity.MEDIUM,
            "low": Severity.LOW,
        }
        vulns = data.get("vulnerabilities", {})
        if isinstance(vulns, dict):
            for pkg, info in list(vulns.items())[:25]:
                sev = sev_map.get(str(info.get("severity", "")).lower(), Severity.MEDIUM)
                rule = f"NPM-AUDIT-{pkg.upper()}"
                out.append(
                    Finding(
                        id=make_finding_id(rule, "package-lock.json", 1),
                        category=Category.DEPENDENCIES,
                        severity=sev,
                        file="package-lock.json",
                        line_start=1,
                        line_end=1,
                        rule=rule,
                        title=f"Vulnerable npm Package `{pkg}` ({info.get('severity', 'unknown')})",
                        message=f"`npm audit` flagged `{pkg}` in dependency tree.",
                        fix_suggestion=f"Run `npm audit fix` or upgrade `{pkg}` to a patched version.",
                        source="tool:npm-audit",
                    )
                )
        return out, True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return [], False


def run_dependency_checks(
    root: Path,
    repo_map: RepoMap,
    run_external_tools: bool = True,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    tools_used: list[str] = ["preflight-deps"]

    unpinned = [d for d in repo_map.dependencies if not d.pinned]
    if unpinned:
        sample = ", ".join(f"{d.name} ({d.spec or 'no version'})" for d in unpinned[:6])
        source_file = unpinned[0].source_file or "dependencies"
        findings.append(
            Finding(
                id=make_finding_id("DEP-UNPINNED", source_file, 1),
                category=Category.DEPENDENCIES,
                severity=Severity.LOW,
                file=source_file,
                line_start=1,
                line_end=1,
                rule="DEP-UNPINNED",
                title=f"{len(unpinned)} Unpinned Dependencies Detected",
                message=f"Unpinned packages ({sample}) can pull breaking or compromised releases during deployment builds.",
                fix_suggestion="Pin exact versions (or commit a lockfile like `uv.lock`, `poetry.lock`, or `package-lock.json`).",
                source="static",
            )
        )

    if run_external_tools:
        pa_findings, pa_ran = _run_pip_audit(root)
        if pa_ran:
            tools_used.append("pip-audit")
            findings.extend(pa_findings)
        na_findings, na_ran = _run_npm_audit(root)
        if na_ran:
            tools_used.append("npm-audit")
            findings.extend(na_findings)

    return findings, tools_used
