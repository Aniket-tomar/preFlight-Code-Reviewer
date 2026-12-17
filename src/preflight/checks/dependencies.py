"""Dependency hygiene and vulnerability audit checks."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import httpx

from preflight.checks import make_finding_id
from preflight.models import Category, Finding, RepoMap, Severity


def _exact_version(spec: str) -> str:
    m = re.match(r"^(?:==|~|\^)?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", spec.strip())
    return m.group(1) if m else ""


def _run_osv_batch(
    repo_map: RepoMap,
    http_client: httpx.Client | None = None,
) -> tuple[list[Finding], bool]:
    """Query OSV.dev batch API for pinned PyPI/npm packages without requiring local audit CLIs."""
    queries: list[dict] = []
    dep_meta: list[tuple[str, str, str]] = []
    for d in repo_map.dependencies:
        if d.ecosystem not in {"python", "node"}:
            continue
        ver = _exact_version(d.spec)
        if not ver:
            continue
        eco = "PyPI" if d.ecosystem == "python" else "npm"
        queries.append({"package": {"name": d.name, "ecosystem": eco}, "version": ver})
        dep_meta.append((d.name, ver, d.source_file or "dependencies"))
        if len(queries) >= 30:
            break

    if not queries:
        return [], False

    owns = http_client is None
    client = http_client or httpx.Client(timeout=5.0)
    try:
        resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
        resp.raise_for_status()
        results = resp.json().get("results", [])
        out: list[Finding] = []
        for (pkg, ver, src), res in zip(dep_meta, results):
            for vuln in res.get("vulns", [])[:3]:
                vid = str(vuln.get("id", "OSV-CVE"))
                rule = f"OSV-{vid}"
                out.append(
                    Finding(
                        id=make_finding_id(rule, src, 1),
                        category=Category.DEPENDENCIES,
                        severity=Severity.HIGH,
                        file=src,
                        line_start=1,
                        line_end=1,
                        rule=rule,
                        title=f"Known Vulnerability in `{pkg}=={ver}` ({vid})",
                        message=f"OSV.dev advisory `{vid}` affects `{pkg}` version `{ver}`.",
                        fix_suggestion=f"Upgrade `{pkg}` to a patched release in `{src}`.",
                        source="tool:osv-api",
                    )
                )
        return out, True
    except (httpx.HTTPError, ValueError, KeyError):
        return [], False
    finally:
        if owns:
            client.close()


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
        osv_findings, osv_ran = _run_osv_batch(repo_map)
        if osv_ran:
            tools_used.append("osv-api")
            findings.extend(osv_findings)

    return findings, tools_used
