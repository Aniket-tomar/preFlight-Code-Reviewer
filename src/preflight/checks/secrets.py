"""Secret and credential detection (built-in regex rules + optional gitleaks)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from preflight.checks import is_test_file, make_finding_id, mask_secret
from preflight.models import Category, Finding, Severity
from preflight.sandbox import run_subprocess_with_group_kill

SECRET_PATTERNS: list[tuple[str, str, Severity, re.Pattern[str]]] = [
    (
        "SEC-AWS-KEY",
        "Hardcoded AWS Access Key ID",
        Severity.CRITICAL,
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    ),
    (
        "SEC-GITHUB-TOKEN",
        "Hardcoded GitHub Personal Access Token",
        Severity.CRITICAL,
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "SEC-GOOGLE-API-KEY",
        "Hardcoded Google / Gemini API Key",
        Severity.CRITICAL,
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
    ),
    (
        "SEC-STRIPE-LIVE",
        "Hardcoded Stripe Secret / Restricted Key",
        Severity.CRITICAL,
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b"),
    ),
    (
        "SEC-OPENAI-KEY",
        "Hardcoded OpenAI API Key",
        Severity.CRITICAL,
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b"),
    ),
    (
        "SEC-ANTHROPIC-KEY",
        "Hardcoded Anthropic API Key",
        Severity.CRITICAL,
        re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"),
    ),
    (
        "SEC-SLACK-TOKEN",
        "Hardcoded Slack Token",
        Severity.HIGH,
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"),
    ),
    (
        "SEC-PRIVATE-KEY",
        "Private Key Material Committed in Source",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "SEC-DB-URL-CREDS",
        "Database Connection String with Embedded Credentials",
        Severity.HIGH,
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+"),
    ),
    (
        "SEC-HARDCODED-SECRET",
        "Hardcoded Password, Secret, or JWT Signing Key",
        Severity.HIGH,
        re.compile(
            r"""(?i)\b(?:jwt_secret|secret_key|api_secret|db_password|admin_password|private_key)\s*[:=]\s*['"]([^'"\n]{8,})['"]"""
        ),
    ),
]

PLACEHOLDER_WORDS = ("example", "placeholder", "changeme", "your_", "dummy", "test", "fake", "replace_me", "<", "${")


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    return any(w in low for w in PLACEHOLDER_WORDS)


def _is_test_or_example_file(rel: str) -> bool:
    low = rel.lower()
    return is_test_file(rel) or any(tok in low for tok in (".env.example", ".env.sample", ".env.template"))


def _run_gitleaks(root: Path) -> tuple[list[Finding], bool]:
    exe = shutil.which("gitleaks")
    if not exe:
        return [], False
    try:
        proc = run_subprocess_with_group_kill(
            [exe, "detect", "--source", str(root), "--no-git", "--report-format", "json", "--report-path", "-", "--exit-code", "0"],
            timeout=60,
        )
        if not proc.stdout.strip():
            return [], True
        items = json.loads(proc.stdout)
        out: list[Finding] = []
        for item in items:
            rel = str(item.get("File", "unknown")).replace("\\", "/")
            line = int(item.get("StartLine", 1))
            rule = f"GITLEAKS-{item.get('RuleID', 'SECRET')}"
            secret_val = str(item.get("Secret", ""))
            out.append(
                Finding(
                    id=make_finding_id(rule, rel, line),
                    category=Category.SECURITY,
                    severity=Severity.CRITICAL,
                    file=rel,
                    line_start=line,
                    line_end=int(item.get("EndLine", line)),
                    rule=rule,
                    title=f"Secret Detected ({item.get('Description', item.get('RuleID', 'Secret'))})",
                    message="Gitleaks detected a hardcoded secret or credential in the repository.",
                    fix_suggestion="Remove the secret from source control, rotate the credential immediately, and load it from environment variables.",
                    source="tool:gitleaks",
                    evidence=mask_secret(secret_val),
                )
            )
        return out, True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return [], False


def run_secret_checks(
    root: Path,
    files: list[Path],
    run_external_tools: bool = True,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    tools_used: list[str] = []

    if run_external_tools:
        gl_findings, ran = _run_gitleaks(root)
        if ran:
            tools_used.append("gitleaks")
            findings.extend(gl_findings)

    for f in files:
        rel = f.relative_to(root).as_posix()
        if _is_test_or_example_file(rel):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "//")) and "BEGIN" not in stripped:
                continue
            for rule_id, title, severity, pattern in SECRET_PATTERNS:
                m = pattern.search(line)
                if not m:
                    continue
                matched_val = m.group(1) if m.lastindex else m.group(0)
                if _looks_like_placeholder(matched_val):
                    continue
                findings.append(
                    Finding(
                        id=make_finding_id(rule_id, rel, lineno),
                        category=Category.SECURITY,
                        severity=severity,
                        file=rel,
                        line_start=lineno,
                        line_end=lineno,
                        rule=rule_id,
                        title=title,
                        message=f"Potential credential detected in `{rel}` at line {lineno}.",
                        fix_suggestion="Move secrets to environment variables (loaded via `.env` excluded by `.gitignore`) and rotate any exposed keys.",
                        source="static",
                        evidence=mask_secret(matched_val),
                    )
                )

    return findings, tools_used
