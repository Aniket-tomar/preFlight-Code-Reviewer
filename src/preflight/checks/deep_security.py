"""Deeper SAST rules: SSRF, open redirect, path traversal, and insecure cookie flags."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from preflight.checks import is_test_file, make_finding_id
from preflight.models import Category, Finding, Severity

JS_DEEP_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    (
        "JS-SSRF-RISK",
        "Potential Server-Side Request Forgery (SSRF) in `fetch` / `axios`",
        Severity.HIGH,
        re.compile(r"\b(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:req\.(?:query|body|params)\.[A-Za-z0-9_]+|`[^`]*\$\{req\.)"),
        "Validate target URLs against an explicit domain/protocol allowlist and block private IP ranges.",
    ),
    (
        "JS-OPEN-REDIRECT",
        "Potential Open Redirect via User-Controlled `res.redirect()`",
        Severity.MEDIUM,
        re.compile(r"\bres\.redirect\s*\(\s*(?:req\.(?:query|body|params)\.[A-Za-z0-9_]+)"),
        "Validate redirect destinations against allowlisted relative paths or trusted hostnames.",
    ),
    (
        "JS-INSECURE-COOKIE",
        "Cookie Set Without `httpOnly` or `secure` Flag",
        Severity.MEDIUM,
        re.compile(r"\bres\.cookie\s*\([^)]*\)"),
        "Pass `{ httpOnly: true, secure: true, sameSite: 'lax' }` when setting session or auth cookies.",
    ),
]

USER_INPUT_NAMES = {"url", "target_url", "redirect_url", "next", "next_url", "file_path", "filename", "filepath"}


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _expr_looks_user_controlled(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id.lower() in USER_INPUT_NAMES
    if isinstance(expr, ast.Subscript) or isinstance(expr, ast.Attribute):
        dumped = ast.dump(expr).lower()
        return any(tok in dumped for tok in ("request", "query", "args", "form", "params", "body", "url", "path", "file"))
    if isinstance(expr, ast.JoinedStr):
        return any(_expr_looks_user_controlled(v.value) for v in expr.values if isinstance(v, ast.FormattedValue))
    return False


def _check_python_deep(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    lines = text.splitlines()

    def get_line(ln: int) -> str:
        return lines[ln - 1].strip()[:180] if 1 <= ln <= len(lines) else ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fname = _call_name(node.func)

        # 1. SSRF: requests/httpx outbound call with user-controlled URL
        if fname in {
            "requests.get", "requests.post", "requests.request",
            "httpx.get", "httpx.post", "httpx.request",
        } and node.args:
            if _expr_looks_user_controlled(node.args[0]):
                findings.append(
                    Finding(
                        id=make_finding_id("PY-SSRF-RISK", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-SSRF-RISK",
                        title="Potential SSRF via User-Controlled Outbound URL",
                        message=f"`{fname}()` receives a dynamic/user-controlled URL without visible allowlist validation.",
                        fix_suggestion="Allowlist permitted schemes (`https`) and hostnames, and reject loopback/private IP ranges before fetching.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

        # 2. Open Redirect: RedirectResponse(url) / redirect(url)
        elif fname in {"RedirectResponse", "redirect", "flask.redirect"} and node.args:
            if _expr_looks_user_controlled(node.args[0]):
                findings.append(
                    Finding(
                        id=make_finding_id("PY-OPEN-REDIRECT", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.MEDIUM,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-OPEN-REDIRECT",
                        title="Potential Open Redirect via Dynamic Target URL",
                        message=f"`{fname}()` redirects to a variable/request parameter, which can be abused for phishing.",
                        fix_suggestion="Ensure redirect targets are relative paths starting with `/` (and not `//`) or belong to an allowlisted domain.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

        # 3. Path Traversal: FileResponse / send_file / open with dynamic filename without resolve check
        elif fname in {"FileResponse", "send_file", "flask.send_file"} and node.args:
            if _expr_looks_user_controlled(node.args[0]) and ".resolve()" not in text:
                findings.append(
                    Finding(
                        id=make_finding_id("PY-PATH-TRAVERSAL", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-PATH-TRAVERSAL",
                        title="Potential Path Traversal in File Serving Route",
                        message=f"`{fname}()` serves a dynamic path without `.resolve()` boundary verification.",
                        fix_suggestion="Resolve the target path (`Path(base, name).resolve()`) and verify `base.resolve() in target.parents`.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

        # 4. Insecure cookie flags: response.set_cookie(...) missing httponly/secure
        elif fname.endswith(".set_cookie"):
            kw_names = {kw.arg for kw in node.keywords if kw.arg}
            missing = []
            if "httponly" not in kw_names:
                missing.append("httponly=True")
            if "secure" not in kw_names:
                missing.append("secure=True")
            if missing:
                findings.append(
                    Finding(
                        id=make_finding_id("SEC-COOKIE-FLAGS", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.MEDIUM,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="SEC-COOKIE-FLAGS",
                        title=f"Cookie Missing Hardening Flags ({', '.join(missing)})",
                        message="Setting cookies without `httponly=True` and `secure=True` exposes session cookies to XSS or plaintext interception.",
                        fix_suggestion=f"Explicitly pass {', '.join(missing)} and `samesite='lax'` in `set_cookie()`.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

    return findings


def run_deep_security_checks(root: Path, files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        rel = f.relative_to(root).as_posix()
        if is_test_file(rel):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        suffix = f.suffix.lower()
        if suffix == ".py":
            findings.extend(_check_python_deep(rel, text))
        elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("//") or "re.compile(" in line:
                    continue
                for rule_id, title, sev, pat, fix in JS_DEEP_RULES:
                    if pat.search(line):
                        if rule_id == "JS-INSECURE-COOKIE" and (
                            "httponly" in line.lower() and "secure" in line.lower()
                        ):
                            continue
                        findings.append(
                            Finding(
                                id=make_finding_id(rule_id, rel, lineno),
                                category=Category.SECURITY,
                                severity=sev,
                                file=rel,
                                line_start=lineno,
                                line_end=lineno,
                                rule=rule_id,
                                title=title,
                                message=f"Pattern `{rule_id}` matched in `{rel}` at line {lineno}.",
                                fix_suggestion=fix,
                                source="static",
                                evidence=stripped[:180],
                            )
                        )
    return findings
