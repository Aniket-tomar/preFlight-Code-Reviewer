"""Code security checks: Python AST rules, JS/TS security patterns, plus optional Semgrep/Bandit."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

from preflight.checks import is_test_file, make_finding_id
from preflight.models import Category, Finding, Severity
from preflight.sandbox import run_subprocess_with_group_kill

JS_SECURITY_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    (
        "JS-XSS-DANGEROUS-HTML",
        "Unsafe HTML Injection Sink (`dangerouslySetInnerHTML` / `innerHTML`)",
        Severity.HIGH,
        re.compile(r"\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()"),
        "Sanitize untrusted HTML with DOMPurify before rendering, or render safe JSX/text nodes instead.",
    ),
    (
        "JS-EVAL-INJECTION",
        "Dynamic Code Execution (`eval` / `new Function`)",
        Severity.CRITICAL,
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        "Remove `eval` / `new Function` and use structured parsers (e.g., `JSON.parse`) or explicit dispatch maps.",
    ),
    (
        "JS-CHILD-PROCESS-SHELL",
        "Command Execution via `exec` / `execSync`",
        Severity.HIGH,
        re.compile(r"\b(?:exec|execSync)\s*\([^)]*(?:\$\{|\+\s*[A-Za-z_])"),
        "Use `execFile` / `spawn` with an argument array instead of string interpolation in a shell command.",
    ),
    (
        "JS-SQL-INTERPOLATION",
        "Potential SQL Injection via Template Interpolation",
        Severity.CRITICAL,
        re.compile(
            r"""(?i)(?:SELECT\s+(?:\*|[\w.,\s]+?)\s+FROM\s+[A-Za-z0-9_`"]+\s+(?:WHERE|JOIN|ORDER|GROUP|LIMIT)|INSERT\s+INTO\s+[A-Za-z0-9_`"]+|UPDATE\s+[A-Za-z0-9_`"]+\s+SET\b|DELETE\s+FROM\s+[A-Za-z0-9_`"]+)[^;\n`]*\$\{[^}]+\}"""
        ),
        "Use parameterized queries / prepared statements instead of interpolating variables into SQL strings.",
    ),
    (
        "JS-JWT-NO-VERIFY",
        "Unverified JWT Decoding (`jwt.decode` without verify)",
        Severity.HIGH,
        re.compile(r"\bjwt\.decode\s*\("),
        "Use `jwt.verify(token, secret)` so signature and expiration are validated before trusting claims.",
    ),
]


def _check_python_ast(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    lines = text.splitlines()

    def get_line(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:180]
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = _call_name(node.func)

            # 1. eval / exec
            if func_name in {"eval", "exec"}:
                findings.append(
                    Finding(
                        id=make_finding_id("PY-EVAL-EXEC", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.CRITICAL,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-EVAL-EXEC",
                        title=f"Arbitrary Code Execution via `{func_name}()`",
                        message=f"`{func_name}()` executes arbitrary strings as Python code and leads to RCE if any input reaches it.",
                        fix_suggestion=f"Replace `{func_name}()` with `ast.literal_eval()`, `json.loads()`, or an explicit function mapping.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

            # 2. pickle.loads / yaml.load
            elif func_name in {"pickle.loads", "pickle.load"}:
                findings.append(
                    Finding(
                        id=make_finding_id("PY-UNSAFE-PICKLE", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-UNSAFE-PICKLE",
                        title="Unsafe Deserialization with `pickle`",
                        message="Deserializing untrusted data with `pickle` allows arbitrary code execution.",
                        fix_suggestion="Use JSON or Pydantic schemas for untrusted data serialization.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )
            elif func_name == "yaml.load" and not _has_safe_loader(node):
                findings.append(
                    Finding(
                        id=make_finding_id("PY-UNSAFE-YAML", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-UNSAFE-YAML",
                        title="Unsafe `yaml.load()` Without `SafeLoader`",
                        message="`yaml.load()` without `SafeLoader` can construct arbitrary Python objects.",
                        fix_suggestion="Use `yaml.safe_load(...)` instead of `yaml.load(...)`.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

            # 3. subprocess(..., shell=True) / os.system
            elif func_name == "os.system" or (
                func_name.startswith("subprocess.") and _has_keyword_true(node, "shell")
            ):
                findings.append(
                    Finding(
                        id=make_finding_id("PY-CMD-INJECTION", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.CRITICAL,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-CMD-INJECTION",
                        title="Shell Command Execution Risk (`shell=True` / `os.system`)",
                        message="Invoking a shell increases command injection risk if any variable reaches the command string.",
                        fix_suggestion="Pass a list of arguments to `subprocess.run([...], shell=False)`.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

            # 4. TLS verification disabled: requests/httpx(..., verify=False)
            elif func_name.startswith(("requests.", "httpx.")) and _has_keyword_false(node, "verify"):
                findings.append(
                    Finding(
                        id=make_finding_id("PY-TLS-DISABLED", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-TLS-DISABLED",
                        title="TLS Certificate Verification Disabled (`verify=False`)",
                        message="Disabling SSL/TLS verification exposes traffic to man-in-the-middle attacks.",
                        fix_suggestion="Remove `verify=False` and configure proper CA certificates in production.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

            # 5. Weak hash (md5 / sha1)
            elif func_name in {"hashlib.md5", "hashlib.sha1"}:
                findings.append(
                    Finding(
                        id=make_finding_id("PY-WEAK-HASH", rel, node.lineno),
                        category=Category.SECURITY,
                        severity=Severity.MEDIUM,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="PY-WEAK-HASH",
                        title=f"Weak Hash Function (`{func_name}`)",
                        message=f"`{func_name}` is cryptographically broken for security tokens or password hashing.",
                        fix_suggestion="Use `bcrypt`/`argon2` for passwords, or `hashlib.sha256` / `hmac` for integrity checks.",
                        source="static",
                        evidence=get_line(node.lineno),
                    )
                )

            # 6. SQL injection in .execute(f"...") or .execute("..." + var)
            elif func_name.endswith(".execute") and node.args:
                arg0 = node.args[0]
                if _is_dynamic_sql_expr(arg0):
                    findings.append(
                        Finding(
                            id=make_finding_id("PY-SQL-INJECTION", rel, node.lineno),
                            category=Category.SECURITY,
                            severity=Severity.CRITICAL,
                            file=rel,
                            line_start=node.lineno,
                            line_end=node.lineno,
                            rule="PY-SQL-INJECTION",
                            title="Potential SQL Injection in `.execute()`",
                            message="Dynamic string formatting or concatenation inside SQL `.execute()` allows SQL injection.",
                            fix_suggestion="Pass bound parameters as the second argument: `cursor.execute('SELECT ... WHERE id = ?', (user_id,))`.",
                            source="static",
                            evidence=get_line(node.lineno),
                        )
                    )

    return findings


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _has_keyword_true(call: ast.Call, kw_name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _has_keyword_false(call: ast.Call, kw_name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is False:
            return True
    return False


def _has_safe_loader(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value):
            return True
    return False


def _is_dynamic_sql_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _run_semgrep(root: Path) -> tuple[list[Finding], bool]:
    exe = shutil.which("semgrep")
    if not exe:
        return [], False
    try:
        proc = run_subprocess_with_group_kill(
            [exe, "scan", "--config", "auto", "--json", "--quiet", str(root)],
            timeout=120,
        )
        if not proc.stdout.strip():
            return [], True
        data = json.loads(proc.stdout)
        out: list[Finding] = []
        sev_map = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
        for res in data.get("results", []):
            abs_or_rel = Path(res.get("path", ""))
            try:
                rel = abs_or_rel.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                rel = str(abs_or_rel).replace("\\", "/")
            line = int(res.get("start", {}).get("line", 1))
            rule = f"SEMGREP-{res.get('check_id', 'RULE')}"
            extra = res.get("extra", {})
            out.append(
                Finding(
                    id=make_finding_id(rule, rel, line),
                    category=Category.SECURITY,
                    severity=sev_map.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM),
                    file=rel,
                    line_start=line,
                    line_end=int(res.get("end", {}).get("line", line)),
                    rule=rule,
                    title=f"Semgrep: {res.get('check_id', 'Finding')}",
                    message=str(extra.get("message", "Semgrep flagged a potential issue.")),
                    fix_suggestion=str(extra.get("fix", "Review and refactor according to the Semgrep rule guidance.")),
                    source="tool:semgrep",
                    evidence=str(extra.get("lines", ""))[:180],
                )
            )
        return out, True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return [], False


def _run_bandit(root: Path) -> tuple[list[Finding], bool]:
    exe = shutil.which("bandit")
    if not exe:
        return [], False
    try:
        proc = run_subprocess_with_group_kill(
            [exe, "-r", str(root), "-f", "json", "-q"],
            timeout=90,
        )
        if not proc.stdout.strip():
            return [], True
        data = json.loads(proc.stdout)
        out: list[Finding] = []
        sev_map = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
        for res in data.get("results", []):
            abs_or_rel = Path(res.get("filename", ""))
            try:
                rel = abs_or_rel.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                rel = str(abs_or_rel).replace("\\", "/")
            line = int(res.get("line_number", 1))
            rule = f"BANDIT-{res.get('test_id', 'B000')}"
            out.append(
                Finding(
                    id=make_finding_id(rule, rel, line),
                    category=Category.SECURITY,
                    severity=sev_map.get(str(res.get("issue_severity", "")).upper(), Severity.MEDIUM),
                    file=rel,
                    line_start=line,
                    line_end=line,
                    rule=rule,
                    title=f"Bandit: {res.get('test_name', 'Security Issue')}",
                    message=str(res.get("issue_text", "")),
                    fix_suggestion="Address the Python security issue flagged by Bandit.",
                    source="tool:bandit",
                    evidence=str(res.get("code", "")).strip()[:180],
                )
            )
        return out, True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return [], False


def run_code_security_checks(
    root: Path,
    files: list[Path],
    run_external_tools: bool = True,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    tools_used: list[str] = []

    if run_external_tools:
        sg_findings, sg_ran = _run_semgrep(root)
        if sg_ran:
            tools_used.append("semgrep")
            findings.extend(sg_findings)
        bd_findings, bd_ran = _run_bandit(root)
        if bd_ran:
            tools_used.append("bandit")
            findings.extend(bd_findings)

    for f in files:
        rel = f.relative_to(root).as_posix()
        suffix = f.suffix.lower()
        if is_test_file(rel):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if suffix == ".py":
            findings.extend(_check_python_ast(rel, text))
        elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                for rule_id, title, sev, pat, fix in JS_SECURITY_RULES:
                    if pat.search(line):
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

    return findings, tools_used
