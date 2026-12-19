"""Phase 5 Playbook checks: log PII leaks, error stack leaks, webhook sigs, NoSQLi, multi-tenancy, uploads, and scaling."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from preflight.checks import is_test_file, make_finding_id
from preflight.models import Category, Finding, RepoMap, Severity

SENSITIVE_LOG_WORDS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "credit_card",
    "ssn",
)

JS_LOG_SENSITIVE_RE = re.compile(
    r"""\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug))\s*\([^;\n]*\b(?:password|passwd|token|secret|api_key|apiKey|authorization|private_key|privateKey)\b""",
    re.IGNORECASE,
)
STACK_LEAK_RE = re.compile(
    r"""\b(?:traceback\.format_exc\s*\(|err(?:or)?\.stack\b)"""
)
JS_NOSQL_RE = re.compile(
    r"""\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne)\s*\(\s*(?:req\.(?:body|query|params)|\{[^}]*\$where\b)"""
)
PY_NOSQL_RE = re.compile(
    r"""\.(?:find|find_one|update_one|delete_one)\s*\(\s*(?:request\.(?:json|data|args)|payload\b|\{[^}]*\$where\b)"""
)
JS_UNBOUNDED_RE = re.compile(
    r"""\.(?:find|findMany)\s*\(\s*\{\s*\}\s*\)|\.findMany\s*\(\s*\)"""
)
PY_UNBOUNDED_RE = re.compile(
    r"""\.objects\.all\s*\(\s*\)|SELECT\s+\*\s+FROM\s+[A-Za-z0-9_]+\s*['"`]"""
)
INMEMORY_STORE_RE = re.compile(
    r"""\b(?:MemoryStore\s*\(|rate_limit(?:_store|_counts|er)?\s*[:=]\s*\{\s*\})"""
)
JS_FETCH_CALL_RE = re.compile(r"""\bfetch\s*\(""")
WEBHOOK_ROUTE_RE = re.compile(
    r"""(?:@(?:app|router)\.\w+\s*\(\s*|\b(?:app|router)\.(?:post|put|patch|get|all|use)\s*\(\s*|path\s*\(\s*)['"][^'"]*webhook[^'"]*['"]""",
    re.IGNORECASE,
)
WEBHOOK_SIG_HINTS = (
    "stripe-signature",
    "x-razorpay-signature",
    "construct_event",
    "constructevent",
    "verify_stripe_signature",
    "verify_razorpay_signature",
    "verify_signature",
    "createhmac",
    "hmac.new",
    "svix",
    "x-hub-signature",
)
UPLOAD_HINT_RE = re.compile(r"""\b(?:UploadFile|multer\s*\(|req\.files?\b)""")
UPLOAD_VALIDATION_HINTS = ("max_upload", "max_size", "file_size", "content_type", "mimetype", "suffix", "extension", "limits")


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _arg_contains_sensitive_var(expr: ast.expr) -> str | None:
    """Return sensitive identifier name if a log argument passes a sensitive variable/field."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name):
            low = sub.id.lower()
            if any(w in low for w in SENSITIVE_LOG_WORDS):
                return sub.id
        elif isinstance(sub, ast.Attribute):
            low = sub.attr.lower()
            if any(w in low for w in SENSITIVE_LOG_WORDS):
                return sub.attr
    return None


def _check_python_saas(rel: str, text: str, repo_uses_tenancy: bool) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    lines = text.splitlines()

    def line_text(ln: int) -> str:
        return lines[ln - 1].strip()[:180] if 1 <= ln <= len(lines) else ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fname = _call_name(node.func)
            # 1. Sensitive data in Python print/logger calls
            if fname in {"print", "logging.info", "logging.debug", "logging.warning", "logging.error"} or fname.startswith("logger."):
                for arg in node.args:
                    hit = _arg_contains_sensitive_var(arg)
                    if hit:
                        findings.append(
                            Finding(
                                id=make_finding_id("SEC-LOG-SENSITIVE-DATA", rel, node.lineno),
                                category=Category.SECURITY,
                                severity=Severity.HIGH,
                                file=rel,
                                line_start=node.lineno,
                                line_end=node.lineno,
                                rule="SEC-LOG-SENSITIVE-DATA",
                                title=f"Sensitive Variable `{hit}` Passed to Logger / `print()`",
                                message="Logging passwords, tokens, or secrets leaks credentials into log aggregators and stdout.",
                                fix_suggestion="Redact sensitive fields before logging and avoid logging raw tokens, passwords, or auth headers.",
                                source="static",
                                evidence=line_text(node.lineno),
                            )
                        )
                        break

    # Regex/text checks on Python lines
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if line.startswith("#") or "re.compile(" in line:
            continue
        if (
            STACK_LEAK_RE.search(line)
            and "title=" not in line
            and not line.lstrip().startswith(('"', "'"))
            and any(k in text.lower() for k in ("@app.", "@router.", "fastapi", "flask", "httpresponse", "jsonresponse"))
        ):
            findings.append(
                Finding(
                    id=make_finding_id("SEC-ERROR-DETAIL-LEAK", rel, lineno),
                    category=Category.SECURITY,
                    severity=Severity.MEDIUM,
                    file=rel,
                    line_start=lineno,
                    line_end=lineno,
                    rule="SEC-ERROR-DETAIL-LEAK",
                    title="Stack Trace Exposed in Web Handler (`traceback.format_exc`)",
                    message="Returning stack traces to API callers leaks internal file paths, library versions, and code structure.",
                    fix_suggestion="Log the stack trace server-side (to error tracking) and return a generic error code/message to the client.",
                    source="static",
                    evidence=line[:180],
                )
            )
        if PY_NOSQL_RE.search(line):
            findings.append(
                Finding(
                    id=make_finding_id("PY-NOSQL-INJECTION", rel, lineno),
                    category=Category.SECURITY,
                    severity=Severity.CRITICAL,
                    file=rel,
                    line_start=lineno,
                    line_end=lineno,
                    rule="PY-NOSQL-INJECTION",
                    title="Potential NoSQL Injection via Unvalidated Query Object",
                    message="Passing raw request dicts or `$where` into a NoSQL query allows operator injection (`$ne`, `$gt`).",
                    fix_suggestion="Validate and extract explicit primitive fields with Pydantic before building database queries.",
                    source="static",
                    evidence=line[:180],
                )
            )

    # Multi-tenancy check: only fires if codebase itself uses organization_id / tenant_id
    has_py_route_decorator = any(ln.lstrip().startswith(("@app.", "@router.")) for ln in lines)
    if repo_uses_tenancy and has_py_route_decorator and any(
        q in text for q in (".query(", "SELECT ", ".find_one(", ".find(")
    ):
        low = text.lower()
        if "organization_id" not in low and "tenant_id" not in low and ("/items" in low or "/projects" in low or "/orders" in low or "/users" in low):
            findings.append(
                Finding(
                    id=make_finding_id("SEC-MISSING-TENANT-SCOPE", rel, 1),
                    category=Category.SECURITY,
                    severity=Severity.HIGH,
                    file=rel,
                    line_start=1,
                    line_end=1,
                    rule="SEC-MISSING-TENANT-SCOPE",
                    title="Multi-Tenant App Route Queries Data Without `organization_id` / `tenant_id` Scope",
                    message="Other files in this repo use tenant isolation (`organization_id`/`tenant_id`), but this route file queries records without tenant scoping (IDOR risk).",
                    fix_suggestion="Filter every tenant-owned query by the authenticated user's `organization_id` / `tenant_id`.",
                    source="static",
                    confidence="medium",
                )
            )

    return findings


def run_saas_hardening_checks(
    root: Path,
    files: list[Path],
    repo_map: RepoMap,
) -> list[Finding]:
    findings: list[Finding] = []

    # Pre-scan: does this codebase implement multi-tenancy?
    repo_uses_tenancy = False
    file_texts: dict[Path, str] = {}
    for f in files:
        rel = f.relative_to(root).as_posix()
        if is_test_file(rel):
            continue
        if f.suffix.lower() not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".prisma", ".sql"}:
            continue
        try:
            txt = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        file_texts[f] = txt
        low = txt.lower()
        if re.search(r"""\b(?:organization_id|tenant_id)\s*(?::|=|\b(?:TEXT|UUID|INT|VARCHAR|NOT NULL)\b)""", low):
            repo_uses_tenancy = True

    for f, text in file_texts.items():
        rel = f.relative_to(root).as_posix()
        suffix = f.suffix.lower()
        low = text.lower()
        lines = text.splitlines()

        if suffix == ".py":
            findings.extend(_check_python_saas(rel, text, repo_uses_tenancy))

        # JS/TS specific checks
        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            reported_fetch_timeout = False
            for lineno, raw in enumerate(lines, start=1):
                line = raw.strip()
                if line.startswith("//") or "re.compile(" in line:
                    continue
                if JS_LOG_SENSITIVE_RE.search(line):
                    findings.append(
                        Finding(
                            id=make_finding_id("SEC-LOG-SENSITIVE-DATA", rel, lineno),
                            category=Category.SECURITY,
                            severity=Severity.HIGH,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="SEC-LOG-SENSITIVE-DATA",
                            title="Sensitive Credential Logged to Console / Logger",
                            message="Logging passwords, tokens, or secrets leaks sensitive credentials into logs.",
                            fix_suggestion="Remove sensitive fields from log statements or mask/redact them automatically.",
                            source="static",
                            evidence=line[:180],
                        )
                    )
                if (
                    STACK_LEAK_RE.search(line)
                    and "title=" not in line
                    and not line.lstrip().startswith(('"', "'"))
                    and any(k in low for k in ("res.status", "res.json", "nextresponse"))
                ):
                    findings.append(
                        Finding(
                            id=make_finding_id("SEC-ERROR-DETAIL-LEAK", rel, lineno),
                            category=Category.SECURITY,
                            severity=Severity.MEDIUM,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="SEC-ERROR-DETAIL-LEAK",
                            title="Error Stack Trace Returned in HTTP Response (`err.stack`)",
                            message="Sending `.stack` to API clients exposes internal implementation details.",
                            fix_suggestion="Report stack traces to Sentry/logs internally and return a safe error message.",
                            source="static",
                            evidence=line[:180],
                        )
                    )
                if JS_NOSQL_RE.search(line):
                    findings.append(
                        Finding(
                            id=make_finding_id("JS-NOSQL-INJECTION", rel, lineno),
                            category=Category.SECURITY,
                            severity=Severity.CRITICAL,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="JS-NOSQL-INJECTION",
                            title="Potential NoSQL Injection (`req.body`/`req.query` Passed Directly to Query)",
                            message="Passing unvalidated request objects into Mongo/Mongoose queries enables operator injection (`$ne`, `$where`).",
                            fix_suggestion="Validate inputs with Zod and construct queries from explicit typed fields.",
                            source="static",
                            evidence=line[:180],
                        )
                    )
                if not reported_fetch_timeout and JS_FETCH_CALL_RE.search(line) and not any(
                    tok in low for tok in ("abortsignal", "abortcontroller", "timeout")
                ) and any(srv in rel.lower() for srv in ("api/", "server", "route", "service", "lib/")):
                    reported_fetch_timeout = True
                    findings.append(
                        Finding(
                            id=make_finding_id("REL-JS-NO-TIMEOUT", rel, lineno),
                            category=Category.RELIABILITY,
                            severity=Severity.MEDIUM,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="REL-JS-NO-TIMEOUT",
                            title="Server-Side `fetch()` Without Timeout / `AbortSignal`",
                            message="An upstream hang on `fetch()` without `AbortSignal.timeout()` can exhaust request workers.",
                            fix_suggestion="Pass `signal: AbortSignal.timeout(10000)` to server-side `fetch()` calls.",
                            source="static",
                            evidence=line[:180],
                        )
                    )

        # Cross-language checks (Python + JS/TS)
        if suffix in {".py", ".js", ".ts", ".mjs", ".cjs"}:
            # 1. Webhook route without signature verification
            if WEBHOOK_ROUTE_RE.search(text) and not any(h in low for h in WEBHOOK_SIG_HINTS):
                m = WEBHOOK_ROUTE_RE.search(text)
                ln = text.count("\n", 0, m.start()) + 1 if m else 1
                findings.append(
                    Finding(
                        id=make_finding_id("SEC-WEBHOOK-NO-SIGNATURE", rel, ln),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=ln,
                        line_end=ln,
                        rule="SEC-WEBHOOK-NO-SIGNATURE",
                        title="Webhook Endpoint Without Detected Signature Verification",
                        message="Webhook routes without cryptographic HMAC/signature validation allow attackers to forge payment or event payloads.",
                        fix_suggestion="Verify the provider signature header (`Stripe-Signature`, `X-Razorpay-Signature`, `X-Hub-Signature-256`) and store processed event IDs for idempotency.",
                        source="static",
                    )
                )

            # 2. Unbounded DB list queries in route files
            is_route_file = any(r.file == rel for r in repo_map.discovered_routes) or any(
                tok in rel.lower() for tok in ("route", "controller", "api/")
            )
            if is_route_file and not re.search(r"\b(?:limit|take|cursor|page|per_page|offset)\b", low):
                for pat in (JS_UNBOUNDED_RE, PY_UNBOUNDED_RE):
                    m = pat.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        findings.append(
                            Finding(
                                id=make_finding_id("REL-UNBOUNDED-QUERY", rel, ln),
                                category=Category.RELIABILITY,
                                severity=Severity.MEDIUM,
                                file=rel,
                                line_start=ln,
                                line_end=ln,
                                rule="REL-UNBOUNDED-QUERY",
                                title="Unbounded List Query Without Pagination / `LIMIT`",
                                message="Fetching all rows in an API route works with small test data but causes OOM crashes and timeouts at scale.",
                                fix_suggestion="Add cursor or limit/offset pagination with a bounded maximum page size.",
                                source="static",
                                evidence=m.group(0)[:140],
                            )
                        )
                        break

            # 3. File upload route without size/type validation
            if UPLOAD_HINT_RE.search(text) and not any(h in low for h in UPLOAD_VALIDATION_HINTS):
                m = UPLOAD_HINT_RE.search(text)
                ln = text.count("\n", 0, m.start()) + 1 if m else 1
                findings.append(
                    Finding(
                        id=make_finding_id("SEC-UNVALIDATED-UPLOAD", rel, ln),
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        file=rel,
                        line_start=ln,
                        line_end=ln,
                        rule="SEC-UNVALIDATED-UPLOAD",
                        title="File Upload Handler Missing Size or Type Validation",
                        message="Accepting uploaded files without enforcing size limits and allowed extensions/MIME types risks DoS and malicious file storage.",
                        fix_suggestion="Enforce maximum byte size and allowlist safe extensions/MIME types before saving or issuing storage URLs.",
                        source="static",
                    )
                )

            # 4. In-memory rate-limit / store warning
            m_mem = INMEMORY_STORE_RE.search(text)
            if m_mem:
                ln = text.count("\n", 0, m_mem.start()) + 1
                findings.append(
                    Finding(
                        id=make_finding_id("REL-INMEMORY-STATE", rel, ln),
                        category=Category.RELIABILITY,
                        severity=Severity.LOW,
                        file=rel,
                        line_start=ln,
                        line_end=ln,
                        rule="REL-INMEMORY-STATE",
                        title="In-Memory Rate-Limit / Session Store Detected",
                        message="In-memory counters reset on every deploy and fail to synchronize across multiple backend instances.",
                        fix_suggestion="Use a shared store such as Redis/Upstash for rate limiting and session state in production.",
                        source="static",
                        evidence=m_mem.group(0)[:120],
                    )
                )

    return findings
