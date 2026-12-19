"""Production-readiness checks ('works locally, fails in production')."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from preflight.checks import is_test_file, make_finding_id
from preflight.models import Category, Finding, RepoMap, Severity

DEBUG_TRUE_RE = re.compile(r"""(?i)^(?:[A-Za-z0-9_.]*DEBUG\s*[:=]\s*True\b|.*?\bapp\.run\([^)]*debug\s*=\s*True\b)""")
WILDCARD_CORS_RE = re.compile(r"""allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]""")
SQLITE_PROD_RE = re.compile(r"""(?i)sqlite:///|sqlite3\.connect\(""")
JS_EMPTY_CATCH_RE = re.compile(r"""catch\s*(?:\([^)]*\))?\s*\{\s*\}""")
JS_FETCH_RE = re.compile(r"""\bfetch\s*\(""")
LOCALHOST_HARDCODE_RE = re.compile(r"""['"]https?://(?:localhost|127\.0\.0\.1):\d+[^'"]*['"]""")


def _check_python_reliability(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    lines = text.splitlines()

    def line_text(ln: int) -> str:
        return lines[ln - 1].strip()[:180] if 1 <= ln <= len(lines) else ""

    for node in ast.walk(tree):
        # 1. Silent exception swallowing: bare except: pass or except Exception: pass
        if isinstance(node, ast.ExceptHandler):
            is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"})
            if is_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        id=make_finding_id("REL-SWALLOWED-EXCEPTION", rel, node.lineno),
                        category=Category.RELIABILITY,
                        severity=Severity.MEDIUM,
                        file=rel,
                        line_start=node.lineno,
                        line_end=node.lineno,
                        rule="REL-SWALLOWED-EXCEPTION",
                        title="Silent Exception Swallowing (`except: pass`)",
                        message="Swallowing exceptions silently hides production failures and breaks debugging.",
                        fix_suggestion="Log the exception with context or re-raise an explicit domain error.",
                        source="static",
                        evidence=line_text(node.lineno),
                    )
                )

        # 2. HTTP calls without timeout (requests.get/post/put/delete/request)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "requests"
                and node.func.attr in {"get", "post", "put", "patch", "delete", "request"}
            ):
                has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
                if not has_timeout:
                    findings.append(
                        Finding(
                            id=make_finding_id("REL-NO-HTTP-TIMEOUT", rel, node.lineno),
                            category=Category.RELIABILITY,
                            severity=Severity.MEDIUM,
                            file=rel,
                            line_start=node.lineno,
                            line_end=node.lineno,
                            rule="REL-NO-HTTP-TIMEOUT",
                            title="Outbound HTTP Call Missing `timeout`",
                            message="`requests` has no default timeout; an unresponsive upstream can hang worker threads indefinitely.",
                            fix_suggestion="Always pass `timeout=10` (or appropriate SLA) to `requests.*` calls.",
                            source="static",
                            evidence=line_text(node.lineno),
                        )
                    )

    return findings


def _check_dockerfile(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    has_non_root_user = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.upper().startswith("FROM ") and ":latest" in line.lower():
            findings.append(
                Finding(
                    id=make_finding_id("CFG-DOCKER-LATEST", rel, lineno),
                    category=Category.CONFIG,
                    severity=Severity.MEDIUM,
                    file=rel,
                    line_start=lineno,
                    line_end=lineno,
                    rule="CFG-DOCKER-LATEST",
                    title="Dockerfile Uses Unpinned `:latest` Base Image",
                    message="Using `:latest` makes builds non-reproducible and can break production unexpectedly.",
                    fix_suggestion="Pin a specific version tag (e.g., `python:3.12-slim` or `node:20-alpine`).",
                    source="static",
                    evidence=line[:180],
                )
            )
        if line.upper().startswith("USER ") and "root" not in line.lower():
            has_non_root_user = True

    if not has_non_root_user:
        findings.append(
            Finding(
                id=make_finding_id("CFG-DOCKER-ROOT", rel, 1),
                category=Category.CONFIG,
                severity=Severity.MEDIUM,
                file=rel,
                line_start=1,
                line_end=1,
                rule="CFG-DOCKER-ROOT",
                title="Container Runs as `root` User",
                message="No non-root `USER` instruction found in Dockerfile, increasing container breakout blast radius.",
                fix_suggestion="Create and switch to a non-root user (`USER appuser`) before `CMD`/`ENTRYPOINT`.",
                source="static",
            )
        )
    return findings


def run_vibe_prod_checks(root: Path, files: list[Path], repo_map: RepoMap) -> list[Finding]:
    findings: list[Finding] = []
    signals = repo_map.production_signals

    # 1. Committed .env files
    for env_rel in signals.committed_env_files:
        findings.append(
            Finding(
                id=make_finding_id("CFG-COMMITTED-ENV", env_rel, 1),
                category=Category.SECURITY,
                severity=Severity.CRITICAL,
                file=env_rel,
                line_start=1,
                line_end=1,
                rule="CFG-COMMITTED-ENV",
                title=f"Environment Secret File `{env_rel}` Present in Repository",
                message="Real `.env` files should never be committed to source control or bundled in project uploads.",
                fix_suggestion="Add `.env` and `.env.*` (except `.env.example`) to `.gitignore`, remove from git history, and rotate secrets.",
                source="static",
            )
        )

    # 2. Missing production essentials (repo-level)
    is_web_backend = any(
        fw in repo_map.frameworks for fw in ("FastAPI", "Flask", "Django", "Express", "Next.js")
    )
    if is_web_backend and not signals.has_health_endpoint:
        findings.append(
            Finding(
                id=make_finding_id("REL-MISSING-HEALTH", "repo", 1),
                category=Category.RELIABILITY,
                severity=Severity.LOW,
                file="(project-wide)",
                line_start=1,
                line_end=1,
                rule="REL-MISSING-HEALTH",
                title="No `/health` or `/healthz` Endpoint Detected",
                message="Load balancers, Kubernetes, Render, and Railway rely on a health endpoint for zero-downtime deploys.",
                fix_suggestion="Add a lightweight `GET /health` route returning `200 OK` and verifying critical connections.",
                source="static",
            )
        )

    uses_env_vars = any(
        fs.env_vars
        for group_files in repo_map.groups.values()
        for fs in group_files
    )
    if uses_env_vars and not signals.has_env_example:
        findings.append(
            Finding(
                id=make_finding_id("CFG-MISSING-ENV-EXAMPLE", "repo", 1),
                category=Category.CONFIG,
                severity=Severity.LOW,
                file="(project-wide)",
                line_start=1,
                line_end=1,
                rule="CFG-MISSING-ENV-EXAMPLE",
                title="Missing `.env.example` Documentation",
                message="Code reads environment variables, but no `.env.example` exists to document required config for deployment.",
                fix_suggestion="Add a `.env.example` file listing every required environment variable with safe placeholder values.",
                source="static",
            )
        )

    if not signals.has_tests and repo_map.total_files >= 3:
        findings.append(
            Finding(
                id=make_finding_id("REL-NO-TESTS", "repo", 1),
                category=Category.RELIABILITY,
                severity=Severity.LOW,
                file="(project-wide)",
                line_start=1,
                line_end=1,
                rule="REL-NO-TESTS",
                title="No Automated Test Suite Detected",
                message="Zero test files were found, making regressions invisible during deploys.",
                fix_suggestion="Add smoke and integration tests for critical endpoints and business logic.",
                source="static",
            )
        )

    # 3. Missing rate limiting on auth routes
    auth_routes = [
        r for r in repo_map.discovered_routes
        if any(tok in r.path.lower() for tok in ("/login", "/signin", "/register", "/signup", "/otp", "/reset-password"))
    ]
    all_code_text = ""
    if auth_routes:
        # Quick check across codebase for rate limiter packages/keywords
        code_files = [
            f for f in files
            if f.suffix.lower() in {".py", ".js", ".ts", ".jsx", ".tsx"}
        ]
        for cf in code_files[:150]:
            try:
                all_code_text += cf.read_text(encoding="utf-8", errors="ignore").lower() + "\n"
            except OSError:
                pass
        has_rate_limit = any(
            kw in all_code_text for kw in ("slowapi", "ratelimit", "rate_limit", "express-rate-limit", "upstash/ratelimit", "limiter")
        )
        if not has_rate_limit:
            r0 = auth_routes[0]
            findings.append(
                Finding(
                    id=make_finding_id("SEC-NO-AUTH-RATELIMIT", r0.file, r0.line),
                    category=Category.SECURITY,
                    severity=Severity.HIGH,
                    file=r0.file,
                    line_start=r0.line,
                    line_end=r0.line,
                    rule="SEC-NO-AUTH-RATELIMIT",
                    title="Auth / Login Route Without Detected Rate Limiting",
                    message=f"Endpoint `{r0.method} {r0.path}` has no rate-limiting middleware detected, leaving it open to brute-force/credential stuffing.",
                    fix_suggestion="Add rate limiting (e.g., `slowapi` for FastAPI or `express-rate-limit` for Express) on auth and OTP routes.",
                    source="static",
                )
            )

    # 4. File-by-file production checks
    for f in files:
        rel = f.relative_to(root).as_posix()
        if is_test_file(rel):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if f.name == "Dockerfile" or f.name.startswith("Dockerfile."):
            findings.extend(_check_dockerfile(rel, text))
            continue

        if f.suffix.lower() == ".py":
            findings.extend(_check_python_reliability(rel, text))

        if f.suffix.lower() in {".js", ".jsx", ".ts", ".tsx"}:
            for m in JS_EMPTY_CATCH_RE.finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                findings.append(
                    Finding(
                        id=make_finding_id("REL-EMPTY-CATCH", rel, ln),
                        category=Category.RELIABILITY,
                        severity=Severity.MEDIUM,
                        file=rel,
                        line_start=ln,
                        line_end=ln,
                        rule="REL-EMPTY-CATCH",
                        title="Empty `catch {}` Block Swallows Errors",
                        message="Silently ignoring exceptions in `catch {}` makes production outages invisible.",
                        fix_suggestion="Log the error and handle or surface a clean failure state.",
                        source="static",
                        evidence=m.group(0),
                    )
                )

        # Line-based checks across Python/JS/TS/Config
        if f.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".env", ".yml", ".yaml"}:
            file_lines = text.splitlines()
            low_text = text.lower()
            has_dual_postgres_fallback = "database_url" in low_text and "postgres" in low_text
            for lineno, raw in enumerate(file_lines, start=1):
                line = raw.strip()
                if line.startswith(("#", "//")) or "re.compile(" in line:
                    continue

                if DEBUG_TRUE_RE.search(line):
                    findings.append(
                        Finding(
                            id=make_finding_id("CFG-DEBUG-TRUE", rel, lineno),
                            category=Category.CONFIG,
                            severity=Severity.HIGH,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="CFG-DEBUG-TRUE",
                            title="Hardcoded `DEBUG=True`",
                            message="Debug mode leaks stack traces, internal settings, and often enables hot-reloaders unsafe for production.",
                            fix_suggestion="Read debug mode from an environment variable defaulting to `False`.",
                            source="static",
                            evidence=line[:180],
                        )
                    )

                if WILDCARD_CORS_RE.search(line):
                    sev = Severity.HIGH if "credentials" in text.lower() else Severity.MEDIUM
                    findings.append(
                        Finding(
                            id=make_finding_id("SEC-WILDCARD-CORS", rel, lineno),
                            category=Category.SECURITY,
                            severity=sev,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="SEC-WILDCARD-CORS",
                            title="Wildcard CORS Origin (`*`)",
                            message="Allowing `*` origins lets any external website make cross-origin requests to your API.",
                            fix_suggestion="Restrict CORS origins to an explicit allowlist configured via environment variables.",
                            source="static",
                            evidence=line[:180],
                        )
                    )

                if SQLITE_PROD_RE.search(line) and is_web_backend and not has_dual_postgres_fallback:
                    findings.append(
                        Finding(
                            id=make_finding_id("CFG-SQLITE-PROD", rel, lineno),
                            category=Category.CONFIG,
                            severity=Severity.MEDIUM,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="CFG-SQLITE-PROD",
                            title="Local SQLite Database Configured in Web App",
                            message="SQLite files break on ephemeral container filesystems (Render/Railway/Fly) and fail under concurrent writes.",
                            fix_suggestion="Use managed PostgreSQL via `DATABASE_URL` in production, keeping SQLite only for local fallback/tests.",
                            source="static",
                            evidence=line[:180],
                        )
                    )

                env_context = "\n".join(file_lines[max(0, lineno - 4) : lineno]).lower()
                if LOCALHOST_HARDCODE_RE.search(line) and not any(
                    tok in env_context for tok in ("env", "default_", "ollama_host", "localhost_fallback")
                ):
                    findings.append(
                        Finding(
                            id=make_finding_id("CFG-HARDCODED-LOCALHOST", rel, lineno),
                            category=Category.CONFIG,
                            severity=Severity.MEDIUM,
                            file=rel,
                            line_start=lineno,
                            line_end=lineno,
                            rule="CFG-HARDCODED-LOCALHOST",
                            title="Hardcoded `localhost` / `127.0.0.1` URL",
                            message="Hardcoded localhost URLs work on your laptop but break immediately once deployed.",
                            fix_suggestion="Load service/API base URLs from environment variables.",
                            source="static",
                            evidence=line[:180],
                        )
                    )

    # Check if auth routes lack auth hints in API_ROUTES group
    for r in repo_map.discovered_routes:
        p_low = r.path.lower()
        if r.method in {"POST", "PUT", "PATCH", "DELETE"} and not r.auth_hint:
            if not any(pub in p_low for pub in ("/login", "/signin", "/register", "/signup", "/webhook", "/health")):
                findings.append(
                    Finding(
                        id=make_finding_id("SEC-UNPROTECTED-MUTATION-ROUTE", r.file, r.line),
                        category=Category.SECURITY,
                        severity=Severity.MEDIUM,
                        file=r.file,
                        line_start=r.line,
                        line_end=r.line,
                        rule="SEC-UNPROTECTED-MUTATION-ROUTE",
                        title=f"State-Changing Route `{r.method} {r.path}` Has No Apparent Auth Guard",
                        message=f"No auth dependency or token check was detected inside `{r.handler or r.path}`.",
                        fix_suggestion="Verify whether this endpoint requires authentication/authorization middleware (e.g., `Depends(get_current_user)`).",
                        source="static",
                        confidence="medium",
                    )
                )

    return findings
