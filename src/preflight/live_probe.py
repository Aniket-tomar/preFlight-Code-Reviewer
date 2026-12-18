"""Authorized, non-destructive Code-to-Live verification prober."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from pathlib import Path
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.resolver
import httpx

from preflight.checks import make_finding_id, mask_secret
from preflight.checks.secrets import SECRET_PATTERNS
from preflight.hardening import validate_public_http_url
from preflight.models import Category, Finding, LiveProbeSummary, RepoMap, Severity

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
SENSITIVE_PATHS: list[tuple[str, str, Severity, str]] = [
    ("/.env", "Exposed `.env` File in Live Deployment", Severity.CRITICAL, "Block dotfiles at your web server / CDN and rotate all secrets immediately."),
    ("/.git/HEAD", "Exposed `.git` Directory in Live Deployment", Severity.CRITICAL, "Deny public access to `.git` in Nginx/Caddy/CDN; attackers can reconstruct source code."),
    ("/.DS_Store", "Exposed `.DS_Store` Metadata File", Severity.LOW, "Strip `.DS_Store` from deployment artifacts and block dotfile access."),
    ("/openapi.json", "Public OpenAPI Specification Endpoint", Severity.INFO, "Disable `/openapi.json` and `/docs` in production unless intentionally publishing a public API."),
    ("/docs", "Public Swagger / API Docs Endpoint", Severity.INFO, "Restrict interactive API docs behind auth or disable them via `docs_url=None` in production."),
]

PUBLIC_ROUTE_HINTS = ("/health", "/healthz", "/ready", "/login", "/signin", "/register", "/signup", "/public", "/docs", "/openapi")
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)


def _get_machine_hmac_key() -> bytes:
    key_dir = Path.home() / ".preflight"
    key_file = key_dir / "verify.key"
    if key_file.is_file():
        return key_file.read_bytes().strip()
    key_dir.mkdir(parents=True, exist_ok=True)
    new_key = secrets.token_hex(32).encode("utf-8")
    key_file.write_bytes(new_key)
    return new_key


def normalize_base_url(url: str, *, allow_localhost: bool = True) -> str:
    cleaned = validate_public_http_url(url.strip(), allow_localhost=allow_localhost)
    parsed = urlparse(cleaned)
    return f"{parsed.scheme}://{parsed.netloc}"


def generate_verification_token(url: str) -> tuple[str, str]:
    base = normalize_base_url(url)
    host = (urlparse(base).hostname or "").lower()
    digest = hmac.new(_get_machine_hmac_key(), host.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return host, f"preflight-verify={digest}"


def verify_ownership(
    base_url: str,
    expected_token: str = "",
    allow_localhost: bool = False,
    client: httpx.Client | None = None,
) -> tuple[bool, str, str]:
    """Verify domain ownership via DNS TXT or /.well-known/preflight-verify.txt."""
    host = (urlparse(base_url).hostname or "").lower()
    if host in LOCAL_HOSTS:
        if allow_localhost:
            return True, "localhost-opt-in", "Explicit --allow-localhost enabled for local server."
        return (
            False,
            "blocked",
            "Localhost probing requires explicit `--allow-localhost` flag.",
        )

    if not expected_token:
        _, expected_token = generate_verification_token(base_url)

    # 1. DNS TXT check: _preflight-verify.<host>
    try:
        answers = dns.resolver.resolve(f"_preflight-verify.{host}", "TXT", lifetime=4.0)
        for rdata in answers:
            txt = "".join(
                s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                for s in getattr(rdata, "strings", [str(rdata)])
            )
            if expected_token in txt:
                return True, "dns-txt", f"Verified ownership via DNS TXT on _preflight-verify.{host}."
    except (dns.exception.DNSException, OSError):
        pass

    # 2. HTTP well-known token check
    well_known_url = f"{base_url}/.well-known/preflight-verify.txt"
    owns_client = client is None
    http = client or httpx.Client(timeout=6.0, follow_redirects=True, headers={"User-Agent": "Preflight-Verifier/0.1"})
    try:
        resp = http.get(well_known_url)
        if resp.status_code == 200 and expected_token in resp.text:
            return True, "well-known-http", f"Verified ownership via {well_known_url}."
    except httpx.HTTPError:
        pass
    finally:
        if owns_client:
            http.close()

    return (
        False,
        "unverified",
        (
            f"Ownership verification failed for `{host}`. "
            f"Add DNS TXT `_preflight-verify.{host}` = `{expected_token}` "
            f"OR serve `{expected_token}` at `{base_url}/.well-known/preflight-verify.txt`."
        ),
    )


def _looks_like_real_sensitive_response(path: str, resp: httpx.Response) -> bool:
    if resp.status_code != 200:
        return False
    ctype = resp.headers.get("content-type", "").lower()
    body = resp.text[:2000]
    if path == "/.git/HEAD":
        return "ref:" in body or bool(re.match(r"^[0-9a-f]{40}\b", body.strip()))
    if path == "/.env":
        return "html" not in ctype and bool(re.search(r"^[A-Z0-9_]{2,}\s*=", body, re.MULTILINE))
    if path == "/openapi.json":
        return "json" in ctype and ("openapi" in body or "swagger" in body or '"paths"' in body)
    if path == "/docs":
        return "swagger" in body.lower() or "redoc" in body.lower() or "openapi" in body.lower()
    if path == "/.DS_Store":
        return "html" not in ctype and len(resp.content) >= 8
    return False


def run_live_probes(
    target_url: str,
    repo_map: RepoMap | None = None,
    verify_token: str = "",
    allow_localhost: bool = False,
    http_client: httpx.Client | None = None,
) -> tuple[list[Finding], LiveProbeSummary]:
    """Run safe, read-only, ownership-gated live checks on a staging/deployed app."""
    base_url = normalize_base_url(target_url)
    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=8.0,
        follow_redirects=False,
        headers={"User-Agent": "Preflight-Authorized-Verifier/0.1"},
    )

    try:
        verified, method, note = verify_ownership(
            base_url,
            expected_token=verify_token,
            allow_localhost=allow_localhost,
            client=client,
        )
        if not verified:
            return [], LiveProbeSummary(
                target_url=base_url,
                verified=False,
                verification_method=method,
                probes_run=0,
                routes_checked=0,
                status_note=note,
            )

        findings: list[Finding] = []
        probes_run = 0
        routes_checked = 0

        # 1. Root page security headers + server info leak + script extraction
        root_html = ""
        try:
            root_resp = client.get(f"{base_url}/")
            probes_run += 1
            headers = {k.lower(): v for k, v in root_resp.headers.items()}
            root_html = root_resp.text if "html" in headers.get("content-type", "").lower() else ""

            if base_url.startswith("https://") and "strict-transport-security" not in headers:
                findings.append(
                    Finding(
                        id=make_finding_id("LIVE-MISSING-HSTS", base_url, 1),
                        category=Category.LIVE_SECURITY,
                        severity=Severity.MEDIUM,
                        file=base_url,
                        rule="LIVE-MISSING-HSTS",
                        title="Missing `Strict-Transport-Security` (HSTS) Header",
                        message="HTTPS response does not enforce HSTS, allowing potential SSL-stripping on first visit.",
                        fix_suggestion="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` at your reverse proxy or app middleware.",
                        source="live_probe",
                    )
                )

            missing_headers = [
                h for h in ("x-content-type-options", "x-frame-options", "content-security-policy")
                if h not in headers
            ]
            if missing_headers:
                findings.append(
                    Finding(
                        id=make_finding_id("LIVE-SECURITY-HEADERS", base_url, 1),
                        category=Category.LIVE_SECURITY,
                        severity=Severity.LOW,
                        file=base_url,
                        rule="LIVE-SECURITY-HEADERS",
                        title=f"Missing Recommended Security Headers ({', '.join(missing_headers)})",
                        message="Hardening headers help prevent clickjacking, MIME-sniffing, and XSS.",
                        fix_suggestion="Configure security headers in your web framework or edge CDN.",
                        source="live_probe",
                    )
                )

            if "x-powered-by" in headers:
                findings.append(
                    Finding(
                        id=make_finding_id("LIVE-INFO-LEAK", base_url, 1),
                        category=Category.LIVE_SECURITY,
                        severity=Severity.LOW,
                        file=base_url,
                        rule="LIVE-INFO-LEAK",
                        title=f"Framework Fingerprint Exposed via `X-Powered-By: {headers['x-powered-by']}`",
                        message="Advertising exact backend framework headers aids automated exploit targeting.",
                        fix_suggestion="Disable `X-Powered-By` (e.g., `app.disable('x-powered-by')` or Helmet in Express).",
                        source="live_probe",
                    )
                )

            # Live Set-Cookie security flag inspection
            set_cookies = root_resp.headers.get_list("set-cookie")
            for cookie_hdr in set_cookies:
                low_cookie = cookie_hdr.lower()
                missing_flags = []
                if "httponly" not in low_cookie:
                    missing_flags.append("HttpOnly")
                if base_url.startswith("https://") and "secure" not in low_cookie:
                    missing_flags.append("Secure")
                if "samesite" not in low_cookie:
                    missing_flags.append("SameSite")
                if missing_flags:
                    cookie_name = cookie_hdr.split("=", 1)[0].strip()
                    findings.append(
                        Finding(
                            id=make_finding_id(f"LIVE-COOKIE-{cookie_name}", base_url, 1),
                            category=Category.LIVE_SECURITY,
                            severity=Severity.MEDIUM,
                            file=base_url,
                            rule="LIVE-INSECURE-COOKIE",
                            title=f"Live Cookie `{cookie_name}` Missing Security Flags ({', '.join(missing_flags)})",
                            message="Live `Set-Cookie` header omits recommended flags against XSS/CSRF/interception.",
                            fix_suggestion=f"Set {', '.join(missing_flags)} on cookie `{cookie_name}`.",
                            source="live_probe",
                            evidence=cookie_hdr[:140],
                        )
                    )
                    break
        except httpx.HTTPError as exc:
            return [], LiveProbeSummary(
                target_url=base_url,
                verified=True,
                verification_method=method,
                probes_run=probes_run,
                status_note=f"Could not reach `{base_url}`: {exc}",
            )

        # 2. CORS Reflection / Misconfiguration Check
        try:
            evil_origin = "https://evil-cors-check.example"
            cors_resp = client.options(
                f"{base_url}/",
                headers={
                    "Origin": evil_origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            probes_run += 1
            acao = cors_resp.headers.get("access-control-allow-origin", "")
            acac = cors_resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == evil_origin and acac == "true":
                findings.append(
                    Finding(
                        id=make_finding_id("LIVE-CORS-REFLECTION", base_url, 1),
                        category=Category.LIVE_SECURITY,
                        severity=Severity.CRITICAL,
                        file=base_url,
                        rule="LIVE-CORS-REFLECTION",
                        title="Live Server Reflects Arbitrary Origin with Credentials Enabled",
                        message=f"Sending `Origin: {evil_origin}` returned `Access-Control-Allow-Origin: {acao}` with `Allow-Credentials: true`.",
                        fix_suggestion="Replace dynamic origin reflection with a strict allowlist of trusted frontend domains.",
                        source="live_probe",
                        evidence=f"ACAO={acao}, ACAC={acac}",
                    )
                )
            elif acao == "*":
                findings.append(
                    Finding(
                        id=make_finding_id("LIVE-CORS-WILDCARD", base_url, 1),
                        category=Category.LIVE_SECURITY,
                        severity=Severity.MEDIUM,
                        file=base_url,
                        rule="LIVE-CORS-WILDCARD",
                        title="Live Server Responds with Wildcard CORS (`*`)",
                        message="Any external origin can read responses from this endpoint.",
                        fix_suggestion="Restrict `Access-Control-Allow-Origin` to known origins unless intentionally public.",
                        source="live_probe",
                    )
                )
        except httpx.HTTPError:
            pass

        # 3. Exposed Sensitive Files (.env, .git, docs)
        for path, title, sev, fix in SENSITIVE_PATHS:
            try:
                resp = client.get(f"{base_url}{path}")
                probes_run += 1
                if _looks_like_real_sensitive_response(path, resp):
                    findings.append(
                        Finding(
                            id=make_finding_id(f"LIVE-EXPOSED-{path}", base_url, 1),
                            category=Category.LIVE_SECURITY,
                            severity=sev,
                            file=f"{base_url}{path}",
                            rule=f"LIVE-EXPOSED-{path.strip('/.').upper() or 'PATH'}",
                            title=title,
                            message=f"`GET {base_url}{path}` returned HTTP 200 with real sensitive content.",
                            fix_suggestion=fix,
                            source="live_probe",
                            evidence=f"HTTP {resp.status_code} ({len(resp.content)} bytes)",
                        )
                    )
            except httpx.HTTPError:
                continue

        # 4. Code-to-Live Route Auth Verification (using RepoMap routes!)
        if repo_map and repo_map.discovered_routes:
            checked_paths: set[str] = set()
            for r in repo_map.discovered_routes:
                if r.method != "GET" or "{" in r.path or ":" in r.path:
                    continue
                if any(pub in r.path.lower() for pub in PUBLIC_ROUTE_HINTS):
                    continue
                if r.path in checked_paths or len(checked_paths) >= 15:
                    continue
                checked_paths.add(r.path)

                target_route = f"{base_url}{r.path if r.path.startswith('/') else '/' + r.path}"
                try:
                    resp = client.get(target_route)
                    probes_run += 1
                    routes_checked += 1
                    ctype = resp.headers.get("content-type", "").lower()
                    if resp.status_code == 200 and "json" in ctype:
                        sev = Severity.HIGH if not r.auth_hint else Severity.MEDIUM
                        findings.append(
                            Finding(
                                id=make_finding_id("LIVE-UNAUTH-ROUTE", r.path, r.line),
                                category=Category.LIVE_SECURITY,
                                severity=sev,
                                file=r.file,
                                line_start=r.line,
                                line_end=r.line,
                                rule="LIVE-UNAUTH-ROUTE",
                                title=f"Discovered Code Route `GET {r.path}` Responded 200 Without Auth",
                                message=f"Unauthenticated `GET {target_route}` returned HTTP 200 JSON (code auth hint: {r.auth_hint}). Verify whether this endpoint should be public.",
                                fix_suggestion="Enforce authentication/authorization middleware if this route exposes user or internal data.",
                                source="live_probe",
                                evidence=f"HTTP 200 ({ctype})",
                            )
                        )
                    cache_hdr = resp.headers.get("cache-control", "").lower()
                    if resp.status_code == 200 and "json" in ctype and ("public" in cache_hdr or "s-maxage" in cache_hdr):
                        findings.append(
                            Finding(
                                id=make_finding_id("LIVE-UNSAFE-CACHE-HEADER", r.path, r.line),
                                category=Category.LIVE_SECURITY,
                                severity=Severity.HIGH,
                                file=r.file,
                                line_start=r.line,
                                line_end=r.line,
                                rule="LIVE-UNSAFE-CACHE-HEADER",
                                title=f"API Route `GET {r.path}` Uses Shared Cache Header (`{cache_hdr}`)",
                                message="Marking JSON API responses `public` or `s-maxage` risks serving one user's or tenant's data to another user via CDN.",
                                fix_suggestion="Set `Cache-Control: private, no-store` on user- or tenant-specific API responses.",
                                source="live_probe",
                                evidence=cache_hdr[:140],
                            )
                        )
                except httpx.HTTPError:
                    continue

        # 4b. Safe Rate-Limit Header Check on Discovered Auth Endpoints (single OPTIONS/HEAD probe)
        if repo_map and repo_map.discovered_routes:
            for r in repo_map.discovered_routes:
                if any(tok in r.path.lower() for tok in ("/login", "/signin", "/register", "/otp")) and "{" not in r.path:
                    auth_url = f"{base_url}{r.path if r.path.startswith('/') else '/' + r.path}"
                    try:
                        rl_resp = client.options(auth_url)
                        probes_run += 1
                        rl_headers = {k.lower() for k in rl_resp.headers}
                        has_rl = any(
                            h.startswith(("x-ratelimit", "ratelimit", "retry-after"))
                            for h in rl_headers
                        )
                        if not has_rl and rl_resp.status_code < 500:
                            findings.append(
                                Finding(
                                    id=make_finding_id("LIVE-NO-RATELIMIT-HEADERS", r.path, r.line),
                                    category=Category.LIVE_SECURITY,
                                    severity=Severity.LOW,
                                    file=r.file,
                                    line_start=r.line,
                                    line_end=r.line,
                                    rule="LIVE-NO-RATELIMIT-HEADERS",
                                    title=f"Auth Endpoint `{r.path}` Exposes No Rate-Limit Headers",
                                    message="Probing the auth endpoint returned no `RateLimit-*` or `X-RateLimit-*` headers (verify brute-force protection is active at app or WAF).",
                                    fix_suggestion="Enable rate limiting on login/OTP endpoints (e.g., `slowapi`, `express-rate-limit`, or Cloudflare WAF rules).",
                                    source="live_probe",
                                )
                            )
                    except httpx.HTTPError:
                        pass
                    break

        # 5. Built Frontend JS Bundle Secret Scan
        if root_html:
            scripts = SCRIPT_SRC_RE.findall(root_html)
            base_host = urlparse(base_url).netloc
            scanned_js = 0
            for src in scripts:
                if scanned_js >= 5:
                    break
                full_js_url = urljoin(base_url + "/", src)
                if urlparse(full_js_url).netloc != base_host:
                    continue
                scanned_js += 1
                try:
                    js_resp = client.get(full_js_url)
                    probes_run += 1
                    if js_resp.status_code == 200 and len(js_resp.text) < 2_000_000:
                        for rule_id, title, _sev, pat, in SECRET_PATTERNS[:7]:
                            m = pat.search(js_resp.text)
                            if m:
                                val = m.group(1) if m.lastindex else m.group(0)
                                findings.append(
                                    Finding(
                                        id=make_finding_id(f"LIVE-{rule_id}", full_js_url, 1),
                                        category=Category.LIVE_SECURITY,
                                        severity=Severity.CRITICAL,
                                        file=full_js_url,
                                        rule=f"LIVE-{rule_id}",
                                        title=f"Live JS Bundle Leaks Secret ({title})",
                                        message=f"Served client-side JavaScript `{full_js_url}` contains an embedded secret key.",
                                        fix_suggestion="Remove server secrets from frontend environment variables (`NEXT_PUBLIC_*` / `VITE_*`) and rotate the exposed key.",
                                        source="live_probe",
                                        evidence=mask_secret(val),
                                    )
                                )
                    if scanned_js <= 3 and not full_js_url.endswith(".map"):
                        map_url = f"{full_js_url}.map"
                        map_resp = client.get(map_url)
                        probes_run += 1
                        if map_resp.status_code == 200 and '"mappings"' in map_resp.text and '"sources"' in map_resp.text:
                            findings.append(
                                Finding(
                                    id=make_finding_id("LIVE-EXPOSED-SOURCEMAP", map_url, 1),
                                    category=Category.LIVE_SECURITY,
                                    severity=Severity.MEDIUM,
                                    file=map_url,
                                    rule="LIVE-EXPOSED-SOURCEMAP",
                                    title="Publicly Accessible Production JavaScript Source Map",
                                    message=f"`{map_url}` exposes unminified frontend source code in production.",
                                    fix_suggestion="Upload source maps privately to your error tracker (e.g., Sentry) and do not serve `.map` files publicly.",
                                    source="live_probe",
                                )
                            )
                except httpx.HTTPError:
                    continue

        return findings, LiveProbeSummary(
            target_url=base_url,
            verified=True,
            verification_method=method,
            probes_run=probes_run,
            routes_checked=routes_checked,
            status_note=note,
        )
    finally:
        if owns_client:
            client.close()
