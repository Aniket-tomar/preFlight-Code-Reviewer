"""FastAPI server for Phase 2 & 3: async scanning, Q&A, scan diffing, CI export, and SaaS auth/quotas."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import time
import uuid
from pathlib import Path
from typing import Literal
from urllib.parse import urlencode, urlparse

import httpx
from fastapi import BackgroundTasks, Cookie, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field

from preflight import __version__
from preflight.auth import PLAN_LIMITS, AuthStore, UserAccount
from preflight.billing import (
    SCAN_PACKS,
    BillingProvider,
    CheckoutSessionResponse,
    PackId,
    UpiOrderResponse,
    approve_upi_order,
    confirm_upi_payment,
    create_checkout_session,
    create_upi_order,
    get_payment_signing_key,
    get_upi_order_status,
    notify_owner_upi_pending,
    process_razorpay_webhook,
    process_stripe_webhook,
    process_upi_notify_webhook,
    reject_upi_order,
    verify_email_action_token,
)
from preflight.db import is_postgres_url, resolve_database_url
from preflight.diff import ScanDiff, compare_scans, generate_github_workflow
from preflight.github_app import (
    GitHubRepoItem,
    PullRequestWebhookResult,
    handle_pull_request_webhook,
    list_user_repos,
    verify_github_webhook_signature,
)
from preflight.hardening import (
    build_rate_limiter,
    configured_ai_rate_limit_rpm,
    configured_auth_rate_limit_rpm,
    configured_rate_limit_rpm,
    validate_identifier,
    validate_public_http_url,
)
from preflight.ingest import detect_source_type
from preflight.job_store import JobStore, ScanJob
from preflight.live_probe import generate_verification_token
from preflight.llm import build_chat_model, describe_env_llm, load_dotenv_defaults
from preflight.models import ScanReport, SourceType
from preflight.monitors import MonitorRule, MonitorStore, execute_monitor
from preflight.observability import (
    METRICS,
    capture_exception,
    configure_logging,
    format_prometheus_metrics,
    get_logger,
    init_sentry,
)
from preflight.qa import FindingExplanation, QAAnswer, answer_repo_question, explain_finding
from preflight.queue import QueuedJobPayload, build_dispatcher
from preflight.report import extract_repo_name
from preflight.retention import configured_retention_days, purge_expired_reports, safe_rmtree_within
from preflight.samples import DEMO_PRESETS, DemoPresetId, materialize_demo_repo
from preflight.sandbox import configured_isolation_mode, configured_scan_timeout

logger = get_logger("preflight.api")

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB
SESSION_COOKIE_NAME = "preflight_session"
ARTIFACT_ALLOWLIST = {
    "report.json": ("application/json", "report.json"),
    "REPORT.md": ("text/markdown; charset=utf-8", "REPORT.md"),
    "ARCHITECTURE.md": ("text/markdown; charset=utf-8", "ARCHITECTURE.md"),
    "report.html": ("text/html; charset=utf-8", "report.html"),
    "REPORT.pdf": ("application/pdf", "REPORT.pdf"),
}


class CreateScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)
    context_text: str = Field(default="", max_length=4000)
    live_url: str = Field(default="", max_length=500)
    verify_token: str = Field(default="", max_length=200)
    allow_localhost: bool = False
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9._:/-]*$")
    llm_api_key: str = Field(default="", max_length=512)
    run_external_tools: bool = True


class DemoScanRequest(BaseModel):
    preset: DemoPresetId = "vulnerable-vibe-saas"
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "none"
    llm_model: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9._:/-]*$")
    llm_api_key: str = Field(default="", max_length=512)


class VerifyTokenRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=500)


class AuthCredentialsRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=6, max_length=128)


class AskQuestionRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9._:/-]*$")
    llm_api_key: str = Field(default="", max_length=512)


class ExplainFindingRequest(BaseModel):
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9._:/-]*$")
    llm_api_key: str = Field(default="", max_length=512)


class CreateMonitorRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)
    name: str = Field(default="", max_length=120)
    live_url: str = Field(default="", max_length=500)
    verify_token: str = Field(default="", max_length=200)
    interval_minutes: int = Field(default=1440, ge=5, le=43200)
    alert_threshold: int = Field(default=75, ge=0, le=100)
    webhook_url: str = Field(default="", max_length=500)


class ToggleMonitorRequest(BaseModel):
    enabled: bool


class CheckoutRequest(BaseModel):
    provider: BillingProvider = "sandbox"


class CreateUpiOrderRequest(BaseModel):
    pack_id: PackId = "pack_10"


class ConfirmUpiOrderRequest(BaseModel):
    order_id: str = Field(..., min_length=4)
    utr: str = Field(default="", max_length=64)


class AdminUpiActionRequest(BaseModel):
    order_id: str = Field(..., min_length=4)
    reason: str = Field(default="", max_length=240)


def _unique_report_dir(reports_root: Path, repo_name: str, job_id: str) -> Path:
    candidate = reports_root / f"{repo_name}-report"
    if not candidate.exists():
        return candidate
    short = job_id.replace("job-", "")[:6]
    return reports_root / f"{repo_name}-{short}-report"


def _normalize_origin(origin: str) -> str:
    parsed = urlparse(origin.strip())
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return ""


def _cors_origins() -> list[str]:
    raw = os.environ.get("PREFLIGHT_CORS_ORIGINS", "").strip()
    if raw:
        origins = [
            norm for o in raw.split(",")
            if o.strip() and o.strip() != "*" and (norm := _normalize_origin(o))
        ]
        if origins:
            return origins
    frontend = _normalize_origin(os.environ.get("PREFLIGHT_FRONTEND_URL", ""))
    if frontend:
        return [frontend]
    return ["http://localhost:3000", "http://127.0.0.1:3000"]


def _is_auth_required() -> bool:
    return os.environ.get("PREFLIGHT_AUTH_REQUIRED", "false").strip().lower() in {"1", "true", "yes"}


def _is_production_env() -> bool:
    return os.environ.get("PREFLIGHT_ENV", "").strip().lower() in {"prod", "production"}


def _allow_local_targets() -> bool:
    raw = os.environ.get("PREFLIGHT_ALLOW_LOCAL_TARGETS", "").strip().lower()
    if raw in {"1", "true", "yes"}:
        return True
    if raw in {"0", "false", "no"}:
        return False
    if _is_production_env():
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return True
    return True


def _cookie_policy(request: Request | None = None) -> tuple[bool, Literal["lax", "strict", "none"]]:
    raw_secure = os.environ.get("PREFLIGHT_COOKIE_SECURE", "").strip().lower()
    frontend = os.environ.get("PREFLIGHT_FRONTEND_URL", "").strip()
    req_https = bool(
        request is not None
        and (
            request.url.scheme == "https"
            or request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https"
        )
    )
    if raw_secure in {"1", "true", "yes"}:
        is_secure = True
    elif raw_secure in {"0", "false", "no"}:
        is_secure = False
    else:
        is_secure = _is_production_env() or frontend.lower().startswith("https://") or req_https

    raw_samesite = os.environ.get("PREFLIGHT_COOKIE_SAMESITE", "").strip().lower()
    if raw_samesite in {"lax", "strict", "none"}:
        samesite: Literal["lax", "strict", "none"] = raw_samesite  # type: ignore[assignment]
        if samesite == "none" and not is_secure:
            samesite = "lax"
    else:
        api_url = os.environ.get("PREFLIGHT_API_URL", "").strip()
        cross_site = bool(
            is_secure
            and frontend
            and api_url
            and _normalize_origin(frontend) != _normalize_origin(api_url)
        )
        samesite = "none" if cross_site else "lax"
    return is_secure, samesite


def _set_session_cookie(response: Response, token: str, request: Request | None = None) -> None:
    is_https, samesite = _cookie_policy(request)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_https,
        samesite=samesite,
        path="/",
        max_age=7 * 24 * 3600,
    )
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Pragma", "no-cache")


def _sign_oauth_state(secret: str, ts: int, nonce: str) -> str:
    msg = f"{ts}.{nonce}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]
    return f"{ts}.{nonce}.{sig}"


def _verify_oauth_state(secret: str, state: str, ttl_s: int = 600) -> bool:
    parts = state.split(".")
    if len(parts) != 3:
        return False
    ts_s, nonce, sig = parts
    try:
        ts = int(ts_s)
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > ttl_s:
        return False
    expected = _sign_oauth_state(secret, ts, nonce).split(".")[2]
    return hmac.compare_digest(expected, sig)


def create_app(data_dir: Path | None = None, redis_url: str | None = None) -> FastAPI:
    load_dotenv_defaults()
    configure_logging()
    init_sentry()
    base_dir = (data_dir or Path(os.environ.get("PREFLIGHT_DATA_DIR", ".preflight-data"))).resolve()
    reports_root = base_dir / "reports"
    uploads_root = base_dir / "uploads"
    reports_root.mkdir(parents=True, exist_ok=True)
    uploads_root.mkdir(parents=True, exist_ok=True)

    db_path = base_dir / "jobs.db"
    store = JobStore(db_path)
    auth_store = AuthStore(db_path)
    monitor_store = MonitorStore(db_path)
    payment_signing_key = get_payment_signing_key(base_dir)
    rate_limiter = build_rate_limiter(configured_rate_limit_rpm(), window_seconds=60, prefix="preflight:rl:api")
    ai_rate_limiter = build_rate_limiter(configured_ai_rate_limit_rpm(), window_seconds=60, prefix="preflight:rl:ai")
    auth_rate_limiter = build_rate_limiter(configured_auth_rate_limit_rpm(), window_seconds=60, prefix="preflight:rl:auth")
    dispatcher = build_dispatcher(store, redis_url=redis_url)

    app = FastAPI(
        title="Preflight Pre-Ship Auditor API",
        version=__version__,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-Admin-Key", "X-Request-ID"],
    )

    def _client_ip(request: Request) -> str:
        trust_proxy = os.environ.get("PREFLIGHT_TRUST_PROXY", "true").strip().lower() in {"1", "true", "yes"}
        if trust_proxy:
            xff = request.headers.get("x-forwarded-for", "").strip()
            if xff:
                return xff.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    @app.middleware("http")
    async def hardening_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        req_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        req_started = time.perf_counter()
        client_ip = _client_ip(request)
        path = request.url.path
        rl_limit_header: str | None = None

        if request.method == "POST":
            if path.startswith("/api/scans/") and (path.endswith("/ask") or path.endswith("/explain")):
                allowed, retry_after = ai_rate_limiter.allow(f"{client_ip}:ai")
                rl_limit_header = str(ai_rate_limiter.max_requests)
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": f"Ask AI rate limit exceeded (max {ai_rate_limiter.max_requests}/min). Retry in {retry_after}s."},
                        headers={"Retry-After": str(retry_after), "X-RateLimit-Limit": rl_limit_header, "X-Request-ID": req_id},
                    )
            elif path.startswith("/api/auth/"):
                allowed, retry_after = auth_rate_limiter.allow(f"{client_ip}:auth")
                rl_limit_header = str(auth_rate_limiter.max_requests)
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": f"Authentication rate limit exceeded. Retry in {retry_after}s."},
                        headers={"Retry-After": str(retry_after), "X-RateLimit-Limit": rl_limit_header, "X-Request-ID": req_id},
                    )
            elif path.startswith(("/api/scans", "/api/monitors", "/api/billing/", "/api/verify-token")):
                bucket = path.split("/")[2] if len(path.split("/")) > 2 else "api"
                allowed, retry_after = rate_limiter.allow(f"{client_ip}:{bucket}")
                rl_limit_header = str(rate_limiter.max_requests)
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": f"Rate limit exceeded. Retry in {retry_after}s."},
                        headers={"Retry-After": str(retry_after), "X-RateLimit-Limit": rl_limit_header, "X-Request-ID": req_id},
                    )

        try:
            response = await call_next(request)
        except Exception as exc:
            METRICS.record_http_request(500)
            capture_exception(exc, {"request_id": req_id, "method": request.method, "path": path})
            logger.exception("Unhandled API exception", extra={"request_id": req_id, "method": request.method, "path": path, "status_code": 500})
            raise

        dur_ms = round((time.perf_counter() - req_started) * 1000, 2)
        METRICS.record_http_request(response.status_code)
        response.headers.setdefault("X-Request-ID", req_id)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if rl_limit_header and rl_limit_header != "0":
            response.headers.setdefault("X-RateLimit-Limit", rl_limit_header)
        if request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if path.startswith("/api/auth/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Pragma", "no-cache")
        logger.info(
            "HTTP request",
            extra={
                "request_id": req_id,
                "method": request.method,
                "path": path,
                "status_code": response.status_code,
                "duration_ms": dur_ms,
                "client_ip": client_ip,
            },
        )
        return response

    def _current_user(
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> UserAccount | None:
        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        elif session_cookie:
            token = session_cookie.strip()
        return auth_store.get_user_by_session(token) if token else None

    def _is_payment_admin(user: UserAccount | None, admin_key: str = "") -> bool:
        expected_key = os.environ.get("PREFLIGHT_ADMIN_KEY", "").strip()
        if expected_key and admin_key.strip() and hmac.compare_digest(expected_key, admin_key.strip()):
            return True
        if user is not None:
            raw_admins = os.environ.get("PREFLIGHT_ADMIN_EMAILS", "").strip()
            allowed_ids = {item.strip().lower() for item in raw_admins.split(",") if item.strip()}
            if allowed_ids:
                candidates = {c.lower() for c in (user.email, user.github_login, user.user_id) if c}
                if candidates & allowed_ids:
                    return True
        return False

    def _require_payment_admin(user: UserAccount | None, admin_key: str = "") -> None:
        if not _is_payment_admin(user, admin_key):
            raise HTTPException(
                status_code=403,
                detail="Owner/admin authentication required (configure PREFLIGHT_ADMIN_KEY or PREFLIGHT_ADMIN_EMAILS).",
            )

    class _UpgradeJsonError(Exception):
        def __init__(
            self,
            status_code: int,
            detail: str,
            plan: str = "",
            scans_used: int = 0,
            scans_limit: int = 0,
            required_plan: str = "pro",
        ) -> None:
            self.status_code = status_code
            self.detail = detail
            self.plan = plan
            self.scans_used = scans_used
            self.scans_limit = scans_limit
            self.required_plan = required_plan

    @app.exception_handler(_UpgradeJsonError)
    async def upgrade_json_handler(request: Request, exc: _UpgradeJsonError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.detail,
                "upgrade_required": True,
                "upgrade_url": "/account",
                "checkout_endpoint": "/api/billing/checkout",
                "required_plan": exc.required_plan,
                "plan": exc.plan,
                "scans_used": exc.scans_used,
                "scans_limit": exc.scans_limit,
            },
        )

    def _enforce_scan_quota(user: UserAccount | None) -> tuple[int, bool]:
        if _is_auth_required() and user is None:
            raise HTTPException(status_code=401, detail="Authentication is required to run scans.")
        if user is None:
            return 500, True
        limits = PLAN_LIMITS[user.plan]
        try:
            usage = auth_store.check_and_increment_usage(user)
            return usage.max_files, bool(limits["deep_review"])
        except PermissionError as exc:
            usage = auth_store.get_usage(user)
            raise _UpgradeJsonError(
                status_code=429,
                detail=str(exc),
                plan=user.plan,
                scans_used=usage.scans_used,
                scans_limit=usage.scans_limit,
            ) from exc

    def _load_owned_job(job_id: str, user: UserAccount | None) -> ScanJob:
        try:
            clean_id = validate_identifier(job_id, "job_id")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if _is_auth_required() and user is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        job = store.get_job(clean_id)
        if not job or (job.user_id and (not user or job.user_id != user.user_id)):
            raise HTTPException(status_code=404, detail="Scan job not found.")
        return job

    def _read_artifact_bytes(job: ScanJob, filename: str) -> bytes | None:
        if job.report_dir:
            fpath = Path(job.report_dir) / filename
            if fpath.is_file():
                return fpath.read_bytes()
        return store.get_artifact(job.job_id, filename)

    def _load_completed_report(job_id: str, user: UserAccount | None) -> tuple[ScanJob, ScanReport]:
        job = _load_owned_job(job_id, user)
        if job.status != "done":
            raise HTTPException(status_code=400, detail="Scan is not completed yet.")
        raw_bytes = _read_artifact_bytes(job, "report.json")
        if raw_bytes is None:
            raise HTTPException(status_code=404, detail="Report file missing.")
        report = ScanReport.model_validate_json(raw_bytes.decode("utf-8"))
        return job, report

    def _health_payload() -> tuple[dict[str, object], int]:
        db_url = resolve_database_url()
        db_ok = store.ping()
        redis_ok = True
        if dispatcher.mode == "redis":
            try:
                redis_ok = bool(dispatcher._redis.ping())  # type: ignore[attr-defined]
            except Exception:
                redis_ok = False
        healthy = db_ok and redis_ok
        payload: dict[str, object] = {
            "status": "ok" if healthy else "degraded",
            "version": __version__,
            "queue": dispatcher.mode,
            "database": "postgres" if is_postgres_url(db_url) else "sqlite",
            "db_ok": db_ok,
            "redis_ok": redis_ok,
            "sqlite_wal": not is_postgres_url(db_url),
            "isolation_mode": configured_isolation_mode(),
            "scan_timeout_seconds": configured_scan_timeout(),
            "retention_days": configured_retention_days(),
            "rate_limit_rpm": rate_limiter.max_requests,
            "ai_rate_limit_rpm": ai_rate_limiter.max_requests,
            "auth_rate_limit_rpm": auth_rate_limiter.max_requests,
            "sentry_enabled": bool(os.environ.get("SENTRY_DSN", "").strip()),
        }
        return payload, (200 if healthy else 503)

    @app.get("/health")
    @app.get("/api/health")
    def health() -> JSONResponse:
        payload, code = _health_payload()
        return JSONResponse(status_code=code, content=payload)

    @app.get("/metrics")
    @app.get("/api/metrics")
    def metrics_endpoint(request: Request, format: str = "") -> Response:
        snap = METRICS.snapshot()
        db_stats = store.get_metrics_summary()
        combined = {
            **snap,
            "db_total_jobs": db_stats["total_jobs"],
            "db_done_jobs": db_stats["done_jobs"],
            "db_failed_jobs": db_stats["failed_jobs"],
            "db_running_jobs": db_stats["running_jobs"],
            "db_queued_jobs": db_stats["queued_jobs"],
            "db_avg_duration_seconds": db_stats["avg_duration_seconds"],
            "db_tokens_used_total": db_stats["tokens_used_total"],
            "scans_completed_total": max(int(snap["scans_completed_total"]), int(db_stats["done_jobs"])),
            "scans_failed_total": max(int(snap["scans_failed_total"]), int(db_stats["failed_jobs"])),
            "tokens_used_total": max(int(snap["tokens_used_total"]), int(db_stats["tokens_used_total"])),
        }
        if format.lower() == "prometheus" or "text/plain" in request.headers.get("accept", "").lower():
            return PlainTextResponse(format_prometheus_metrics(combined), media_type="text/plain; version=0.0.4")
        return JSONResponse(combined)

    @app.post("/api/admin/retention")
    def admin_run_retention(
        retention_days: int | None = None,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
        x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        _require_payment_admin(user, x_admin_key)
        res = purge_expired_reports(base_dir, retention_days=retention_days)
        return res.model_dump(mode="json")

    @app.get("/api/llm/status")
    def llm_status() -> dict:
        return describe_env_llm()

    # --- Auth & Usage Quota Endpoints ---
    @app.get("/api/auth/me")
    def auth_me(
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        gh_enabled = bool(os.environ.get("GITHUB_CLIENT_ID") and os.environ.get("GITHUB_CLIENT_SECRET"))
        return {
            "user": user.model_dump(mode="json") if user else None,
            "usage": auth_store.get_usage(user).model_dump(mode="json") if user else None,
            "auth_required": _is_auth_required(),
            "github_oauth_enabled": gh_enabled,
            "billing_mode": os.environ.get("PREFLIGHT_BILLING_MODE", "sandbox"),
            "stripe_enabled": bool(os.environ.get("STRIPE_SECRET_KEY") and os.environ.get("STRIPE_PRO_PRICE_ID")),
            "razorpay_enabled": bool(os.environ.get("RAZORPAY_KEY_ID") and os.environ.get("RAZORPAY_KEY_SECRET")),
            "upi_enabled": True,
            "upi_id": os.environ.get("PREFLIGHT_UPI_ID", "preflight@upi"),
            "is_payment_admin": _is_payment_admin(user),
            "upi_webhook_enabled": bool(os.environ.get("PREFLIGHT_UPI_WEBHOOK_SECRET", "").strip()),
            "plans": PLAN_LIMITS,
            "scan_packs": list(SCAN_PACKS.values()),
        }

    @app.post("/api/auth/guest")
    def auth_guest(request: Request, response: Response) -> dict:
        user = auth_store.create_guest_user()
        token = auth_store.create_session(user.user_id)
        _set_session_cookie(response, token, request)
        return {
            "user": user.model_dump(mode="json"),
            "usage": auth_store.get_usage(user).model_dump(mode="json"),
            "token": token,
        }

    @app.post("/api/auth/register")
    def auth_register(req: AuthCredentialsRequest, request: Request, response: Response) -> dict:
        try:
            user = auth_store.register_email_user(req.email, req.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        token = auth_store.create_session(user.user_id)
        _set_session_cookie(response, token, request)
        return {
            "user": user.model_dump(mode="json"),
            "usage": auth_store.get_usage(user).model_dump(mode="json"),
            "token": token,
        }

    @app.post("/api/auth/login")
    def auth_login(req: AuthCredentialsRequest, request: Request, response: Response) -> dict:
        user = auth_store.authenticate_email(req.email, req.password)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        token = auth_store.create_session(user.user_id)
        _set_session_cookie(response, token, request)
        return {
            "user": user.model_dump(mode="json"),
            "usage": auth_store.get_usage(user).model_dump(mode="json"),
            "token": token,
        }

    @app.post("/api/auth/logout")
    def auth_logout(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict[str, bool]:
        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        elif session_cookie:
            token = session_cookie.strip()
        auth_store.delete_session(token)
        is_https, samesite = _cookie_policy(request)
        response.delete_cookie(SESSION_COOKIE_NAME, path="/", httponly=True, secure=is_https, samesite=samesite)
        return {"ok": True}

    @app.get("/api/auth/github/login")
    def github_oauth_login(request: Request, private: bool = False) -> RedirectResponse:
        client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            raise HTTPException(status_code=501, detail="GitHub OAuth is not configured (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET).")
        prefix = "rw" if private else "ro"
        scope = "repo read:user user:email" if private else "read:user user:email"
        state = _sign_oauth_state(client_secret, int(time.time()), f"{prefix}-{secrets.token_urlsafe(10)}")
        callback_url = os.environ.get("GITHUB_REDIRECT_URI", "").strip() or str(request.url_for("github_oauth_callback"))
        params = urlencode({"client_id": client_id, "redirect_uri": callback_url, "scope": scope, "state": state})
        return RedirectResponse(f"https://github.com/login/oauth/authorize?{params}")

    @app.get("/api/auth/github/callback")
    def github_oauth_callback(
        request: Request,
        code: str = "",
        state: str = "",
        error: str = "",
        error_description: str = "",
    ) -> RedirectResponse:
        client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
        frontend = os.environ.get("PREFLIGHT_FRONTEND_URL", "http://localhost:3000").rstrip("/")
        if not client_id or not client_secret:
            raise HTTPException(status_code=501, detail="GitHub OAuth is not configured.")
        if error:
            msg = error_description or error
            return RedirectResponse(f"{frontend}/audit?{urlencode({'oauth_error': msg})}")
        if not state or not _verify_oauth_state(client_secret, state):
            raise HTTPException(status_code=400, detail="Invalid OAuth state.")
        if not code:
            return RedirectResponse(f"{frontend}/audit?{urlencode({'oauth_error': 'Missing GitHub authorization code.'})}")

        callback_url = os.environ.get("GITHUB_REDIRECT_URI", "").strip() or str(request.url_for("github_oauth_callback"))
        with httpx.Client(timeout=10.0) as client:
            tok_resp = client.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                json={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": callback_url,
                },
            )
            tok_resp.raise_for_status()
            tok_data = tok_resp.json()
            access_token = tok_data.get("access_token", "")
            if not access_token:
                gh_err = tok_data.get("error_description") or tok_data.get("error") or "Failed to obtain GitHub access token."
                return RedirectResponse(f"{frontend}/audit?{urlencode({'oauth_error': str(gh_err)})}")

            user_resp = client.get(
                "https://api.github.com/user",
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
            )
            user_resp.raise_for_status()
            gh_user = user_resp.json()

        login = str(gh_user.get("login", ""))
        email = str(gh_user.get("email") or "")
        if not email:
            try:
                with httpx.Client(timeout=10.0) as client:
                    emails_resp = client.get(
                        "https://api.github.com/user/emails",
                        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
                    )
                    if emails_resp.status_code == 200:
                        for item in emails_resp.json():
                            if item.get("primary") and item.get("verified") and item.get("email"):
                                email = str(item["email"])
                                break
            except httpx.HTTPError:
                pass
        state_nonce = state.split(".")[1] if len(state.split(".")) == 3 else ""
        requested_scope = "repo read:user user:email" if state_nonce.startswith("rw-") else "read:user user:email"
        granted_scope = str(tok_data.get("scope") or requested_scope)
        user = auth_store.upsert_github_user(login, access_token, email=email, github_scope=granted_scope)
        session_token = auth_store.create_session(user.user_id)
        frontend = os.environ.get("PREFLIGHT_FRONTEND_URL", "http://localhost:3000").rstrip("/")
        resp = RedirectResponse(f"{frontend}/#token={session_token}")
        _set_session_cookie(resp, session_token, request)
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/api/github/repos", response_model=list[GitHubRepoItem])
    def github_user_repos(
        limit: int = 30,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> list[GitHubRepoItem]:
        user = _current_user(authorization, session_cookie)
        if not user:
            raise HTTPException(status_code=401, detail="Sign in with GitHub first to list repositories.")
        gh_token = auth_store.get_github_token(user.user_id)
        if not gh_token:
            raise HTTPException(status_code=400, detail="No GitHub OAuth token linked to this account.")
        try:
            return list_user_repos(gh_token, limit=limit)
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"GitHub API request failed: {exc}") from exc

    # --- Verification & CI Utilities ---
    @app.post("/api/verify-token")
    def verify_token(req: VerifyTokenRequest) -> dict[str, str]:
        try:
            host, token = generate_verification_token(req.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "host": host,
            "token": token,
            "dns_record": f"_preflight-verify.{host}",
            "well_known_url": f"https://{host}/.well-known/preflight-verify.txt",
        }

    @app.get("/api/ci-workflow")
    def ci_workflow(fail_under: int = 75) -> dict[str, str]:
        return {
            "filename": ".github/workflows/preflight.yml",
            "yaml": generate_github_workflow(fail_under=max(0, min(fail_under, 100))),
        }

    # --- Scans & Reports ---
    @app.get("/api/scans", response_model=list[ScanJob])
    def list_scans(
        limit: int = 50,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> list[ScanJob]:
        user = _current_user(authorization, session_cookie)
        if _is_auth_required() and user is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        effective_limit = max(1, min(limit, 200))
        if user is not None and not PLAN_LIMITS[user.plan]["history_enabled"]:
            effective_limit = 1
        return store.list_jobs(limit=effective_limit, user_id=user.user_id if user else None)

    @app.post("/api/scans", status_code=202, response_model=ScanJob)
    def create_scan(
        req: CreateScanRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> ScanJob:
        user = _current_user(authorization, session_cookie)
        max_files, deep_review = _enforce_scan_quota(user)

        target = req.target.strip()
        live_only = False
        if target.startswith(("http://", "https://")) and "github.com" not in target.lower():
            try:
                target = validate_public_http_url(target, allow_localhost=req.allow_localhost)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            live_only = True
            source_type = "live_only"
        else:
            try:
                detected = detect_source_type(target)
                source_type = detected.value
            except Exception as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if detected == SourceType.LOCAL and not _allow_local_targets():
                raise HTTPException(
                    status_code=400,
                    detail="Local filesystem targets are disabled on this server; upload a .zip archive or pass a GitHub URL.",
                )

        if req.live_url.strip():
            try:
                validate_public_http_url(req.live_url, allow_localhost=req.allow_localhost)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid live_url: {exc}") from exc

        job_id = f"job-{uuid.uuid4().hex[:10]}"
        repo_name = extract_repo_name(target)
        report_dir = _unique_report_dir(reports_root, repo_name, job_id)
        job = store.create_job(
            job_id=job_id,
            repo_name=repo_name,
            target=target,
            source_type=source_type,
            report_dir=str(report_dir),
            user_id=user.user_id if user else "",
        )

        gh_token = auth_store.get_github_token(user.user_id) if user else ""
        dispatcher.enqueue(
            QueuedJobPayload(
                job_id=job_id,
                target=target,
                context_text=req.context_text,
                live_url=target if live_only else req.live_url,
                verify_token=req.verify_token,
                allow_localhost=req.allow_localhost,
                llm_provider=req.llm_provider,
                llm_model=req.llm_model,
                llm_api_key=req.llm_api_key,
                github_token=gh_token,
                run_external_tools=req.run_external_tools,
                deep_review=deep_review,
                max_files=max_files,
                report_dir=str(report_dir),
                live_only=live_only,
            )
        )
        return job

    @app.post("/api/scans/upload", status_code=202, response_model=ScanJob)
    async def upload_zip_scan(
        file: UploadFile = File(...),
        context_text: str = Form("", max_length=4000),
        live_url: str = Form("", max_length=500),
        verify_token: str = Form("", max_length=200),
        allow_localhost: bool = Form(False),
        llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = Form("auto"),
        llm_model: str = Form("", max_length=120),
        llm_api_key: str = Form("", max_length=512),
        run_external_tools: bool = Form(True),
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> ScanJob:
        user = _current_user(authorization, session_cookie)
        max_files, deep_review = _enforce_scan_quota(user)

        if live_url.strip():
            try:
                validate_public_http_url(live_url, allow_localhost=allow_localhost)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid live_url: {exc}") from exc

        raw_name = Path(file.filename or "project.zip").name
        if not raw_name.lower().endswith(".zip"):
            raise HTTPException(status_code=400, detail="Only .zip project archives are supported.")

        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_name).strip("-") or "project.zip"
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        job_upload_dir = uploads_root / job_id
        job_upload_dir.mkdir(parents=True, exist_ok=True)
        zip_dest = job_upload_dir / safe_name

        # Stream-read uploaded archive with hard cap and magic-byte verification
        total_bytes = 0
        first_chunk = True
        try:
            with zip_dest.open("wb") as dst:
                while True:
                    chunk = await file.read(65_536)
                    if not chunk:
                        break
                    if first_chunk:
                        first_chunk = False
                        if not chunk.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
                            raise HTTPException(status_code=400, detail="Uploaded file is not a valid ZIP archive.")
                    total_bytes += len(chunk)
                    if total_bytes > MAX_UPLOAD_BYTES:
                        raise HTTPException(status_code=413, detail="Uploaded archive exceeds 50 MB limit.")
                    dst.write(chunk)
            if total_bytes == 0:
                raise HTTPException(status_code=400, detail="Uploaded archive is empty.")
        except HTTPException:
            shutil.rmtree(job_upload_dir, ignore_errors=True)
            raise

        repo_name = extract_repo_name(safe_name)
        report_dir = _unique_report_dir(reports_root, repo_name, job_id)
        job = store.create_job(
            job_id=job_id,
            repo_name=repo_name,
            target=safe_name,
            source_type="zip",
            report_dir=str(report_dir),
            user_id=user.user_id if user else "",
        )

        upload_key = ""
        if dispatcher.mode == "redis" and hasattr(dispatcher, "store_upload"):
            upload_key = f"preflight:upload:{job_id}"
            dispatcher.store_upload(upload_key, zip_dest.read_bytes())  # type: ignore[attr-defined]
            shutil.rmtree(job_upload_dir, ignore_errors=True)

        dispatcher.enqueue(
            QueuedJobPayload(
                job_id=job_id,
                target=str(zip_dest),
                context_text=context_text,
                live_url=live_url,
                verify_token=verify_token,
                allow_localhost=allow_localhost,
                llm_provider=llm_provider,
                llm_model=llm_model,
                llm_api_key=llm_api_key,
                run_external_tools=run_external_tools,
                deep_review=deep_review,
                max_files=max_files,
                report_dir=str(report_dir),
                cleanup_upload="" if upload_key else str(job_upload_dir),
                upload_key=upload_key,
                live_only=False,
            )
        )
        return job

    @app.get("/api/scans/demo/presets")
    def list_demo_presets() -> list[dict[str, str]]:
        return DEMO_PRESETS

    @app.post("/api/scans/demo", status_code=202, response_model=ScanJob)
    def create_demo_scan(
        req: DemoScanRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> ScanJob:
        user = _current_user(authorization, session_cookie)
        max_files, deep_review = _enforce_scan_quota(user)

        job_id = f"job-{uuid.uuid4().hex[:10]}"
        demo_dir = materialize_demo_repo(req.preset, uploads_root)
        repo_name = req.preset
        report_dir = _unique_report_dir(reports_root, repo_name, job_id)
        job = store.create_job(
            job_id=job_id,
            repo_name=repo_name,
            target=f"demo://{req.preset}",
            source_type="local",
            report_dir=str(report_dir),
            user_id=user.user_id if user else "",
        )
        dispatcher.enqueue(
            QueuedJobPayload(
                job_id=job_id,
                target=str(demo_dir),
                context_text=f"Built-in Preflight demo repository ({req.preset}).",
                llm_provider=req.llm_provider,
                llm_model=req.llm_model,
                llm_api_key=req.llm_api_key,
                run_external_tools=False,
                deep_review=deep_review,
                max_files=max_files,
                report_dir=str(report_dir),
                cleanup_upload=str(demo_dir),
                demo_preset=req.preset,
                live_only=False,
            )
        )
        return job

    @app.get("/api/scans/{job_id}")
    def get_scan(
        job_id: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> JSONResponse:
        user = _current_user(authorization, session_cookie)
        job = _load_owned_job(job_id, user)

        payload: dict = {"job": job.model_dump(mode="json"), "report": None}
        if job.status == "done":
            raw_bytes = _read_artifact_bytes(job, "report.json")
            if raw_bytes is not None:
                payload["report"] = json.loads(raw_bytes.decode("utf-8"))
        return JSONResponse(payload)

    def _read_qa_cache(report_dir: str, cache_key: str) -> dict | None:
        cache_path = Path(report_dir) / "qa_cache.json"
        if not cache_path.is_file():
            return None
        try:
            data = json.loads(cache_path.read_text(encoding="utf-8"))
            entry = data.get(cache_key)
            return entry if isinstance(entry, dict) else None
        except (OSError, ValueError):
            return None

    def _write_qa_cache(report_dir: str, cache_key: str, value: dict) -> None:
        cache_path = Path(report_dir) / "qa_cache.json"
        try:
            data = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.is_file() else {}
            if not isinstance(data, dict):
                data = {}
            data[cache_key] = value
            cache_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except (OSError, ValueError):
            pass

    def _enforce_server_ai_quota(user: UserAccount | None, request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        uid = user.user_id if user else f"anon:{client_ip}"
        plan = user.plan if user else "guest"
        try:
            auth_store.check_and_increment_ai_usage(uid, plan=plan)
        except PermissionError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

    @app.post("/api/scans/{job_id}/ask", response_model=QAAnswer)
    def ask_scan_question(
        job_id: str,
        req: AskQuestionRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> QAAnswer:
        user = _current_user(authorization, session_cookie)
        job, report = _load_completed_report(job_id, user)
        raw_ctx = _read_artifact_bytes(job, "context_index.json")
        ctx_index = json.loads(raw_ctx.decode("utf-8")) if raw_ctx else {}

        resolved = build_chat_model(
            req.llm_provider,
            req.llm_model,
            api_key=req.llm_api_key,
            max_output_tokens=700,
        )
        llm_label = f"{resolved[0].provider}:{resolved[0].model}" if resolved else ""
        chat_model = resolved[1] if resolved else None

        norm_q = " ".join(req.question.strip().lower().split())
        cache_key = hashlib.sha256(f"ask:{llm_label or 'det'}:{norm_q}".encode("utf-8")).hexdigest()
        if chat_model is not None:
            cached = _read_qa_cache(job.report_dir, cache_key)
            if cached:
                return QAAnswer.model_validate(cached)
            if not req.llm_api_key.strip():
                _enforce_server_ai_quota(user, request)

        ans = answer_repo_question(
            req.question,
            report,
            ctx_index,
            chat_model=chat_model,
            llm_label=llm_label,
            requested_provider=req.llm_provider,
        )
        if ans.used_llm:
            _write_qa_cache(job.report_dir, cache_key, ans.model_dump(mode="json"))
        return ans

    @app.post("/api/scans/{job_id}/findings/{finding_id}/explain", response_model=FindingExplanation)
    def explain_scan_finding(
        job_id: str,
        finding_id: str,
        req: ExplainFindingRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> FindingExplanation:
        user = _current_user(authorization, session_cookie)
        job, report = _load_completed_report(job_id, user)
        finding = next((f for f in report.findings if f.id == finding_id), None)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found.")

        raw_ctx = _read_artifact_bytes(job, "context_index.json")
        ctx_index = json.loads(raw_ctx.decode("utf-8")) if raw_ctx else {}
        resolved = build_chat_model(
            req.llm_provider,
            req.llm_model,
            api_key=req.llm_api_key,
            max_output_tokens=700,
        )
        llm_label = f"{resolved[0].provider}:{resolved[0].model}" if resolved else ""
        chat_model = resolved[1] if resolved else None

        cache_key = hashlib.sha256(f"explain:{llm_label or 'det'}:{finding_id}".encode("utf-8")).hexdigest()
        if chat_model is not None:
            cached = _read_qa_cache(job.report_dir, cache_key)
            if cached:
                return FindingExplanation.model_validate(cached)
            if not req.llm_api_key.strip():
                _enforce_server_ai_quota(user, request)

        exp = explain_finding(
            finding,
            report,
            ctx_index,
            chat_model=chat_model,
            llm_label=llm_label,
            requested_provider=req.llm_provider,
        )
        if exp.used_llm:
            _write_qa_cache(job.report_dir, cache_key, exp.model_dump(mode="json"))
        return exp

    @app.get("/api/scans/{job_id}/diff/{prev_job_id}", response_model=ScanDiff)
    def diff_scans(
        job_id: str,
        prev_job_id: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> ScanDiff:
        user = _current_user(authorization, session_cookie)
        _, curr_report = _load_completed_report(job_id, user)
        _, prev_report = _load_completed_report(prev_job_id, user)
        return compare_scans(prev_report, curr_report)

    @app.get("/api/scans/{job_id}/files/{artifact}")
    def download_artifact(
        job_id: str,
        artifact: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> Response:
        if artifact not in ARTIFACT_ALLOWLIST:
            raise HTTPException(status_code=400, detail="Unsupported report artifact.")
        user = _current_user(authorization, session_cookie)
        job = _load_owned_job(job_id, user)
        if job.status != "done":
            raise HTTPException(status_code=404, detail="Completed scan report not found.")
        if (
            user is not None
            and not PLAN_LIMITS[user.plan]["export_enabled"]
            and artifact in {"REPORT.md", "REPORT.pdf", "ARCHITECTURE.md"}
        ):
            raise _UpgradeJsonError(
                status_code=402,
                detail=f"{artifact} export requires the Pro plan. Upgrade at /account.",
                plan=user.plan,
            )
        media_type, filename = ARTIFACT_ALLOWLIST[artifact]
        fpath = Path(job.report_dir) / filename if job.report_dir else None
        if fpath is not None and fpath.is_file():
            return FileResponse(fpath, media_type=media_type, filename=f"{job.repo_name}-{filename}")
        raw_blob = store.get_artifact(job.job_id, filename)
        if raw_blob is None:
            raise HTTPException(status_code=404, detail="Report file missing.")
        safe_dl = f"{job.repo_name}-{filename}".replace('"', "")
        return Response(
            content=raw_blob,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{safe_dl}"'},
        )

    @app.delete("/api/scans/{job_id}")
    def delete_scan(
        job_id: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict[str, bool]:
        user = _current_user(authorization, session_cookie)
        job = _load_owned_job(job_id, user)
        if job.report_dir:
            safe_rmtree_within(Path(job.report_dir), reports_root)
        deleted = store.delete_job(job.job_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Scan job not found.")
        return {"deleted": True}

    # --- Billing & Plan Upgrade Endpoints ---
    @app.get("/api/billing/packs")
    def list_billing_packs() -> dict:
        return {
            "packs": list(SCAN_PACKS.values()),
            "upi_id": os.environ.get("PREFLIGHT_UPI_ID", "preflight@upi"),
            "payee_name": os.environ.get("PREFLIGHT_UPI_PAYEE", "Preflight Audit"),
            "billing_mode": os.environ.get("PREFLIGHT_BILLING_MODE", "sandbox"),
        }

    @app.post("/api/billing/upi/create", response_model=UpiOrderResponse)
    def billing_upi_create(
        req: CreateUpiOrderRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> UpiOrderResponse:
        user = _current_user(authorization, session_cookie)
        if not user:
            raise HTTPException(status_code=401, detail="Continue as Guest or sign in first to buy scan credits.")
        frontend_url = os.environ.get("PREFLIGHT_FRONTEND_URL", "http://localhost:3000")
        try:
            return create_upi_order(user, req.pack_id, auth_store, frontend_url=frontend_url)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"UPI payment link request failed: {exc}") from exc

    @app.post("/api/billing/upi/confirm")
    def billing_upi_confirm(
        req: ConfirmUpiOrderRequest,
        request: Request,
        background_tasks: BackgroundTasks,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        if not user:
            raise HTTPException(status_code=401, detail="Continue as Guest or sign in first to confirm payment.")
        try:
            result = confirm_upi_payment(user, req.order_id, req.utr, auth_store)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if result.get("status") == "pending_review":
            order = auth_store.get_upi_order(req.order_id)
            if order is not None:
                api_base = (os.environ.get("PREFLIGHT_API_URL", "").strip() or str(request.base_url)).rstrip("/")
                payer_label = user.github_login or user.email or user.user_id
                background_tasks.add_task(
                    notify_owner_upi_pending,
                    order,
                    str(result.get("utr") or req.utr),
                    payer_label,
                    api_base,
                    payment_signing_key,
                )

        fresh_user = _current_user(authorization, session_cookie) or user
        return {
            **result,
            "user": fresh_user.model_dump(mode="json"),
            "usage": auth_store.get_usage(fresh_user).model_dump(mode="json"),
        }

    @app.get("/api/billing/upi/email-action", response_class=HTMLResponse)
    def billing_upi_email_action(
        order_id: str,
        action: str,
        exp: int,
        sig: str,
    ) -> HTMLResponse:
        def _render(title: str, subtitle: str, accent: str, status_code: int = 200) -> HTMLResponse:
            body = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Preflight Payment Verification</title></head>"
                "<body style='margin:0;background:#13111c;color:#f4f4f5;font-family:Inter,system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;'>"
                "<div style='max-width:460px;width:100%;background:#0f0d1a;border:1px solid rgba(255,255,255,0.12);border-radius:14px;padding:28px;'>"
                f"<div style='font-size:12px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{accent};'>Preflight Direct UPI</div>"
                f"<h1 style='margin:10px 0 8px;font-size:22px;color:#ffffff;'>{html.escape(title)}</h1>"
                f"<p style='margin:0;font-size:14px;line-height:1.55;color:#a1a1aa;'>{html.escape(subtitle)}</p>"
                "</div></body></html>"
            )
            return HTMLResponse(content=body, status_code=status_code)

        if not verify_email_action_token(order_id, action, exp, sig, payment_signing_key):
            return _render(
                "Invalid or expired approval link",
                "The cryptographic signature on this verification link is invalid or has expired.",
                "#fb7185",
                status_code=403,
            )

        try:
            if action == "approve":
                res = approve_upi_order(order_id, auth_store)
                return _render(
                    "Payment Approved",
                    f"Order {order_id} is now marked paid (+{res['scans_added']} scans credited). The buyer's browser updates automatically.",
                    "#10b981",
                    status_code=200,
                )
            res = reject_upi_order(order_id, "Rejected by owner via email verification link.", auth_store)
            return _render(
                "Payment Rejected",
                f"Order {order_id} was marked rejected ({res['reject_reason']}). No scan credits were added.",
                "#fb7185",
                status_code=200,
            )
        except ValueError as exc:
            return _render("Action unavailable", str(exc), "#fbbf24", status_code=400)

    @app.get("/api/billing/upi/orders/{order_id}")
    def billing_upi_order_status(
        order_id: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required to check UPI order status.")
        try:
            res = get_upi_order_status(user, order_id, auth_store)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            **res,
            "user": res["user"].model_dump(mode="json"),
            "usage": res["usage"].model_dump(mode="json"),
        }

    @app.get("/api/billing/upi/admin/orders")
    def billing_upi_admin_orders(
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
        x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        _require_payment_admin(user, x_admin_key)
        orders = auth_store.list_upi_orders(("pending_review", "pending"), limit=50)
        return {"orders": orders}

    @app.post("/api/billing/upi/admin/approve")
    def billing_upi_admin_approve(
        req: AdminUpiActionRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
        x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        _require_payment_admin(user, x_admin_key)
        try:
            return approve_upi_order(req.order_id, auth_store)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/billing/upi/admin/reject")
    def billing_upi_admin_reject(
        req: AdminUpiActionRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
        x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        _require_payment_admin(user, x_admin_key)
        try:
            return reject_upi_order(req.order_id, req.reason, auth_store)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/billing/webhook/upi-notify")
    async def upi_notify_webhook(
        request: Request,
        preflight_signature: str = Header(default="", alias="X-Preflight-Signature"),
    ) -> dict:
        raw = await request.body()
        try:
            return process_upi_notify_webhook(raw, preflight_signature, auth_store)
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/billing/checkout", response_model=CheckoutSessionResponse)
    def billing_checkout(
        req: CheckoutRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> CheckoutSessionResponse:
        user = _current_user(authorization, session_cookie)
        if not user:
            raise HTTPException(status_code=401, detail="Sign in first to upgrade your plan.")
        frontend_url = os.environ.get("PREFLIGHT_FRONTEND_URL", "http://localhost:3000")
        try:
            return create_checkout_session(user, req.provider, frontend_url, auth_store)
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Billing provider request failed: {exc}") from exc

    @app.post("/api/billing/webhook/stripe")
    async def stripe_webhook(
        request: Request,
        stripe_signature: str = Header(default="", alias="Stripe-Signature"),
    ) -> dict[str, str]:
        raw = await request.body()
        try:
            return process_stripe_webhook(raw, stripe_signature, auth_store)
        except PermissionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/billing/webhook/razorpay")
    async def razorpay_webhook(
        request: Request,
        razorpay_signature: str = Header(default="", alias="X-Razorpay-Signature"),
    ) -> dict[str, str]:
        raw = await request.body()
        try:
            return process_razorpay_webhook(raw, razorpay_signature, auth_store)
        except PermissionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Phase 4: GitHub PR Webhook Bot ---
    @app.post("/api/webhooks/github")
    async def github_webhook(
        request: Request,
        x_github_event: str = Header(default="", alias="X-GitHub-Event"),
        x_hub_signature_256: str = Header(default="", alias="X-Hub-Signature-256"),
    ) -> dict:
        raw = await request.body()
        secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "").strip()
        if not verify_github_webhook_signature(raw, x_hub_signature_256, secret):
            raise HTTPException(status_code=401, detail="Invalid GitHub webhook signature.")

        if x_github_event == "ping":
            return {"status": "pong"}
        if x_github_event != "pull_request":
            return {"status": "ignored", "event": x_github_event}

        payload = json.loads(raw.decode("utf-8"))
        try:
            res: PullRequestWebhookResult = handle_pull_request_webhook(
                payload,
                store=store,
                reports_root=reports_root,
            )
            return res.model_dump(mode="json")
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"PR audit failed: {exc}") from exc

    # --- Phase 4: Scheduled Monitors & Drift Alerts ---
    @app.get("/api/monitors")
    def list_monitors(
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        if _is_auth_required() and user is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        monitors = monitor_store.list_monitors(user_id=user.user_id if user else None)
        alerts = monitor_store.list_alerts(limit=30)
        if user:
            owned_ids = {m.monitor_id for m in monitors}
            alerts = [a for a in alerts if a.monitor_id in owned_ids]
        return {
            "monitors": [m.model_dump(mode="json") for m in monitors],
            "alerts": [a.model_dump(mode="json") for a in alerts],
        }

    @app.post("/api/monitors", status_code=201, response_model=MonitorRule)
    def create_monitor(
        req: CreateMonitorRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> MonitorRule:
        user = _current_user(authorization, session_cookie)
        if _is_auth_required() and user is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        target = req.target.strip()
        if not target.startswith(("http://", "https://", "git@github.com:")) and not _allow_local_targets():
            raise HTTPException(status_code=400, detail="Local filesystem monitor targets are disabled on this server.")
        if target.startswith(("http://", "https://")) and "github.com" not in target.lower():
            try:
                validate_public_http_url(target, allow_localhost=False)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        if req.live_url.strip():
            try:
                validate_public_http_url(req.live_url, allow_localhost=False)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid live_url: {exc}") from exc
        try:
            return monitor_store.create_monitor(
                target=target,
                name=req.name,
                live_url=req.live_url,
                verify_token=req.verify_token,
                interval_minutes=req.interval_minutes,
                alert_threshold=req.alert_threshold,
                webhook_url=req.webhook_url,
                user_id=user.user_id if user else "",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/monitors/{monitor_id}/run")
    def run_monitor_now(
        monitor_id: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        user = _current_user(authorization, session_cookie)
        mon = monitor_store.get_monitor(monitor_id)
        if not mon or (mon.user_id and (not user or mon.user_id != user.user_id)):
            raise HTTPException(status_code=404, detail="Monitor not found.")
        gh_token = auth_store.get_github_token(user.user_id) if user else ""
        try:
            updated_mon, job, alert = execute_monitor(
                mon,
                store=store,
                monitor_store=monitor_store,
                reports_root=reports_root,
                github_token=gh_token,
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Monitor run failed: {exc}") from exc
        return {
            "monitor": updated_mon.model_dump(mode="json"),
            "job": job.model_dump(mode="json"),
            "alert": alert.model_dump(mode="json") if alert else None,
        }

    @app.post("/api/monitors/{monitor_id}/toggle", response_model=MonitorRule)
    def toggle_monitor(
        monitor_id: str,
        req: ToggleMonitorRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> MonitorRule:
        user = _current_user(authorization, session_cookie)
        mon = monitor_store.get_monitor(monitor_id)
        if not mon or (mon.user_id and (not user or mon.user_id != user.user_id)):
            raise HTTPException(status_code=404, detail="Monitor not found.")
        updated = monitor_store.set_enabled(monitor_id, req.enabled)
        assert updated is not None
        return updated

    @app.delete("/api/monitors/{monitor_id}")
    def delete_monitor(
        monitor_id: str,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict[str, bool]:
        user = _current_user(authorization, session_cookie)
        mon = monitor_store.get_monitor(monitor_id)
        if not mon or (mon.user_id and (not user or mon.user_id != user.user_id)):
            raise HTTPException(status_code=404, detail="Monitor not found.")
        monitor_store.delete_monitor(monitor_id)
        return {"deleted": True}

    return app


app = create_app()
