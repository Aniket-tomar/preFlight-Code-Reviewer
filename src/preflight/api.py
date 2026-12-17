"""FastAPI server for Phase 2 & 3: async scanning, Q&A, scan diffing, CI export, and SaaS auth/quotas."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import time
import uuid
from pathlib import Path
from typing import Literal
from urllib.parse import urlencode

import httpx
from fastapi import Cookie, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from preflight import __version__
from preflight.auth import PLAN_LIMITS, AuthStore, UserAccount
from preflight.db import is_postgres_url, resolve_database_url
from preflight.billing import (
    SCAN_PACKS,
    BillingProvider,
    CheckoutSessionResponse,
    PackId,
    UpiOrderResponse,
    confirm_upi_payment,
    create_checkout_session,
    create_upi_order,
    process_razorpay_webhook,
    process_stripe_webhook,
)
from preflight.diff import ScanDiff, compare_scans, generate_github_workflow
from preflight.github_app import (
    GitHubRepoItem,
    PullRequestWebhookResult,
    handle_pull_request_webhook,
    list_user_repos,
    verify_github_webhook_signature,
)
from preflight.hardening import (
    SlidingWindowRateLimiter,
    configured_ai_rate_limit_rpm,
    configured_rate_limit_rpm,
)
from preflight.ingest import detect_source_type
from preflight.job_store import JobStore, ScanJob
from preflight.live_probe import generate_verification_token
from preflight.llm import build_chat_model, describe_env_llm, load_dotenv_defaults
from preflight.models import ScanConfig, ScanReport
from preflight.monitors import MonitorRule, MonitorStore, execute_monitor
from preflight.qa import FindingExplanation, QAAnswer, answer_repo_question, explain_finding
from preflight.queue import QueuedJobPayload, build_dispatcher
from preflight.report import extract_repo_name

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
    target: str = Field(..., min_length=1)
    context_text: str = ""
    live_url: str = ""
    verify_token: str = ""
    allow_localhost: bool = False
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = ""
    llm_api_key: str = ""
    run_external_tools: bool = True


class VerifyTokenRequest(BaseModel):
    url: str = Field(..., min_length=1)


class AuthCredentialsRequest(BaseModel):
    email: str = Field(..., min_length=3)
    password: str = Field(..., min_length=6)


class AskQuestionRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = ""
    llm_api_key: str = ""


class ExplainFindingRequest(BaseModel):
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = ""
    llm_api_key: str = ""


class CreateMonitorRequest(BaseModel):
    target: str = Field(..., min_length=1)
    name: str = ""
    live_url: str = ""
    verify_token: str = ""
    interval_minutes: int = Field(default=1440, ge=5, le=43200)
    alert_threshold: int = Field(default=75, ge=0, le=100)
    webhook_url: str = ""


class ToggleMonitorRequest(BaseModel):
    enabled: bool


class CheckoutRequest(BaseModel):
    provider: BillingProvider = "sandbox"


class CreateUpiOrderRequest(BaseModel):
    pack_id: PackId = "pack_10"


class ConfirmUpiOrderRequest(BaseModel):
    order_id: str = Field(..., min_length=4)
    utr: str = Field(default="", max_length=64)


def _unique_report_dir(reports_root: Path, repo_name: str, job_id: str) -> Path:
    candidate = reports_root / f"{repo_name}-report"
    if not candidate.exists():
        return candidate
    short = job_id.replace("job-", "")[:6]
    return reports_root / f"{repo_name}-{short}-report"


def _cors_origins() -> list[str]:
    raw = os.environ.get("PREFLIGHT_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    origins = [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]
    return origins or ["http://localhost:3000"]


def _is_auth_required() -> bool:
    return os.environ.get("PREFLIGHT_AUTH_REQUIRED", "false").strip().lower() in {"1", "true", "yes"}


def _set_session_cookie(response: Response, token: str) -> None:
    is_https = os.environ.get("PREFLIGHT_COOKIE_SECURE", "false").strip().lower() in {"1", "true", "yes"}
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=7 * 24 * 3600,
    )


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
    base_dir = (data_dir or Path(os.environ.get("PREFLIGHT_DATA_DIR", ".preflight-data"))).resolve()
    reports_root = base_dir / "reports"
    uploads_root = base_dir / "uploads"
    reports_root.mkdir(parents=True, exist_ok=True)
    uploads_root.mkdir(parents=True, exist_ok=True)

    db_path = base_dir / "jobs.db"
    store = JobStore(db_path)
    auth_store = AuthStore(db_path)
    monitor_store = MonitorStore(db_path)
    rate_limiter = SlidingWindowRateLimiter(max_requests=configured_rate_limit_rpm(), window_seconds=60)
    ai_rate_limiter = SlidingWindowRateLimiter(max_requests=configured_ai_rate_limit_rpm(), window_seconds=60)
    oauth_states: set[str] = set()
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
        allow_headers=["Content-Type", "Authorization"],
    )

    @app.middleware("http")
    async def hardening_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.method == "POST":
            client_ip = request.client.host if request.client else "unknown"
            path = request.url.path
            if path.startswith("/api/scans/") and (path.endswith("/ask") or path.endswith("/explain")):
                allowed, retry_after = ai_rate_limiter.allow(f"{client_ip}:ai")
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": f"Ask AI rate limit exceeded (max {ai_rate_limiter.max_requests}/min). Retry in {retry_after}s."},
                        headers={"Retry-After": str(retry_after)},
                    )
            elif path.startswith(("/api/scans", "/api/auth/", "/api/monitors")):
                allowed, retry_after = rate_limiter.allow(f"{client_ip}:{path.split('/')[2]}")
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": f"Rate limit exceeded. Retry in {retry_after}s."},
                        headers={"Retry-After": str(retry_after)},
                    )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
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

    def _enforce_scan_quota(user: UserAccount | None) -> int:
        if _is_auth_required() and user is None:
            raise HTTPException(status_code=401, detail="Authentication is required to run scans.")
        if user is None:
            return 500
        try:
            usage = auth_store.check_and_increment_usage(user)
            return usage.max_files
        except PermissionError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

    def _load_completed_report(job_id: str, user: UserAccount | None) -> tuple[ScanJob, ScanReport]:
        job = store.get_job(job_id)
        if not job or (job.user_id and (not user or job.user_id != user.user_id)):
            raise HTTPException(status_code=404, detail="Scan job not found.")
        if job.status != "done" or not job.report_dir:
            raise HTTPException(status_code=400, detail="Scan is not completed yet.")
        report_json = Path(job.report_dir) / "report.json"
        if not report_json.is_file():
            raise HTTPException(status_code=404, detail="Report file missing.")
        report = ScanReport.model_validate_json(report_json.read_text(encoding="utf-8"))
        return job, report

    @app.get("/api/health")
    def health() -> dict[str, object]:
        db_url = resolve_database_url()
        return {
            "status": "ok",
            "version": __version__,
            "queue": dispatcher.mode,
            "database": "postgres" if is_postgres_url(db_url) else "sqlite",
            "sqlite_wal": not is_postgres_url(db_url),
            "rate_limit_rpm": rate_limiter.max_requests,
            "ai_rate_limit_rpm": ai_rate_limiter.max_requests,
        }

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
            "plans": PLAN_LIMITS,
            "scan_packs": list(SCAN_PACKS.values()),
        }

    @app.post("/api/auth/guest")
    def auth_guest(response: Response) -> dict:
        user = auth_store.create_guest_user()
        token = auth_store.create_session(user.user_id)
        _set_session_cookie(response, token)
        return {
            "user": user.model_dump(mode="json"),
            "usage": auth_store.get_usage(user).model_dump(mode="json"),
            "token": token,
        }

    @app.post("/api/auth/register")
    def auth_register(req: AuthCredentialsRequest, response: Response) -> dict:
        try:
            user = auth_store.register_email_user(req.email, req.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        token = auth_store.create_session(user.user_id)
        _set_session_cookie(response, token)
        return {
            "user": user.model_dump(mode="json"),
            "usage": auth_store.get_usage(user).model_dump(mode="json"),
            "token": token,
        }

    @app.post("/api/auth/login")
    def auth_login(req: AuthCredentialsRequest, response: Response) -> dict:
        user = auth_store.authenticate_email(req.email, req.password)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        token = auth_store.create_session(user.user_id)
        _set_session_cookie(response, token)
        return {
            "user": user.model_dump(mode="json"),
            "usage": auth_store.get_usage(user).model_dump(mode="json"),
            "token": token,
        }

    @app.post("/api/auth/logout")
    def auth_logout(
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
        response.delete_cookie(SESSION_COOKIE_NAME)
        return {"ok": True}

    @app.get("/api/auth/github/login")
    def github_oauth_login(request: Request) -> RedirectResponse:
        client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            raise HTTPException(status_code=501, detail="GitHub OAuth is not configured (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET).")
        state = _sign_oauth_state(client_secret, int(time.time()), secrets.token_urlsafe(12))
        callback_url = os.environ.get("GITHUB_REDIRECT_URI", "").strip() or str(request.url_for("github_oauth_callback"))
        params = urlencode({"client_id": client_id, "redirect_uri": callback_url, "scope": "repo read:user user:email", "state": state})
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
        user = auth_store.upsert_github_user(login, access_token, email=email)
        session_token = auth_store.create_session(user.user_id)
        frontend = os.environ.get("PREFLIGHT_FRONTEND_URL", "http://localhost:3000").rstrip("/")
        resp = RedirectResponse(f"{frontend}/#token={session_token}")
        _set_session_cookie(resp, session_token)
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
        return store.list_jobs(limit=max(1, min(limit, 200)), user_id=user.user_id if user else None)

    @app.post("/api/scans", status_code=202, response_model=ScanJob)
    def create_scan(
        req: CreateScanRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> ScanJob:
        user = _current_user(authorization, session_cookie)
        max_files = _enforce_scan_quota(user)

        target = req.target.strip()
        live_only = False
        if target.startswith(("http://", "https://")) and "github.com" not in target.lower():
            live_only = True
            source_type = "live_only"
        else:
            try:
                source_type = detect_source_type(target).value
            except Exception as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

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
                max_files=max_files,
                report_dir=str(report_dir),
                live_only=live_only,
            )
        )
        return job

    @app.post("/api/scans/upload", status_code=202, response_model=ScanJob)
    async def upload_zip_scan(
        file: UploadFile = File(...),
        context_text: str = Form(""),
        live_url: str = Form(""),
        verify_token: str = Form(""),
        allow_localhost: bool = Form(False),
        llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = Form("auto"),
        llm_model: str = Form(""),
        llm_api_key: str = Form(""),
        run_external_tools: bool = Form(True),
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> ScanJob:
        user = _current_user(authorization, session_cookie)
        max_files = _enforce_scan_quota(user)

        raw_name = Path(file.filename or "project.zip").name
        if not raw_name.lower().endswith(".zip"):
            raise HTTPException(status_code=400, detail="Only .zip project archives are supported.")

        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_name).strip("-") or "project.zip"
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        job_upload_dir = uploads_root / job_id
        job_upload_dir.mkdir(parents=True, exist_ok=True)
        zip_dest = job_upload_dir / safe_name

        content = await file.read()
        if len(content) > MAX_UPLOAD_BYTES:
            shutil.rmtree(job_upload_dir, ignore_errors=True)
            raise HTTPException(status_code=413, detail="Uploaded archive exceeds 50 MB limit.")
        zip_dest.write_bytes(content)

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
                max_files=max_files,
                report_dir=str(report_dir),
                cleanup_upload=str(job_upload_dir),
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
        job = store.get_job(job_id)
        if not job or (job.user_id and (not user or job.user_id != user.user_id)):
            raise HTTPException(status_code=404, detail="Scan job not found.")

        payload: dict = {"job": job.model_dump(mode="json"), "report": None}
        if job.status == "done" and job.report_dir:
            report_json = Path(job.report_dir) / "report.json"
            if report_json.is_file():
                payload["report"] = json.loads(report_json.read_text(encoding="utf-8"))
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
        ctx_path = Path(job.report_dir) / "context_index.json"
        ctx_index = json.loads(ctx_path.read_text(encoding="utf-8")) if ctx_path.is_file() else {}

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

        ctx_path = Path(job.report_dir) / "context_index.json"
        ctx_index = json.loads(ctx_path.read_text(encoding="utf-8")) if ctx_path.is_file() else {}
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
    def download_artifact(job_id: str, artifact: str) -> FileResponse:
        if artifact not in ARTIFACT_ALLOWLIST:
            raise HTTPException(status_code=400, detail="Unsupported report artifact.")
        job = store.get_job(job_id)
        if not job or job.status != "done":
            raise HTTPException(status_code=404, detail="Completed scan report not found.")
        media_type, filename = ARTIFACT_ALLOWLIST[artifact]
        fpath = Path(job.report_dir) / filename
        if not fpath.is_file():
            raise HTTPException(status_code=404, detail="Report file missing.")
        return FileResponse(fpath, media_type=media_type, filename=f"{job.repo_name}-{filename}")

    @app.delete("/api/scans/{job_id}")
    def delete_scan(job_id: str) -> dict[str, bool]:
        deleted = store.delete_job(job_id)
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
        fresh_user = _current_user(authorization, session_cookie) or user
        return {
            **result,
            "user": fresh_user.model_dump(mode="json"),
            "usage": auth_store.get_usage(fresh_user).model_dump(mode="json"),
        }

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
        try:
            return monitor_store.create_monitor(
                target=req.target,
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
        if not mon or (mon.user_id and user and mon.user_id != user.user_id):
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
        if not mon or (mon.user_id and user and mon.user_id != user.user_id):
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
        if not mon or (mon.user_id and user and mon.user_id != user.user_id):
            raise HTTPException(status_code=404, detail="Monitor not found.")
        monitor_store.delete_monitor(monitor_id)
        return {"deleted": True}

    return app


app = create_app()
