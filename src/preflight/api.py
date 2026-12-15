"""FastAPI server for Phase 2 & 3: async scanning, Q&A, scan diffing, CI export, and SaaS auth/quotas."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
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
from preflight.billing import (
    BillingProvider,
    CheckoutSessionResponse,
    create_checkout_session,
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
from preflight.ingest import detect_source_type
from preflight.job_store import JobStore, ScanJob
from preflight.live_probe import generate_verification_token
from preflight.llm import build_chat_model, describe_env_llm, load_dotenv_defaults
from preflight.models import ScanConfig, ScanReport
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


class CheckoutRequest(BaseModel):
    provider: BillingProvider = "sandbox"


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
        if not job or (job.user_id and user and job.user_id != user.user_id):
            raise HTTPException(status_code=404, detail="Scan job not found.")
        if job.status != "done" or not job.report_dir:
            raise HTTPException(status_code=400, detail="Scan is not completed yet.")
        report_json = Path(job.report_dir) / "report.json"
        if not report_json.is_file():
            raise HTTPException(status_code=404, detail="Report file missing.")
        report = ScanReport.model_validate_json(report_json.read_text(encoding="utf-8"))
        return job, report

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__, "queue": dispatcher.mode}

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
            "plans": PLAN_LIMITS,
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
        if not client_id:
            raise HTTPException(status_code=501, detail="GitHub OAuth is not configured (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET).")
        state = secrets.token_urlsafe(16)
        oauth_states.add(state)
        callback_url = str(request.url_for("github_oauth_callback"))
        params = urlencode({"client_id": client_id, "redirect_uri": callback_url, "scope": "repo read:user user:email", "state": state})
        return RedirectResponse(f"https://github.com/login/oauth/authorize?{params}")

    @app.get("/api/auth/github/callback")
    def github_oauth_callback(code: str = "", state: str = "") -> RedirectResponse:
        client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            raise HTTPException(status_code=501, detail="GitHub OAuth is not configured.")
        if not state or state not in oauth_states:
            raise HTTPException(status_code=400, detail="Invalid OAuth state.")
        oauth_states.discard(state)

        with httpx.Client(timeout=10.0) as client:
            tok_resp = client.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                json={"client_id": client_id, "client_secret": client_secret, "code": code},
            )
            tok_resp.raise_for_status()
            access_token = tok_resp.json().get("access_token", "")
            if not access_token:
                raise HTTPException(status_code=400, detail="Failed to obtain GitHub access token.")

            user_resp = client.get(
                "https://api.github.com/user",
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
            )
            user_resp.raise_for_status()
            gh_user = user_resp.json()

        login = str(gh_user.get("login", ""))
        email = str(gh_user.get("email") or "")
        user = auth_store.upsert_github_user(login, access_token, email=email)
        session_token = auth_store.create_session(user.user_id)
        frontend = os.environ.get("PREFLIGHT_FRONTEND_URL", "http://localhost:3000").rstrip("/")
        resp = RedirectResponse(frontend)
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
        if not job or (job.user_id and user and job.user_id != user.user_id):
            raise HTTPException(status_code=404, detail="Scan job not found.")

        payload: dict = {"job": job.model_dump(mode="json"), "report": None}
        if job.status == "done" and job.report_dir:
            report_json = Path(job.report_dir) / "report.json"
            if report_json.is_file():
                payload["report"] = json.loads(report_json.read_text(encoding="utf-8"))
        return JSONResponse(payload)

    @app.post("/api/scans/{job_id}/ask", response_model=QAAnswer)
    def ask_scan_question(
        job_id: str,
        req: AskQuestionRequest,
        authorization: str | None = Header(default=None),
        session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> QAAnswer:
        user = _current_user(authorization, session_cookie)
        job, report = _load_completed_report(job_id, user)
        ctx_path = Path(job.report_dir) / "context_index.json"
        ctx_index = json.loads(ctx_path.read_text(encoding="utf-8")) if ctx_path.is_file() else {}

        resolved = build_chat_model(req.llm_provider, req.llm_model, api_key=req.llm_api_key)
        llm_label = f"{resolved[0].provider}:{resolved[0].model}" if resolved else ""
        chat_model = resolved[1] if resolved else None
        return answer_repo_question(
            req.question,
            report,
            ctx_index,
            chat_model=chat_model,
            llm_label=llm_label,
            requested_provider=req.llm_provider,
        )

    @app.post("/api/scans/{job_id}/findings/{finding_id}/explain", response_model=FindingExplanation)
    def explain_scan_finding(
        job_id: str,
        finding_id: str,
        req: ExplainFindingRequest,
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
        resolved = build_chat_model(req.llm_provider, req.llm_model, api_key=req.llm_api_key)
        llm_label = f"{resolved[0].provider}:{resolved[0].model}" if resolved else ""
        chat_model = resolved[1] if resolved else None
        return explain_finding(
            finding,
            report,
            ctx_index,
            chat_model=chat_model,
            llm_label=llm_label,
            requested_provider=req.llm_provider,
        )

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

    return app


app = create_app()
