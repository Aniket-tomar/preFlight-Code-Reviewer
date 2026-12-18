"""Tests for worker isolation, global timeouts + child kill, retention, observability, and app security hardening."""

from __future__ import annotations

import io
import json
import logging
import os
import socket
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from preflight.api import create_app
from preflight.auth import AuthStore
from preflight.hardening import validate_public_http_url
from preflight.ingest import IngestError, ingest_target
from preflight.job_store import JobStore
from preflight.observability import (
    METRICS,
    JsonLogFormatter,
    capture_exception,
    clear_sentry_hooks,
    redact_sensitive_text,
    register_sentry_hook,
)
from preflight.queue import (
    QueuedJobPayload,
    RedisQueueDispatcher,
    execute_scan_payload,
    run_worker_loop,
    run_worker_once,
)
from preflight.retention import purge_expired_reports
from preflight.sandbox import (
    SandboxNetworkError,
    SandboxNetworkPolicy,
    SandboxScanRequest,
    ScanTimeoutError,
    build_sandbox_env,
    enforce_fs_write_boundary,
    run_scan_isolated,
    run_subprocess_with_group_kill,
)


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return str(pid) in proc.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_sandbox_env_strips_app_secrets(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret:pw@db/prod")
    monkeypatch.setenv("PREFLIGHT_JWT_SECRET", "super-jwt-secret")
    monkeypatch.setenv("PREFLIGHT_ENCRYPTION_KEY", "super-fernet-secret")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_stripe_secret")
    monkeypatch.setenv("PREFLIGHT_ADMIN_KEY", "admin-secret-key")
    monkeypatch.setenv("SENTRY_DSN", "https://abc@sentry.io/1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-1234567890")

    env = build_sandbox_env(tmp_path, llm_provider="openai", has_explicit_llm_key=False)
    for forbidden in (
        "DATABASE_URL",
        "PREFLIGHT_JWT_SECRET",
        "PREFLIGHT_ENCRYPTION_KEY",
        "STRIPE_SECRET_KEY",
        "PREFLIGHT_ADMIN_KEY",
        "SENTRY_DSN",
    ):
        assert forbidden not in env
    assert env["TMPDIR"] == str(tmp_path.resolve())
    assert env["HOME"] == str(tmp_path.resolve())
    assert env["OPENAI_API_KEY"] == "sk-openai-1234567890"

    env_none = build_sandbox_env(tmp_path, llm_provider="none", has_explicit_llm_key=False)
    assert "OPENAI_API_KEY" not in env_none


def test_sandbox_network_and_fs_write_boundaries(tmp_path: Path) -> None:
    policy = SandboxNetworkPolicy({"api.openai.com"})
    policy.install()
    try:
        with pytest.raises(SandboxNetworkError):
            socket.create_connection(("example.com", 80), timeout=1)
    finally:
        policy.uninstall()

    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    blocked_file = tmp_path / "outside.txt"
    ok_file = allowed_dir / "inside.txt"

    with enforce_fs_write_boundary([allowed_dir]):
        ok_file.write_text("ok", encoding="utf-8")
        with pytest.raises(PermissionError, match="Read-only sandbox"):
            blocked_file.write_text("nope", encoding="utf-8")

    assert ok_file.read_text(encoding="utf-8") == "ok"
    assert not blocked_file.exists()


def test_timeout_kills_child_and_grandchild_processes(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import pathlib, subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        run_subprocess_with_group_kill([sys.executable, "-c", script], timeout=0.6)

    # Give OS a brief moment to reap killed processes
    time.sleep(0.2)
    assert pid_file.is_file()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert not _is_pid_alive(grandchild_pid)


def test_global_scan_timeout_marks_job_failed_cleans_upload_and_fires_sentry(
    tmp_path: Path, monkeypatch: Any
) -> None:
    METRICS.reset()
    clear_sentry_hooks()
    captured_errors: list[tuple[str, dict[str, Any]]] = []
    register_sentry_hook(lambda exc, ctx: captured_errors.append((str(exc), ctx)))

    repo = tmp_path / "slow-repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    upload_dir = tmp_path / "uploads" / "job-timeout"
    upload_dir.mkdir(parents=True)
    (upload_dir / "temp.py").write_text("x = 1\n", encoding="utf-8")

    store = JobStore(tmp_path / "jobs.db")
    report_dir = tmp_path / "reports" / "slow-report"
    store.create_job("job-timeout", "slow-repo", str(repo), "local", str(report_dir))

    def fake_timeout(*_args: Any, **_kwargs: Any) -> Any:
        raise ScanTimeoutError("Scan timed out after 1s")

    monkeypatch.setattr("preflight.queue.run_scan_isolated", fake_timeout)

    try:
        execute_scan_payload(
            store,
            QueuedJobPayload(
                job_id="job-timeout",
                target=str(repo),
                llm_provider="none",
                run_external_tools=False,
                report_dir=str(report_dir),
                cleanup_upload=str(upload_dir),
                timeout_seconds=1.0,
            ),
        )
    finally:
        clear_sentry_hooks()

    job = store.get_job("job-timeout")
    assert job is not None
    assert job.status == "failed"
    assert "timed out" in job.error.lower()
    assert not upload_dir.exists()
    assert METRICS.scans_failed_total >= 1
    assert METRICS.scans_timed_out_total >= 1
    assert any("timed out" in msg.lower() for msg, _ in captured_errors)


def test_isolated_subprocess_scan_completes_and_excludes_raw_source_from_context_index(tmp_path: Path) -> None:
    repo = tmp_path / "isolated-app"
    repo.mkdir()
    secret_marker = "UNIQUE_FULL_SOURCE_BODY_LINE_NOT_A_FINDING"
    (repo / "service.py").write_text(f"DEBUG = True\n# {secret_marker}\n", encoding="utf-8")

    report_dir = tmp_path / "reports" / "isolated-app-report"
    res = run_scan_isolated(
        SandboxScanRequest(
            job_id="job-iso1",
            target=str(repo),
            llm_provider="none",
            run_external_tools=False,
            report_dir=str(report_dir),
        ),
        timeout_seconds=20.0,
        mode="subprocess",
    )
    assert res.overall_score < 100
    assert (report_dir / "report.json").is_file()
    assert (report_dir / "REPORT.md").is_file()
    ctx_file = report_dir / "context_index.json"
    assert ctx_file.is_file()
    ctx = json.loads(ctx_file.read_text(encoding="utf-8"))
    assert "service.py" in ctx
    assert "excerpt" not in ctx["service.py"]
    assert "snippet" in ctx["service.py"]


def test_retention_job_purges_old_reports_orphans_and_sessions(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    reports_root = data_dir / "reports"
    uploads_root = data_dir / "uploads"
    reports_root.mkdir(parents=True)
    uploads_root.mkdir(parents=True)

    store = JobStore(data_dir / "jobs.db")
    auth_store = AuthStore(data_dir / "jobs.db")

    old_dir = reports_root / "old-app-report"
    old_dir.mkdir()
    (old_dir / "report.json").write_text("{}", encoding="utf-8")

    new_dir = reports_root / "new-app-report"
    new_dir.mkdir()
    (new_dir / "report.json").write_text("{}", encoding="utf-8")

    store.create_job("job-old", "old-app", "https://github.com/a/b", "github", str(old_dir))
    store.mark_done("job-old", 80, "READY", str(old_dir))
    with store._connect() as conn:
        old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
        conn.execute("UPDATE scan_jobs SET created_at = ? WHERE job_id = ?", (old_ts, "job-old"))
        conn.commit()

    store.create_job("job-new", "new-app", "https://github.com/a/c", "github", str(new_dir))
    store.mark_done("job-new", 90, "READY", str(new_dir))

    # Stale orphan upload directory
    stale_upload = uploads_root / "job-crashed"
    stale_upload.mkdir()
    (stale_upload / "leak.py").write_text("secret", encoding="utf-8")
    stale_mtime = time.time() - 7200
    os.utime(stale_upload, (stale_mtime, stale_mtime))

    # Expired session row
    user = auth_store.create_guest_user()
    auth_store.create_session(user.user_id, ttl_days=1)
    with auth_store._connect() as conn:
        expired_iso = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        conn.execute("UPDATE sessions SET expires_at = ?", (expired_iso,))
        conn.commit()

    res = purge_expired_reports(data_dir, retention_days=30)
    assert res.jobs_deleted == 1
    assert res.report_dirs_deleted >= 1
    assert res.orphan_uploads_deleted == 1
    assert res.expired_sessions_deleted >= 1
    assert not old_dir.exists()
    assert not stale_upload.exists()
    assert new_dir.exists()
    assert store.get_job("job-old") is None
    assert store.get_job("job-new") is not None


def test_structured_logging_redacts_secrets_and_health_metrics_endpoints(tmp_path: Path) -> None:
    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="preflight.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Calling API with Bearer sk-live-secret1234567890 and gho_abcdefghijklmno",
        args=(),
        exc_info=None,
    )
    record.job_id = "job-123"
    formatted = json.loads(formatter.format(record))
    assert formatted["job_id"] == "job-123"
    assert "sk-live-secret1234567890" not in formatted["message"]
    assert "gho_abcdefghijklmno" not in formatted["message"]
    assert "***REDACTED***" in formatted["message"]

    METRICS.reset()
    METRICS.record_scan_completed(1.25, tokens_used=350)
    METRICS.record_scan_failed(0.5, timed_out=True)

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        h_body = h.json()
        assert h_body["status"] == "ok"
        assert h_body["db_ok"] is True
        assert "isolation_mode" in h_body
        assert "scan_timeout_seconds" in h_body

        m_json = client.get("/metrics")
        assert m_json.status_code == 200
        m_body = m_json.json()
        assert m_body["scans_completed_total"] >= 1
        assert m_body["scans_failed_total"] >= 1
        assert m_body["scans_timed_out_total"] >= 1
        assert m_body["tokens_used_total"] >= 350

        m_prom = client.get("/metrics?format=prometheus")
        assert m_prom.status_code == 200
        assert "preflight_scans_completed_total" in m_prom.text
        assert "preflight_tokens_used_total" in m_prom.text


def test_app_security_cors_cookies_ssrf_local_target_and_zip_bomb(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_ENV", "production")
    monkeypatch.setenv("PREFLIGHT_FRONTEND_URL", "https://app.preflight.example")
    monkeypatch.delenv("PREFLIGHT_CORS_ORIGINS", raising=False)
    monkeypatch.delenv("PREFLIGHT_ALLOW_LOCAL_TARGETS", raising=False)

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        # 1. CORS locked to frontend origin only
        ok_cors = client.options(
            "/api/scans",
            headers={"Origin": "https://app.preflight.example", "Access-Control-Request-Method": "POST"},
        )
        assert ok_cors.headers.get("access-control-allow-origin") == "https://app.preflight.example"

        bad_cors = client.options(
            "/api/scans",
            headers={"Origin": "https://evil.attacker.example", "Access-Control-Request-Method": "POST"},
        )
        assert "access-control-allow-origin" not in bad_cors.headers

        # 2. Secure cookie set in production
        guest_resp = client.post("/api/auth/guest")
        assert guest_resp.status_code == 200
        cookie_hdr = guest_resp.headers.get("set-cookie", "").lower()
        assert "httponly" in cookie_hdr
        assert "secure" in cookie_hdr

        # 3. Local filesystem scan target blocked in production
        local_dir = tmp_path / "local-secret"
        local_dir.mkdir()
        blocked_local = client.post("/api/scans", json={"target": str(local_dir), "llm_provider": "none"})
        assert blocked_local.status_code == 400
        assert "disabled" in blocked_local.json()["detail"].lower()

        # 4. SSRF protection on live_url and monitor webhook_url
        ssrf_scan = client.post(
            "/api/scans",
            json={"target": "http://169.254.169.254/latest/meta-data/", "llm_provider": "none"},
        )
        assert ssrf_scan.status_code == 400

        ssrf_mon = client.post(
            "/api/monitors",
            json={
                "target": "https://github.com/octocat/hello-world",
                "webhook_url": "http://10.0.0.5/internal-hook",
            },
        )
        assert ssrf_mon.status_code == 400

        # 5. Reject non-ZIP magic bytes on upload
        fake_zip = client.post(
            "/api/scans/upload",
            files={"file": ("evil.zip", b"#!/bin/sh\nrm -rf /\n", "application/zip")},
        )
        assert fake_zip.status_code == 400

        # 6. Reject traversal in job_id
        bad_id = client.get("/api/scans/..%2F..%2Fetc")
        assert bad_id.status_code in {400, 404}

    # 7. SSRF helper check
    with pytest.raises(ValueError):
        validate_public_http_url("http://metadata.google.internal/computeMetadata/v1/")

    # 8. Zip bomb compression ratio check during streaming extraction
    bomb_zip = tmp_path / "bomb.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"A" * 2_000_000)
    bomb_zip.write_bytes(buf.getvalue())
    with pytest.raises(IngestError, match="zip bomb"):
        with ingest_target(str(bomb_zip)):
            pass


def test_capture_exception_invokes_hook_with_redacted_context() -> None:
    clear_sentry_hooks()
    seen: list[dict[str, Any]] = []
    register_sentry_hook(lambda exc, ctx: seen.append({"msg": str(exc), "ctx": ctx}))
    try:
        capture_exception(RuntimeError("boom"), {"api_key": "sk-1234567890abcdef", "job_id": "job-9"})
        assert len(seen) == 1
        assert seen[0]["ctx"]["api_key"] == "***REDACTED***"
        assert seen[0]["ctx"]["job_id"] == "job-9"
    finally:
        clear_sentry_hooks()


def test_redis_upload_staging_and_db_artifact_fallback(tmp_path: Path) -> None:
    import shutil
    from collections import deque

    class _FakeRedisFull:
        def __init__(self) -> None:
            self.lists: dict[str, deque[str]] = {}
            self.kv: dict[str, str] = {}

        def rpush(self, key: str, value: str) -> int:
            q = self.lists.setdefault(key, deque())
            q.append(value)
            return len(q)

        def blpop(self, key: str, timeout: int = 1) -> tuple[str, str] | None:
            q = self.lists.get(key)
            return (key, q.popleft()) if q else None

        def setex(self, key: str, _ttl: int, value: str) -> None:
            self.kv[key] = value

        def get(self, key: str) -> str | None:
            return self.kv.get(key)

        def delete(self, key: str) -> None:
            self.kv.pop(key, None)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("proj/app.py", "DEBUG = True\n")

    data_dir = tmp_path / "data"
    store = JobStore(data_dir / "jobs.db")
    report_dir = data_dir / "reports" / "proj-report"
    store.create_job("job-sep1", "proj", "proj.zip", "zip", str(report_dir))

    fake_redis = _FakeRedisFull()
    dispatcher = RedisQueueDispatcher(fake_redis)
    upload_key = "preflight:upload:job-sep1"
    dispatcher.store_upload(upload_key, buf.getvalue())
    assert upload_key in fake_redis.kv

    dispatcher.enqueue(
        QueuedJobPayload(
            job_id="job-sep1",
            target="/nonexistent/api-container/proj.zip",
            llm_provider="none",
            run_external_tools=False,
            report_dir=str(report_dir),
            upload_key=upload_key,
        )
    )

    assert run_worker_once(store, fake_redis, timeout_s=1) is True
    assert upload_key not in fake_redis.kv  # Deleted immediately upon pickup

    # Remove local report_dir to simulate separate API container without shared disk
    shutil.rmtree(report_dir)
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        detail = client.get("/api/scans/job-sep1")
        assert detail.status_code == 200
        assert detail.json()["report"]["overall_score"] < 100

        pdf = client.get("/api/scans/job-sep1/files/REPORT.pdf")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF-")


def test_redact_url_credentials() -> None:
    masked = redact_sensitive_text("redis://default:topsecret123@redis.railway.internal:6379/0")
    assert "topsecret123" not in masked
    assert masked == "redis://default:***REDACTED***@redis.railway.internal:6379/0"


def test_worker_loop_recovers_from_transient_redis_timeout(tmp_path: Path) -> None:
    class _FlakyPool:
        def __init__(self) -> None:
            self.disconnect_calls = 0

        def disconnect(self) -> None:
            self.disconnect_calls += 1

    class _FlakyRedis:
        def __init__(self) -> None:
            self.connection_pool = _FlakyPool()
            self.calls = 0

        def blpop(self, key: str, timeout: int = 1):  # noqa: ARG002
            self.calls += 1
            if self.calls == 1:
                raise TimeoutError("Timeout reading from redis.railway.internal:6379")
            return None

    fake = _FlakyRedis()
    run_worker_loop(
        data_dir=tmp_path,
        redis_url="redis://default:secretpass@redis.railway.internal:6379",
        poll_timeout_s=1,
        retry_delay_s=0.0,
        max_iterations=2,
        redis_client=fake,
    )
    assert fake.calls == 2
    assert fake.connection_pool.disconnect_calls == 1

