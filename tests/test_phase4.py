"""Tests for Phase 4: PDF report export, Redis worker queue, and Stripe/Razorpay billing."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections import deque
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from preflight.api import create_app
from preflight.billing import verify_razorpay_signature, verify_stripe_signature
from preflight.job_store import JobStore
from preflight.models import ScanConfig
from preflight.pdf_report import render_pdf_bytes
from preflight.pipeline import run_scan
from preflight.queue import QueuedJobPayload, RedisQueueDispatcher, run_worker_once


class _FakeRedis:
    """Minimal in-memory Redis list stub for queue dispatcher/worker tests."""

    def __init__(self) -> None:
        self.lists: dict[str, deque[str]] = {}

    def rpush(self, key: str, value: str) -> int:
        q = self.lists.setdefault(key, deque())
        q.append(value)
        return len(q)

    def blpop(self, key: str, timeout: int = 1) -> tuple[str, str] | None:
        q = self.lists.get(key)
        if not q:
            return None
        return key, q.popleft()


def test_pdf_report_generation_handles_unicode(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    report = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))
    # Ensure non-latin characters in summary/findings don't break PDF rendering
    report.quick_wins.append("Fix \u2014 check \u2192 verified \u2713")

    pdf_bytes = render_pdf_bytes(report)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000


def test_redis_queue_dispatcher_and_worker_roundtrip(tmp_path: Path) -> None:
    repo = tmp_path / "queued-app"
    repo.mkdir()
    (repo / "main.py").write_text("print('ok')\n", encoding="utf-8")

    db_path = tmp_path / "jobs.db"
    store = JobStore(db_path)
    report_dir = tmp_path / "queued-app-report"
    store.create_job("job-r1", "queued-app", str(repo), "local", str(report_dir))

    fake_redis = _FakeRedis()
    dispatcher = RedisQueueDispatcher(fake_redis)
    dispatcher.enqueue(
        QueuedJobPayload(
            job_id="job-r1",
            target=str(repo),
            llm_provider="none",
            run_external_tools=False,
            report_dir=str(report_dir),
        )
    )

    processed = run_worker_once(store, fake_redis, timeout_s=1)
    assert processed is True
    assert run_worker_once(store, fake_redis, timeout_s=1) is False

    job = store.get_job("job-r1")
    assert job is not None
    assert job.status == "done"
    assert (report_dir / "REPORT.pdf").is_file()
    assert (report_dir / "REPORT.pdf").read_bytes().startswith(b"%PDF-")


def test_stripe_and_razorpay_hmac_verification_and_upgrade(tmp_path: Path, monkeypatch: Any) -> None:
    stripe_secret = "whsec_test_secret_123"
    rzp_secret = "rzp_test_secret_456"
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", stripe_secret)
    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", rzp_secret)
    monkeypatch.setenv("PREFLIGHT_BILLING_MODE", "sandbox")

    # Unit checks for HMAC signature helpers
    raw = b'{"hello":"world"}'
    ts = int(time.time())
    stripe_sig = hmac.new(stripe_secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    assert verify_stripe_signature(raw, f"t={ts},v1={stripe_sig}", stripe_secret, now_ts=ts)
    assert not verify_stripe_signature(raw, f"t={ts},v1=deadbeef", stripe_secret, now_ts=ts)

    rzp_sig = hmac.new(rzp_secret.encode(), raw, hashlib.sha256).hexdigest()
    assert verify_razorpay_signature(raw, rzp_sig, rzp_secret)
    assert not verify_razorpay_signature(raw, "bad", rzp_secret)

    # Integration through FastAPI endpoints
    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        reg = client.post("/api/auth/register", json={"email": "pro@example.com", "password": "password123"})
        assert reg.status_code == 200
        user_id = reg.json()["user"]["user_id"]
        token = reg.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        assert reg.json()["user"]["plan"] == "free"

        # Invalid Stripe webhook rejected
        bad_wh = client.post("/api/billing/webhook/stripe", content=b"{}", headers={"Stripe-Signature": "t=1,v1=bad"})
        assert bad_wh.status_code == 400

        # Valid Stripe checkout.session.completed webhook upgrades user to pro
        evt_payload = json.dumps(
            {
                "id": "evt_123",
                "type": "checkout.session.completed",
                "data": {"object": {"client_reference_id": user_id}},
            }
        ).encode("utf-8")
        now_ts = int(time.time())
        sig_v1 = hmac.new(stripe_secret.encode(), f"{now_ts}.".encode() + evt_payload, hashlib.sha256).hexdigest()
        ok_wh = client.post(
            "/api/billing/webhook/stripe",
            content=evt_payload,
            headers={"Stripe-Signature": f"t={now_ts},v1={sig_v1}"},
        )
        assert ok_wh.status_code == 200
        assert ok_wh.json()["status"] == "upgraded"

        me = client.get("/api/auth/me", headers=headers).json()
        assert me["user"]["plan"] == "pro"
        assert me["usage"]["scans_limit"] == 200

        # Register a second user and test Razorpay webhook + sandbox checkout
        reg2 = client.post("/api/auth/register", json={"email": "rzp@example.com", "password": "password123"})
        u2 = reg2.json()["user"]["user_id"]
        rzp_payload = json.dumps(
            {
                "id": "evt_rzp_1",
                "event": "payment_link.paid",
                "payload": {"payment_link": {"entity": {"id": "pl_1", "notes": {"user_id": u2}}}},
            }
        ).encode("utf-8")
        rzp_hdr = hmac.new(rzp_secret.encode(), rzp_payload, hashlib.sha256).hexdigest()
        ok_rzp = client.post(
            "/api/billing/webhook/razorpay",
            content=rzp_payload,
            headers={"X-Razorpay-Signature": rzp_hdr},
        )
        assert ok_rzp.status_code == 200
        assert ok_rzp.json()["status"] == "upgraded"

        # Register a third user and test sandbox checkout endpoint directly
        reg3 = client.post("/api/auth/register", json={"email": "sb@example.com", "password": "password123"})
        h3 = {"Authorization": f"Bearer {reg3.json()['token']}"}
        chk = client.post("/api/billing/checkout", headers=h3, json={"provider": "sandbox"})
        assert chk.status_code == 200
        assert chk.json()["upgraded_plan"] == "pro"

        # Sandbox upgrades must be blocked in production even if PREFLIGHT_BILLING_MODE=sandbox
        monkeypatch.setenv("PREFLIGHT_ENV", "production")
        me_prod = client.get("/api/auth/me", headers=h3).json()
        assert me_prod["billing_mode"] == "coming_soon"

        reg4 = client.post("/api/auth/register", json={"email": "prod@example.com", "password": "password123"})
        h4 = {"Authorization": f"Bearer {reg4.json()['token']}"}
        blocked_prod = client.post("/api/billing/checkout", headers=h4, json={"provider": "sandbox"})
        assert blocked_prod.status_code == 400
        assert "coming soon" in blocked_prod.json()["detail"].lower()

        # Default unset mode without payment keys also reports coming_soon and blocks sandbox checkout
        monkeypatch.delenv("PREFLIGHT_ENV", raising=False)
        monkeypatch.delenv("PREFLIGHT_BILLING_MODE", raising=False)
        me_default = client.get("/api/auth/me", headers=h4).json()
        assert me_default["billing_mode"] == "coming_soon"
        assert client.post("/api/billing/checkout", headers=h4, json={"provider": "sandbox"}).status_code == 400


def test_api_pdf_download_endpoint(tmp_path: Path) -> None:
    repo = tmp_path / "pdf-proj"
    repo.mkdir()
    (repo / "main.py").write_text("DEBUG = True\n", encoding="utf-8")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        res = client.post(
            "/api/scans",
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        assert res.status_code == 202
        job_id = res.json()["job_id"]
        for _ in range(50):
            detail = client.get(f"/api/scans/{job_id}").json()
            if detail["job"]["status"] == "done":
                break
            time.sleep(0.1)
        pdf_resp = client.get(f"/api/scans/{job_id}/files/REPORT.pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"] == "application/pdf"
        assert pdf_resp.content.startswith(b"%PDF-")
