"""Tests for GitHub OAuth scopes, httpOnly JWT cookies, Fernet encryption, plan tiers, ownership, and idempotent webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
from fastapi.testclient import TestClient

from preflight.api import create_app
from preflight.auth import PLAN_LIMITS, _get_jwt_secret, decode_session_jwt


def _poll_done(client: TestClient, job_id: str, headers: dict[str, str], timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scans/{job_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["job"]["status"] in {"done", "failed"}:
            return data
        time.sleep(0.05)
    raise AssertionError(f"Job {job_id} timed out")


def test_github_oauth_readonly_default_private_optin_jwt_and_fernet(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("GITHUB_CLIENT_ID", "cid_123")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "csec_456")
    monkeypatch.setenv("PREFLIGHT_ENCRYPTION_KEY", "test_fernet_env_secret_key")
    monkeypatch.setenv("PREFLIGHT_JWT_SECRET", "test_jwt_hmac_secret_key")
    monkeypatch.setenv("PREFLIGHT_FRONTEND_URL", "http://localhost:3000")

    def fake_transport(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return httpx.Response(200, json={"access_token": "gho_super_secret_token"})
        if request.url.path == "/user":
            return httpx.Response(200, json={"login": "alice_dev", "email": "alice@example.com"})
        return httpx.Response(404)

    real_client = httpx.Client
    monkeypatch.setattr(
        "preflight.api.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(fake_transport)),
    )

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        # 1. Default GitHub OAuth login requests read-only scopes (NO repo scope)
        ro_resp = client.get("/api/auth/github/login", follow_redirects=False)
        assert ro_resp.status_code == 307
        ro_qs = parse_qs(urlparse(ro_resp.headers["location"]).query)
        assert ro_qs["scope"] == ["read:user user:email"]

        cb_ro = client.get(
            f"/api/auth/github/callback?code=abc&state={ro_qs['state'][0]}",
            follow_redirects=False,
        )
        assert cb_ro.status_code == 307
        set_cookie = cb_ro.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie
        assert "preflight_session=" in set_cookie

        assert cb_ro.headers["location"].startswith("http://localhost:3000/auth/github#token=")
        jwt_token = cb_ro.headers["location"].split("#token=", 1)[1]
        assert len(jwt_token.split(".")) == 3
        claims = decode_session_jwt(jwt_token, _get_jwt_secret(data_dir))
        assert claims is not None and claims["plan"] == "free"

        me_ro = client.get("/api/auth/me", headers={"Authorization": f"Bearer {jwt_token}"}).json()
        assert me_ro["user"]["github_private_access"] is False
        assert me_ro["user"]["has_github_token"] is True

        # Verify GitHub token is Fernet-encrypted at rest in SQLite
        with sqlite3.connect(data_dir / "jobs.db") as conn:
            enc_val = conn.execute("SELECT github_token_enc FROM users WHERE github_login = 'alice_dev'").fetchone()[0]
        assert enc_val.startswith("gAAAAA")
        assert "gho_super_secret_token" not in enc_val

        # 2. Requesting private repo access explicitly upgrades OAuth scope to include `repo`
        rw_resp = client.get("/api/auth/github/login?private=true", follow_redirects=False)
        assert rw_resp.status_code == 307
        rw_qs = parse_qs(urlparse(rw_resp.headers["location"]).query)
        assert "repo" in rw_qs["scope"][0].split()

        cb_rw = client.get(
            f"/api/auth/github/callback?code=xyz&state={rw_qs['state'][0]}",
            follow_redirects=False,
        )
        assert cb_rw.headers["location"].startswith("http://localhost:3000/auth/github#token=")
        jwt_rw = cb_rw.headers["location"].split("#token=", 1)[1]
        me_rw = client.get("/api/auth/me", headers={"Authorization": f"Bearer {jwt_rw}"}).json()
        assert me_rw["user"]["github_private_access"] is True

        # Logout invalidates session cookie/JWT immediately
        assert client.post("/api/auth/logout", headers={"Authorization": f"Bearer {jwt_rw}"}).status_code == 200
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {jwt_rw}"}).json()["user"] is None


def test_plan_tier_limits_exports_ownership_and_idempotent_webhook(tmp_path: Path, monkeypatch: Any) -> None:
    rzp_secret = "rzp_wh_secret_solid_999"
    monkeypatch.setenv("PREFLIGHT_AUTH_REQUIRED", "true")
    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", rzp_secret)

    # Repo with 65 files to test free 50-file cap vs pro 500-file limit
    repo = tmp_path / "multi-file-app"
    repo.mkdir()
    for idx in range(65):
        (repo / f"mod_{idx:02d}.py").write_text(f"VAL_{idx} = {idx}\n", encoding="utf-8")
    (repo / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        # User A (free plan: 3 scans/mo, 50 files max, no MD/PDF export, history capped)
        reg_a = client.post("/api/auth/register", json={"email": "owner_a@example.com", "password": "password123"}).json()
        user_a = reg_a["user"]["user_id"]
        hdr_a = {"Authorization": f"Bearer {reg_a['token']}"}
        assert reg_a["user"]["plan"] == "free"
        assert PLAN_LIMITS["free"]["scans_per_month"] == 3
        assert PLAN_LIMITS["free"]["max_files"] == 50

        # Scan 1 (free) succeeds & caps files at 50
        s1 = client.post("/api/scans", headers=hdr_a, json={"target": str(repo), "llm_provider": "none", "run_external_tools": False})
        assert s1.status_code == 202
        j1 = s1.json()["job_id"]
        d1 = _poll_done(client, j1, hdr_a)
        assert d1["report"]["repo_map"]["total_files"] <= 50

        # Free user blocked with 402 + upgrade info on Markdown & PDF exports
        pdf_free = client.get(f"/api/scans/{j1}/files/REPORT.pdf", headers=hdr_a)
        md_free = client.get(f"/api/scans/{j1}/files/REPORT.md", headers=hdr_a)
        assert pdf_free.status_code == 402
        assert md_free.status_code == 402
        assert pdf_free.json()["upgrade_required"] is True
        assert pdf_free.json()["upgrade_url"] == "/account"

        # Scans 2 & 3 succeed; 4th scan blocked with 429 + upgrade info
        for _ in range(2):
            r = client.post("/api/scans", headers=hdr_a, json={"target": str(repo), "llm_provider": "none", "run_external_tools": False})
            assert r.status_code == 202
        over = client.post("/api/scans", headers=hdr_a, json={"target": str(repo), "llm_provider": "none", "run_external_tools": False})
        assert over.status_code == 429
        assert over.json()["upgrade_required"] is True
        assert over.json()["upgrade_url"] == "/account"

        # Free plan limits history list to 1 latest item
        assert len(client.get("/api/scans", headers=hdr_a).json()) == 1

        # Cross-user ownership enforcement across ALL scan & report endpoints (User B & anon)
        reg_b = client.post("/api/auth/register", json={"email": "other_b@example.com", "password": "password123"}).json()
        hdr_b = {"Authorization": f"Bearer {reg_b['token']}"}

        assert client.get(f"/api/scans/{j1}", headers=hdr_b).status_code == 404
        assert client.get(f"/api/scans/{j1}/files/REPORT.pdf", headers=hdr_b).status_code == 404
        assert client.delete(f"/api/scans/{j1}", headers=hdr_b).status_code == 404
        assert client.post(f"/api/scans/{j1}/ask", headers=hdr_b, json={"question": "Explain?"}).status_code == 404
        assert client.get(f"/api/scans/{j1}/diff/{j1}", headers=hdr_b).status_code == 404

        with TestClient(app) as anon:
            assert anon.get(f"/api/scans/{j1}").status_code == 401
            assert anon.get(f"/api/scans/{j1}/files/REPORT.pdf").status_code == 401
            assert anon.delete(f"/api/scans/{j1}").status_code == 401

        # Invalid Razorpay webhook signature fails, valid upgrades User A -> pro idempotently
        payload = json.dumps(
            {
                "id": "evt_pro_idem_01",
                "event": "payment_link.paid",
                "payload": {"payment_link": {"entity": {"id": "pl_pro_1", "notes": {"user_id": user_a}}}},
            }
        ).encode("utf-8")
        assert client.post("/api/billing/webhook/razorpay", content=payload, headers={"X-Razorpay-Signature": "wrong"}).status_code == 400

        sig = hmac.new(rzp_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        wh1 = client.post("/api/billing/webhook/razorpay", content=payload, headers={"X-Razorpay-Signature": sig})
        wh2 = client.post("/api/billing/webhook/razorpay", content=payload, headers={"X-Razorpay-Signature": sig})
        assert wh1.status_code == 200 and wh1.json()["status"] == "upgraded"
        assert wh2.status_code == 200  # idempotent replay

        # User A is now Pro: full history, PDF/MD downloads, and >50 files scanned!
        assert len(client.get("/api/scans", headers=hdr_a).json()) == 3
        assert client.get(f"/api/scans/{j1}/files/REPORT.pdf", headers=hdr_a).status_code == 200
        assert client.get(f"/api/scans/{j1}/files/REPORT.md", headers=hdr_a).status_code == 200

        s_pro = client.post("/api/scans", headers=hdr_a, json={"target": str(repo), "llm_provider": "none", "run_external_tools": False})
        assert s_pro.status_code == 202
        d_pro = _poll_done(client, s_pro.json()["job_id"], hdr_a)
        assert d_pro["report"]["repo_map"]["total_files"] > 50

        # User A can delete their own scan cleanly
        assert client.delete(f"/api/scans/{j1}", headers=hdr_a).status_code == 200
