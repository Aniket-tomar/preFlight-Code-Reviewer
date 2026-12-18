"""Tests for guest sessions (3-scan quota) and UPI scan credit packs."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from preflight.api import create_app
from preflight.auth import AuthStore
from preflight.billing import approve_upi_order


def test_multiple_guests_and_three_scan_quota(tmp_path: Path) -> None:
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    (repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        # Two sequential guests must not collide on UNIQUE email constraint
        g1 = client.post("/api/auth/guest")
        g2 = client.post("/api/auth/guest")
        assert g1.status_code == 200
        assert g2.status_code == 200
        assert g1.json()["user"]["user_id"] != g2.json()["user"]["user_id"]

        guest = g1.json()
        assert guest["user"]["plan"] == "guest"
        assert guest["user"]["is_guest"] is True
        assert guest["usage"]["scans_limit"] == 3
        headers = {"Authorization": f"Bearer {guest['token']}"}

        # /api/auth/me exposes guest quota + scan_packs metadata
        me = client.get("/api/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["usage"]["scans_limit"] == 3
        assert me.json()["upi_enabled"] is True
        assert len(me.json()["scan_packs"]) == 2

        # 3 scans succeed; 4th hits 429 quota limit
        for i in range(3):
            res = client.post(
                "/api/scans",
                headers=headers,
                json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
            )
            assert res.status_code == 202, f"Scan {i + 1} unexpected status: {res.text}"

        blocked = client.post(
            "/api/scans",
            headers=headers,
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        assert blocked.status_code == 429


def test_upi_packs_create_confirm_and_idempotency(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_BILLING_MODE", "sandbox")
    monkeypatch.setenv("PREFLIGHT_UPI_ID", "merchant@upi")
    monkeypatch.setenv("PREFLIGHT_UPI_PAYEE", "Preflight Test")

    repo = tmp_path / "topup-repo"
    repo.mkdir()
    (repo / "main.py").write_text("print('ok')\n", encoding="utf-8")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        packs_resp = client.get("/api/billing/packs")
        assert packs_resp.status_code == 200
        packs = {p["pack_id"]: p for p in packs_resp.json()["packs"]}
        assert packs["pack_10"]["amount_inr"] == 1000
        assert packs["pack_10"]["scans"] == 10
        assert packs["pack_50"]["amount_inr"] == 2000
        assert packs["pack_50"]["scans"] == 50

        # Unauthenticated create requires guest or login first
        unauth = client.post("/api/billing/upi/create", json={"pack_id": "pack_10"})
        assert unauth.status_code == 401

        guest = client.post("/api/auth/guest").json()
        headers = {"Authorization": f"Bearer {guest['token']}"}

        # Exhaust guest's 3 base scans first
        for _ in range(3):
            assert (
                client.post(
                    "/api/scans",
                    headers=headers,
                    json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
                ).status_code
                == 202
            )
        assert (
            client.post(
                "/api/scans",
                headers=headers,
                json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
            ).status_code
            == 429
        )

        # Purchase 1000 INR -> +10 scans pack
        order1 = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"})
        assert order1.status_code == 200
        o1 = order1.json()
        assert o1["amount_inr"] == 1000
        assert o1["scans_added"] == 10
        assert o1["upi_uri"].startswith("upi://pay?")
        assert "am=1000" in o1["upi_uri"]
        assert "merchant%40upi" in o1["upi_uri"]

        cf1 = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": o1["order_id"], "utr": "SANDBOX-111222"},
        )
        assert cf1.status_code == 200
        assert cf1.json()["scans_added"] == 10
        assert cf1.json()["usage"]["bonus_scans"] == 10
        assert cf1.json()["usage"]["scans_limit"] == 13

        # Re-confirming the same order must NOT double-credit scans
        cf1_dup = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": o1["order_id"], "utr": "SANDBOX-111222"},
        )
        assert cf1_dup.status_code == 200
        assert cf1_dup.json()["usage"]["bonus_scans"] == 10
        assert cf1_dup.json()["usage"]["scans_limit"] == 13

        # Guest can run a 4th scan now
        unblocked = client.post(
            "/api/scans",
            headers=headers,
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        assert unblocked.status_code == 202

        # Purchase 2000 INR -> +50 scans pack
        order2 = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_50"})
        assert order2.status_code == 200
        assert order2.json()["amount_inr"] == 2000
        assert order2.json()["scans_added"] == 50
        assert "am=2000" in order2.json()["upi_uri"]

        # Replaying the exact same UTR on a second order must be rejected
        replay = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order2.json()["order_id"], "utr": "SANDBOX-111222"},
        )
        assert replay.status_code == 400

        cf2 = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order2.json()["order_id"], "utr": "SANDBOX-333444"},
        )
        assert cf2.status_code == 200
        assert cf2.json()["usage"]["bonus_scans"] == 60
        assert cf2.json()["usage"]["scans_limit"] == 63


def test_upi_razorpay_pack_webhook_credits_scans(tmp_path: Path, monkeypatch: Any) -> None:
    rzp_secret = "rzp_pack_secret_789"
    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", rzp_secret)
    monkeypatch.setenv("PREFLIGHT_BILLING_MODE", "live")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        guest = client.post("/api/auth/guest").json()
        user_id = guest["user"]["user_id"]
        headers = {"Authorization": f"Bearer {guest['token']}"}

        # Live manual confirm rejects invalid/empty UTR
        order = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_50"}).json()
        bad_confirm = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order["order_id"], "utr": "123"},
        )
        assert bad_confirm.status_code == 400

        # Live mode must NOT blindly auto-credit free scans from an unverified client UTR string
        manual_utr = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order["order_id"], "utr": "432198765432"},
        )
        assert manual_utr.status_code == 200
        assert manual_utr.json()["status"] == "pending_review"
        assert manual_utr.json()["scans_added"] == 0
        assert manual_utr.json()["usage"]["bonus_scans"] == 0

        # Valid Razorpay payment_link.paid webhook with pack_id credits +50 scans
        payload = json.dumps(
            {
                "id": "evt_pack_50",
                "event": "payment_link.paid",
                "payload": {
                    "payment_link": {
                        "entity": {
                            "id": "pl_pack_50",
                            "notes": {"user_id": user_id, "pack_id": "pack_50"},
                        }
                    }
                },
            }
        ).encode("utf-8")
        sig = hmac.new(rzp_secret.encode(), payload, hashlib.sha256).hexdigest()
        wh = client.post(
            "/api/billing/webhook/razorpay",
            content=payload,
            headers={"X-Razorpay-Signature": sig},
        )
        assert wh.status_code == 200

        me = client.get("/api/auth/me", headers=headers).json()
        assert me["usage"]["bonus_scans"] == 50
        assert me["usage"]["scans_limit"] == 53


def test_upi_live_owner_approval_releases_credits(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_BILLING_MODE", "live")
    monkeypatch.setenv("PREFLIGHT_UPI_ID", "taniket156@ybl")

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        guest = client.post("/api/auth/guest").json()
        headers = {"Authorization": f"Bearer {guest['token']}"}

        order = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"}).json()
        assert order["upi_id"] == "taniket156@ybl"
        assert "taniket156%40ybl" in order["upi_uri"]

        review = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order["order_id"], "utr": "512345678901"},
        )
        assert review.status_code == 200
        assert review.json()["status"] == "pending_review"
        assert review.json()["usage"]["bonus_scans"] == 0

        # Owner verifies PhonePe receipt and approves order
        auth_store = AuthStore(data_dir / "jobs.db")
        approved = approve_upi_order(order["order_id"], auth_store)
        assert approved["status"] == "paid"
        assert approved["scans_added"] == 10

        me = client.get("/api/auth/me", headers=headers).json()
        assert me["usage"]["bonus_scans"] == 10
        assert me["usage"]["scans_limit"] == 13


def test_zero_fee_upi_webhook_expiry_and_admin_queue(tmp_path: Path, monkeypatch: Any) -> None:
    import sqlite3
    import time

    webhook_secret = "preflight_upi_wh_secret_abc"
    admin_key = "owner_secret_key_xyz"
    monkeypatch.setenv("PREFLIGHT_BILLING_MODE", "live")
    monkeypatch.setenv("PREFLIGHT_UPI_ID", "taniket156@ybl")
    monkeypatch.setenv("PREFLIGHT_UPI_WEBHOOK_SECRET", webhook_secret)
    monkeypatch.setenv("PREFLIGHT_ADMIN_KEY", admin_key)

    def _sign(body: bytes, ts: int | None = None) -> str:
        t = int(time.time()) if ts is None else ts
        msg = f"{t}.".encode("utf-8") + body
        sig = hmac.new(webhook_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return f"t={t},v1={sig}"

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        guest = client.post("/api/auth/guest").json()
        headers = {"Authorization": f"Bearer {guest['token']}"}

        # 1. Create order -> verify expires_at is set and non-numeric UTR is rejected in live mode
        order = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"}).json()
        assert order["expires_at"]
        assert (
            client.post(
                "/api/billing/upi/confirm",
                headers=headers,
                json={"order_id": order["order_id"], "utr": "ABCD12345678"},
            ).status_code
            == 400
        )

        # Submit valid 12-digit UTR -> enters pending_review
        cf = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order["order_id"], "utr": "612345678901"},
        )
        assert cf.status_code == 200
        assert cf.json()["status"] == "pending_review"

        # 2. Signed UPI webhook rejects invalid signature and underpayment (INR 1 for INR 1000 pack)
        bad_wh = client.post(
            "/api/billing/webhook/upi-notify",
            content=b'{"utr":"612345678901","amount_inr":1000}',
            headers={"X-Preflight-Signature": "t=1,v1=deadbeef"},
        )
        assert bad_wh.status_code == 401

        underpay_body = json.dumps({"utr": "612345678901", "amount_inr": 100}).encode("utf-8")
        underpay = client.post(
            "/api/billing/webhook/upi-notify",
            content=underpay_body,
            headers={"X-Preflight-Signature": _sign(underpay_body)},
        )
        assert underpay.status_code == 400

        # Valid signed webhook with exact amount credits +10 scans atomically
        ok_body = json.dumps({"utr": "612345678901", "amount_inr": 1000}).encode("utf-8")
        credited = client.post(
            "/api/billing/webhook/upi-notify",
            content=ok_body,
            headers={"X-Preflight-Signature": _sign(ok_body)},
        )
        assert credited.status_code == 200
        assert credited.json()["status"] == "credited"
        assert credited.json()["scans_added"] == 10

        # Order polling endpoint shows paid & updated balance, webhook replay is idempotent
        status_res = client.get(f"/api/billing/upi/orders/{order['order_id']}", headers=headers).json()
        assert status_res["status"] == "paid"
        assert status_res["usage"]["bonus_scans"] == 10

        replay = client.post(
            "/api/billing/webhook/upi-notify",
            content=ok_body,
            headers={"X-Preflight-Signature": _sign(ok_body)},
        )
        assert replay.status_code == 200
        assert replay.json()["status"] == "already_paid"

        # 3. Admin queue requires X-Admin-Key, allows reject & re-submit / approve
        assert client.get("/api/billing/upi/admin/orders", headers=headers).status_code == 403

        order2 = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"}).json()
        client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order2["order_id"], "utr": "712345678901"},
        )
        queue = client.get("/api/billing/upi/admin/orders", headers={"X-Admin-Key": admin_key}).json()
        assert any(o["order_id"] == order2["order_id"] for o in queue["orders"])

        rej = client.post(
            "/api/billing/upi/admin/reject",
            headers={"X-Admin-Key": admin_key},
            json={"order_id": order2["order_id"], "reason": "Wrong UTR"},
        )
        assert rej.status_code == 200
        assert rej.json()["status"] == "rejected"
        st2 = client.get(f"/api/billing/upi/orders/{order2['order_id']}", headers=headers).json()
        assert st2["status"] == "rejected"
        assert st2["reject_reason"] == "Wrong UTR"

        # 4. Expired order cannot be confirmed
        order3 = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"}).json()
        with sqlite3.connect(data_dir / "jobs.db") as conn:
            conn.execute(
                "UPDATE upi_orders SET expires_at = '2020-01-01T00:00:00+00:00' WHERE order_id = ?",
                (order3["order_id"],),
            )
            conn.commit()
        exp_status = client.get(f"/api/billing/upi/orders/{order3['order_id']}", headers=headers).json()
        assert exp_status["status"] == "expired"
        exp_confirm = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order3["order_id"], "utr": "812345678901"},
        )
        assert exp_confirm.status_code == 400


def test_email_approval_links_and_smtp_dispatch(tmp_path: Path, monkeypatch: Any) -> None:
    import smtplib

    from preflight.billing import build_email_action_urls, get_payment_signing_key, sign_email_action_token

    sent_messages: list[Any] = []

    class FakeSmtp:
        def __init__(self, host: str, port: int, timeout: int = 15) -> None:
            self.host = host
            self.port = port

        def __enter__(self) -> "FakeSmtp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def starttls(self) -> None:
            pass

        def login(self, user: str, pwd: str) -> None:
            pass

        def send_message(self, msg: Any) -> None:
            sent_messages.append(msg)

    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    monkeypatch.setenv("PREFLIGHT_BILLING_MODE", "live")
    monkeypatch.setenv("PREFLIGHT_OWNER_NOTIFY_EMAIL", "aniikett0712@gmail.com")
    monkeypatch.setenv("SMTP_USER", "aniikett0712@gmail.com")
    monkeypatch.setenv("SMTP_PASS", "app-pass-test")
    monkeypatch.setenv("PREFLIGHT_ADMIN_KEY", "email_signing_secret_123")

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        guest = client.post("/api/auth/guest").json()
        headers = {"Authorization": f"Bearer {guest['token']}"}

        order = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"}).json()
        cf = client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order["order_id"], "utr": "912345678901"},
        )
        assert cf.status_code == 200
        assert cf.json()["status"] == "pending_review"

        # Background task sent owner email with signed approve/reject links
        assert len(sent_messages) == 1
        msg = sent_messages[0]
        assert msg["To"] == "aniikett0712@gmail.com"
        assert "912345678901" in msg["Subject"]
        body_text = msg.get_body(preferencelist=("plain",)).get_content()
        assert "/api/billing/upi/email-action" in body_text

        # Tampered or expired link is rejected with 403
        bad = client.get(
            f"/api/billing/upi/email-action?order_id={order['order_id']}&action=approve&exp=9999999999&sig=bad"
        )
        assert bad.status_code == 403

        secret = get_payment_signing_key(data_dir)
        exp_past, sig_past = sign_email_action_token(order["order_id"], "approve", secret, exp_ts=1000)
        expired_res = client.get(
            f"/api/billing/upi/email-action?order_id={order['order_id']}&action=approve&exp={exp_past}&sig={sig_past}"
        )
        assert expired_res.status_code == 403

        # Clicking signed approve link credits +10 scans & is idempotent on double-click
        urls = build_email_action_urls(order["order_id"], "", secret)
        app_res = client.get(urls["approve_url"])
        assert app_res.status_code == 200
        assert "Payment Approved" in app_res.text

        me = client.get("/api/auth/me", headers=headers).json()
        assert me["usage"]["bonus_scans"] == 10

        app_res2 = client.get(urls["approve_url"])
        assert app_res2.status_code == 200
        assert client.get("/api/auth/me", headers=headers).json()["usage"]["bonus_scans"] == 10

        # Signed reject link rejects a second order cleanly
        order2 = client.post("/api/billing/upi/create", headers=headers, json={"pack_id": "pack_10"}).json()
        client.post(
            "/api/billing/upi/confirm",
            headers=headers,
            json={"order_id": order2["order_id"], "utr": "923456789012"},
        )
        urls2 = build_email_action_urls(order2["order_id"], "", secret)
        rej_res = client.get(urls2["reject_url"])
        assert rej_res.status_code == 200
        assert "Payment Rejected" in rej_res.text
        st2 = client.get(f"/api/billing/upi/orders/{order2['order_id']}", headers=headers).json()
        assert st2["status"] == "rejected"
