"""Plan billing & upgrade integration (Stripe / Razorpay checkout + HMAC-verified webhooks)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import uuid
from typing import Any, Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel

from preflight.auth import PLAN_LIMITS, AuthStore, PlanName, UserAccount

BillingProvider = Literal["stripe", "razorpay", "sandbox"]
PackId = Literal["pack_10", "pack_50"]

SCAN_PACKS: dict[str, dict[str, Any]] = {
    "pack_10": {
        "pack_id": "pack_10",
        "scans": 10,
        "amount_inr": 1000,
        "label": "10 extra scans",
        "note": "INR 100 per scan",
    },
    "pack_50": {
        "pack_id": "pack_50",
        "scans": 50,
        "amount_inr": 2000,
        "label": "50 extra scans",
        "note": "INR 40 per scan",
    },
}


class CheckoutSessionResponse(BaseModel):
    provider: str
    mode: Literal["live", "sandbox"]
    checkout_url: str = ""
    upgraded_plan: PlanName | None = None
    message: str = ""


class UpiOrderResponse(BaseModel):
    order_id: str
    pack_id: PackId
    label: str
    amount_inr: int
    scans_added: int
    upi_id: str
    payee_name: str
    upi_uri: str
    mode: Literal["live", "sandbox"]
    status: Literal["pending", "paid"]
    razorpay_url: str = ""
    message: str = ""


def verify_stripe_signature(
    payload: bytes,
    sig_header: str,
    secret: str,
    tolerance_s: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verify Stripe's `Stripe-Signature: t=...,v1=...` HMAC-SHA256 header."""
    if not sig_header or not secret:
        return False
    parts: dict[str, list[str]] = {}
    for item in sig_header.split(","):
        if "=" not in item:
            continue
        k, v = item.strip().split("=", 1)
        parts.setdefault(k, []).append(v)

    timestamps = parts.get("t", [])
    v1_sigs = parts.get("v1", [])
    if not timestamps or not v1_sigs:
        return False
    try:
        ts = int(timestamps[0])
    except ValueError:
        return False

    current_ts = int(time.time()) if now_ts is None else now_ts
    if abs(current_ts - ts) > tolerance_s:
        return False

    signed_payload = f"{ts}.".encode("utf-8") + payload
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in v1_sigs)


def verify_razorpay_signature(payload: bytes, sig_header: str, secret: str) -> bool:
    """Verify Razorpay's `X-Razorpay-Signature` HMAC-SHA256 hex digest."""
    if not sig_header or not secret:
        return False
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header.strip())


def create_checkout_session(
    user: UserAccount,
    provider: BillingProvider,
    frontend_url: str,
    auth_store: AuthStore,
    http_client: httpx.Client | None = None,
) -> CheckoutSessionResponse:
    if user.plan == "pro":
        return CheckoutSessionResponse(
            provider=provider,
            mode="sandbox",
            upgraded_plan="pro",
            message="Your account is already on the Pro plan.",
        )

    base = frontend_url.rstrip("/")

    if provider == "stripe":
        secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
        price_id = os.environ.get("STRIPE_PRO_PRICE_ID", "").strip()
        if secret_key and price_id:
            owns = http_client is None
            client = http_client or httpx.Client(timeout=10.0)
            try:
                resp = client.post(
                    "https://api.stripe.com/v1/checkout/sessions",
                    headers={"Authorization": f"Bearer {secret_key}"},
                    data={
                        "mode": "subscription",
                        "line_items[0][price]": price_id,
                        "line_items[0][quantity]": "1",
                        "client_reference_id": user.user_id,
                        "metadata[user_id]": user.user_id,
                        "success_url": f"{base}/?billing=success",
                        "cancel_url": f"{base}/?billing=cancelled",
                    },
                )
                resp.raise_for_status()
                url = resp.json().get("url", "")
                return CheckoutSessionResponse(
                    provider="stripe",
                    mode="live",
                    checkout_url=url,
                    message="Redirecting to Stripe Checkout.",
                )
            finally:
                if owns:
                    client.close()

    if provider == "razorpay":
        key_id = os.environ.get("RAZORPAY_KEY_ID", "").strip()
        key_secret = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
        amount_paise = int(os.environ.get("RAZORPAY_PRO_AMOUNT_PAISE", "99900"))
        if key_id and key_secret:
            owns = http_client is None
            client = http_client or httpx.Client(timeout=10.0)
            try:
                resp = client.post(
                    "https://api.razorpay.com/v1/payment_links",
                    auth=(key_id, key_secret),
                    json={
                        "amount": amount_paise,
                        "currency": "INR",
                        "description": "Preflight Pro Plan (Monthly)",
                        "customer": {"email": user.email or "dev@example.com"},
                        "notes": {"user_id": user.user_id, "plan": "pro"},
                        "callback_url": f"{base}/?billing=success",
                        "callback_method": "get",
                    },
                )
                resp.raise_for_status()
                url = resp.json().get("short_url", "")
                return CheckoutSessionResponse(
                    provider="razorpay",
                    mode="live",
                    checkout_url=url,
                    message="Redirecting to Razorpay Payment Link.",
                )
            finally:
                if owns:
                    client.close()

    billing_mode = os.environ.get("PREFLIGHT_BILLING_MODE", "sandbox").strip().lower()
    if provider == "sandbox" or billing_mode == "sandbox":
        auth_store.upgrade_user_plan(user.user_id, plan="pro", provider="sandbox")
        pro_limits = PLAN_LIMITS["pro"]
        return CheckoutSessionResponse(
            provider=provider,
            mode="sandbox",
            upgraded_plan="pro",
            message=f"Sandbox upgrade complete: Pro plan active ({pro_limits['scans_per_month']} scans/mo, {pro_limits['max_files']} files).",
        )

    raise RuntimeError(
        f"Billing provider `{provider}` is not configured. Set Stripe or Razorpay env keys, or enable PREFLIGHT_BILLING_MODE=sandbox."
    )


def process_stripe_webhook(
    payload: bytes,
    sig_header: str,
    auth_store: AuthStore,
) -> dict[str, str]:
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
    if not verify_stripe_signature(payload, sig_header, secret):
        raise PermissionError("Invalid Stripe webhook signature.")

    event = json.loads(payload.decode("utf-8"))
    event_id = str(event.get("id", ""))
    event_type = str(event.get("type", ""))
    obj = event.get("data", {}).get("object", {})
    if event_type in {"checkout.session.completed", "invoice.paid"}:
        user_id = str(
            obj.get("client_reference_id")
            or obj.get("metadata", {}).get("user_id", "")
        )
        if user_id:
            auth_store.upgrade_user_plan(user_id, plan="pro", event_id=event_id, provider="stripe")
            return {"status": "upgraded", "user_id": user_id}
    return {"status": "ignored", "event_type": event_type}


def process_razorpay_webhook(
    payload: bytes,
    sig_header: str,
    auth_store: AuthStore,
) -> dict[str, str]:
    secret = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip()
    if not verify_razorpay_signature(payload, sig_header, secret):
        raise PermissionError("Invalid Razorpay webhook signature.")

    event = json.loads(payload.decode("utf-8"))
    event_type = str(event.get("event", ""))
    pl_entity = event.get("payload", {}).get("payment_link", {}).get("entity", {})
    pay_entity = event.get("payload", {}).get("payment", {}).get("entity", {})
    notes = pl_entity.get("notes") or pay_entity.get("notes") or {}
    event_id = str(event.get("id") or pay_entity.get("id") or pl_entity.get("id") or "")

    if event_type in {"payment_link.paid", "payment.captured", "order.paid"}:
        user_id = str(notes.get("user_id", ""))
        pack_id = str(notes.get("pack_id", ""))
        order_id = str(notes.get("order_id", ""))
        if user_id and pack_id in SCAN_PACKS:
            scans = int(SCAN_PACKS[pack_id]["scans"])
            auth_store.add_scan_credits(
                user_id,
                scans,
                event_id=event_id or f"rzp:{order_id or user_id}",
                provider="razorpay-upi",
            )
            if order_id:
                auth_store.mark_upi_order_paid(order_id, utr=event_id or "razorpay")
            return {"status": "credited", "user_id": user_id, "scans_added": str(scans)}
        if user_id:
            auth_store.upgrade_user_plan(user_id, plan="pro", event_id=event_id, provider="razorpay")
            return {"status": "upgraded", "user_id": user_id}
    return {"status": "ignored", "event_type": event_type}


def create_upi_order(
    user: UserAccount,
    pack_id: PackId,
    auth_store: AuthStore,
    frontend_url: str = "",
    http_client: httpx.Client | None = None,
) -> UpiOrderResponse:
    """Create a pending UPI payment intent / QR order for 10 scans (INR 1000) or 50 scans (INR 2000)."""
    pack = SCAN_PACKS.get(pack_id)
    if not pack:
        raise ValueError(f"Unsupported pack: {pack_id}")

    amount_inr = int(pack["amount_inr"])
    scans_added = int(pack["scans"])
    order_id = f"upi-{uuid.uuid4().hex[:10]}"
    upi_id = os.environ.get("PREFLIGHT_UPI_ID", "preflight@upi").strip() or "preflight@upi"
    payee_name = os.environ.get("PREFLIGHT_UPI_PAYEE", "Preflight Audit").strip() or "Preflight Audit"

    tn = f"Preflight {scans_added} Scans"
    upi_uri = (
        f"upi://pay?pa={quote(upi_id)}&pn={quote(payee_name)}"
        f"&am={amount_inr}&cu=INR&tn={quote(tn)}&tr={quote(order_id)}"
    )

    razorpay_url = ""
    key_id = os.environ.get("RAZORPAY_KEY_ID", "").strip()
    key_secret = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
    billing_mode = os.environ.get("PREFLIGHT_BILLING_MODE", "sandbox").strip().lower()

    if key_id and key_secret:
        base = (frontend_url or "http://localhost:3000").rstrip("/")
        owns = http_client is None
        client = http_client or httpx.Client(timeout=10.0)
        try:
            resp = client.post(
                "https://api.razorpay.com/v1/payment_links",
                auth=(key_id, key_secret),
                json={
                    "amount": amount_inr * 100,
                    "currency": "INR",
                    "upi_link": True,
                    "description": f"Preflight — {pack['label']}",
                    "customer": {"email": user.email or "guest@preflight.local"},
                    "notes": {"user_id": user.user_id, "pack_id": pack_id, "order_id": order_id},
                    "callback_url": f"{base}/?billing=upi_success",
                    "callback_method": "get",
                },
            )
            resp.raise_for_status()
            razorpay_url = str(resp.json().get("short_url", ""))
        except httpx.HTTPError:
            razorpay_url = ""
        finally:
            if owns:
                client.close()

    auth_store.create_upi_order(
        order_id=order_id,
        user_id=user.user_id,
        pack_id=pack_id,
        amount_inr=amount_inr,
        scans_added=scans_added,
        upi_id=upi_id,
    )

    mode: Literal["live", "sandbox"] = "live" if (razorpay_url or billing_mode == "live") else "sandbox"
    return UpiOrderResponse(
        order_id=order_id,
        pack_id=pack_id,
        label=str(pack["label"]),
        amount_inr=amount_inr,
        scans_added=scans_added,
        upi_id=upi_id,
        payee_name=payee_name,
        upi_uri=upi_uri,
        mode=mode,
        status="pending",
        razorpay_url=razorpay_url,
        message=(
            f"Scan QR or pay INR {amount_inr:,} via UPI to {upi_id}, then enter your UTR to unlock +{scans_added} scans."
        ),
    )


def confirm_upi_payment(
    user: UserAccount,
    order_id: str,
    utr: str,
    auth_store: AuthStore,
) -> dict[str, Any]:
    """Verify UTR format and either confirm in sandbox or hold live manual UTRs for verification."""
    order = auth_store.get_upi_order(order_id)
    if not order or order["user_id"] != user.user_id:
        raise ValueError("UPI order not found.")

    scans_added = int(order["scans_added"])
    if order["status"] == "paid":
        current_user = auth_store.get_user_by_id(user.user_id) or user
        return {
            "status": "paid",
            "order_id": order_id,
            "utr": order["utr"],
            "scans_added": scans_added,
            "user": current_user,
            "usage": auth_store.get_usage(current_user),
        }

    clean_utr = utr.strip()
    billing_mode = os.environ.get("PREFLIGHT_BILLING_MODE", "sandbox").strip().lower()
    if billing_mode == "live":
        if not re.match(r"^[A-Za-z0-9]{10,24}$", clean_utr):
            raise ValueError("Enter a valid 10–24 character UPI UTR / transaction reference.")
    else:
        if len(clean_utr) < 4:
            raise ValueError("Enter a UTR reference (at least 4 characters, or click sandbox confirm).")

    existing_utr = auth_store.get_upi_order_by_utr(clean_utr)
    if existing_utr and existing_utr["order_id"] != order_id:
        raise ValueError("This UPI transaction reference (UTR) has already been submitted for another order.")

    if billing_mode == "live":
        # Direct P2P UPI VPAs cannot cryptographically prove bank settlement from a client-supplied UTR.
        # Record UTR for verification instead of unlocking scans blindly before Razorpay/bank confirmation.
        auth_store.mark_upi_order_review(order_id, clean_utr)
        current_user = auth_store.get_user_by_id(user.user_id) or user
        return {
            "status": "pending_review",
            "order_id": order_id,
            "utr": clean_utr,
            "scans_added": 0,
            "message": "UTR recorded for verification. Credits unlock after Razorpay webhook or owner bank confirmation.",
            "user": current_user,
            "usage": auth_store.get_usage(current_user),
        }

    auth_store.mark_upi_order_paid(order_id, clean_utr)
    updated_user = auth_store.add_scan_credits(
        user.user_id,
        scans_added,
        event_id=f"upi:{order_id}",
        provider="upi",
    )
    return {
        "status": "paid",
        "order_id": order_id,
        "utr": clean_utr,
        "scans_added": scans_added,
        "user": updated_user,
        "usage": auth_store.get_usage(updated_user),
    }


def approve_upi_order(order_id: str, auth_store: AuthStore) -> dict[str, Any]:
    """Owner/admin helper to release scan credits after verifying a live UPI UTR in your bank app."""
    order = auth_store.get_upi_order(order_id)
    if not order:
        raise ValueError(f"UPI order not found: {order_id}")
    if order["status"] == "paid":
        return {"status": "paid", "order_id": order_id, "scans_added": int(order["scans_added"])}

    utr = str(order.get("utr") or "owner-verified")
    scans_added = int(order["scans_added"])
    auth_store.mark_upi_order_paid(order_id, utr)
    updated_user = auth_store.add_scan_credits(
        str(order["user_id"]),
        scans_added,
        event_id=f"upi:{order_id}",
        provider="upi-manual",
    )
    return {
        "status": "paid",
        "order_id": order_id,
        "user_id": updated_user.user_id,
        "scans_added": scans_added,
        "bonus_scans": updated_user.bonus_scans,
    }
