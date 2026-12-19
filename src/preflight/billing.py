"""Plan billing & upgrade integration (Stripe / Razorpay checkout + HMAC-verified webhooks)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Literal

import httpx
from pydantic import BaseModel

from preflight.auth import PLAN_LIMITS, AuthStore, PlanName, UserAccount

BillingProvider = Literal["stripe", "razorpay", "sandbox"]


class CheckoutSessionResponse(BaseModel):
    provider: str
    mode: Literal["live", "sandbox"]
    checkout_url: str = ""
    upgraded_plan: PlanName | None = None
    message: str = ""


def resolve_billing_state() -> dict[str, bool | str]:
    """Return effective billing mode and enabled gateways.

    Sandbox instant upgrades are blocked in production and require explicit
    `PREFLIGHT_BILLING_MODE=sandbox` in non-production environments.
    """
    env = os.environ.get("PREFLIGHT_ENV", "").strip().lower()
    is_prod = env in {"prod", "production"}
    raw_mode = os.environ.get("PREFLIGHT_BILLING_MODE", "coming_soon").strip().lower() or "coming_soon"
    stripe_enabled = bool(
        os.environ.get("STRIPE_SECRET_KEY", "").strip()
        and os.environ.get("STRIPE_PRO_PRICE_ID", "").strip()
    )
    razorpay_enabled = bool(
        os.environ.get("RAZORPAY_KEY_ID", "").strip()
        and os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
    )
    if raw_mode == "disabled":
        effective_mode = "coming_soon"
        stripe_enabled = False
        razorpay_enabled = False
    elif raw_mode == "sandbox" and not is_prod:
        effective_mode = "sandbox"
    elif stripe_enabled or razorpay_enabled:
        effective_mode = "live"
    else:
        effective_mode = "coming_soon"
    return {
        "billing_mode": effective_mode,
        "stripe_enabled": stripe_enabled,
        "razorpay_enabled": razorpay_enabled,
    }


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
    state = resolve_billing_state()

    if provider == "stripe" and state["stripe_enabled"]:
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

    if provider == "razorpay" and state["razorpay_enabled"]:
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

    if state["billing_mode"] == "sandbox":
        auth_store.upgrade_user_plan(user.user_id, plan="pro", provider="sandbox")
        pro_limits = PLAN_LIMITS["pro"]
        return CheckoutSessionResponse(
            provider=provider,
            mode="sandbox",
            upgraded_plan="pro",
            message=f"Sandbox upgrade complete: Pro plan active ({pro_limits['scans_per_month']} scans/mo, {pro_limits['max_files']} files).",
        )

    raise RuntimeError("Pro plan upgrades are coming soon — payment gateway is not configured yet.")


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
        if user_id:
            auth_store.upgrade_user_plan(user_id, plan="pro", event_id=event_id, provider="razorpay")
            return {"status": "upgraded", "user_id": user_id}
    return {"status": "ignored", "event_type": event_type}
