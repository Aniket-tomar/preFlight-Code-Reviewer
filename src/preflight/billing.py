"""Plan billing & upgrade integration (Stripe / Razorpay checkout + HMAC-verified webhooks)."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import smtplib
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel

from preflight.auth import PLAN_LIMITS, AuthStore, PlanName, UserAccount

BillingProvider = Literal["stripe", "razorpay", "sandbox"]
PackId = Literal["pack_10", "pack_50"]
UPI_ORDER_TTL_SECONDS = 900
NPCI_UTR_RE = re.compile(r"^\d{12}$")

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
    status: Literal["pending", "paid", "pending_review", "rejected", "expired"]
    expires_at: str = ""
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
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=UPI_ORDER_TTL_SECONDS)).isoformat()
    upi_id = os.environ.get("PREFLIGHT_UPI_ID", "preflight@upi").strip() or "preflight@upi"
    payee_name = os.environ.get("PREFLIGHT_UPI_PAYEE", "Preflight Audit").strip() or "Preflight Audit"

    tn = f"PF {order_id}"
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
        expires_at=expires_at,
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
        expires_at=expires_at,
        razorpay_url=razorpay_url,
        message=(
            f"Pay INR {amount_inr:,} via UPI to {upi_id} (0% gateway fee), then enter your 12-digit UTR to unlock +{scans_added} scans."
        ),
    )


def _is_order_expired(order: dict[str, Any], now_dt: datetime | None = None) -> bool:
    raw = str(order.get("expires_at") or "").strip()
    if not raw:
        return False
    try:
        exp = datetime.fromisoformat(raw)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    now = now_dt or datetime.now(timezone.utc)
    return now > exp


def get_upi_order_status(
    user: UserAccount,
    order_id: str,
    auth_store: AuthStore,
) -> dict[str, Any]:
    """Return owner-scoped live status for a UPI order (used by UI polling)."""
    order = auth_store.get_upi_order(order_id)
    if not order or order["user_id"] != user.user_id:
        raise LookupError("UPI order not found.")
    status = str(order.get("status") or "pending")
    if status == "pending" and _is_order_expired(order):
        status = "expired"
    current_user = auth_store.get_user_by_id(user.user_id) or user
    return {
        "order_id": order_id,
        "pack_id": order["pack_id"],
        "amount_inr": int(order["amount_inr"]),
        "scans_added": int(order["scans_added"]) if status == "paid" else 0,
        "expected_scans": int(order["scans_added"]),
        "status": status,
        "utr": str(order.get("utr") or ""),
        "expires_at": str(order.get("expires_at") or ""),
        "reject_reason": str(order.get("reject_reason") or ""),
        "user": current_user,
        "usage": auth_store.get_usage(current_user),
    }


def confirm_upi_payment(
    user: UserAccount,
    order_id: str,
    utr: str,
    auth_store: AuthStore,
) -> dict[str, Any]:
    """Verify UTR format & expiry and either confirm in sandbox or queue live UTRs for verification."""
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

    if order["status"] == "pending" and _is_order_expired(order):
        raise ValueError("This UPI payment QR expired (15 min limit). Please generate a new payment order.")

    clean_utr = utr.strip()
    billing_mode = os.environ.get("PREFLIGHT_BILLING_MODE", "sandbox").strip().lower()
    if billing_mode == "live":
        if not NPCI_UTR_RE.match(clean_utr):
            raise ValueError("Enter a valid 12-digit numeric UPI UTR / RRN (e.g. 412345678901).")
    else:
        if len(clean_utr) < 4:
            raise ValueError("Enter a UTR reference (at least 4 characters, or click sandbox confirm).")

    existing_utr = auth_store.get_upi_order_by_utr(clean_utr)
    if existing_utr and existing_utr["order_id"] != order_id:
        raise ValueError("This UPI transaction reference (UTR) has already been submitted for another order.")

    if billing_mode == "live":
        # Direct P2P UPI VPAs cannot cryptographically prove bank settlement from a client-supplied UTR.
        # Record UTR for verification instead of unlocking scans blindly before bank/webhook confirmation.
        auth_store.mark_upi_order_review(order_id, clean_utr)
        current_user = auth_store.get_user_by_id(user.user_id) or user
        return {
            "status": "pending_review",
            "order_id": order_id,
            "utr": clean_utr,
            "scans_added": 0,
            "message": "12-digit UTR recorded. Waiting for instant bank webhook or owner verification...",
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


def reject_upi_order(order_id: str, reason: str, auth_store: AuthStore) -> dict[str, Any]:
    """Reject a pending/pending_review UPI order when UTR or amount does not match bank statement."""
    order = auth_store.get_upi_order(order_id)
    if not order:
        raise ValueError(f"UPI order not found: {order_id}")
    if order["status"] == "paid":
        raise ValueError("Cannot reject an already-paid UPI order.")
    clean_reason = reason.strip() or "UTR could not be matched to a settled UPI credit."
    auth_store.mark_upi_order_rejected(order_id, clean_reason)
    return {"status": "rejected", "order_id": order_id, "reject_reason": clean_reason}


def verify_upi_webhook_signature(
    payload: bytes,
    sig_header: str,
    secret: str,
    tolerance_s: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verify `X-Preflight-Signature: t=<unix_ts>,v1=<hex_hmac_sha256>` for ₹0 SMS/bank webhooks."""
    return verify_stripe_signature(payload, sig_header, secret, tolerance_s=tolerance_s, now_ts=now_ts)


def process_upi_notify_webhook(
    payload: bytes,
    sig_header: str,
    auth_store: AuthStore,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Process an HMAC-signed zero-fee UPI settlement webhook (e.g. bank SMS/email forwarder)."""
    secret = os.environ.get("PREFLIGHT_UPI_WEBHOOK_SECRET", "").strip()
    if not verify_upi_webhook_signature(payload, sig_header, secret, now_ts=now_ts):
        raise PermissionError("Invalid or expired UPI settlement webhook signature.")

    data = json.loads(payload.decode("utf-8"))
    utr = str(data.get("utr") or "").strip()
    order_id = str(data.get("order_id") or "").strip()
    raw_amount = data.get("amount_inr", 0)
    try:
        amount_inr = float(raw_amount)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid amount_inr in UPI settlement payload.") from exc

    order = auth_store.get_upi_order(order_id) if order_id else None
    if order is None and utr:
        order = auth_store.get_upi_order_by_utr(utr)
    if order is None:
        return {"status": "ignored", "reason": "no_matching_order"}

    matched_order_id = str(order["order_id"])
    expected_amount = int(order["amount_inr"])
    if amount_inr < expected_amount:
        raise ValueError(
            f"Underpayment rejected for {matched_order_id}: received INR {amount_inr:g}, expected INR {expected_amount}."
        )

    if utr:
        dup = auth_store.get_upi_order_by_utr(utr)
        if dup and dup["order_id"] != matched_order_id:
            raise ValueError("UTR already claimed by another order.")

    if order["status"] == "paid":
        return {
            "status": "already_paid",
            "order_id": matched_order_id,
            "scans_added": int(order["scans_added"]),
        }

    final_utr = utr or str(order.get("utr") or "webhook-verified")
    scans_added = int(order["scans_added"])
    auth_store.mark_upi_order_paid(matched_order_id, final_utr)
    updated_user = auth_store.add_scan_credits(
        str(order["user_id"]),
        scans_added,
        event_id=f"upi:{matched_order_id}",
        provider="upi-webhook",
    )
    return {
        "status": "credited",
        "order_id": matched_order_id,
        "user_id": updated_user.user_id,
        "utr": final_utr,
        "scans_added": scans_added,
        "bonus_scans": updated_user.bonus_scans,
    }


def get_payment_signing_key(data_dir: Path) -> bytes:
    """Resolve HMAC key for 1-click email payment approval links (env override or persisted random key)."""
    env_key = (
        os.environ.get("PREFLIGHT_PAYMENT_SIGNING_SECRET", "").strip()
        or os.environ.get("PREFLIGHT_ADMIN_KEY", "").strip()
    )
    if env_key:
        return env_key.encode("utf-8")
    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / ".payment_signing.key"
    if key_file.is_file():
        return key_file.read_text(encoding="utf-8").strip().encode("utf-8")
    generated = secrets.token_urlsafe(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated.encode("utf-8")


def sign_email_action_token(
    order_id: str,
    action: Literal["approve", "reject"],
    secret: bytes,
    exp_ts: int | None = None,
    ttl_seconds: int = 7 * 86400,
) -> tuple[int, str]:
    exp = exp_ts if exp_ts is not None else int(time.time()) + ttl_seconds
    msg = f"{order_id}:{action}:{exp}".encode("utf-8")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return exp, sig


def verify_email_action_token(
    order_id: str,
    action: str,
    exp_ts: int,
    sig: str,
    secret: bytes,
    now_ts: int | None = None,
) -> bool:
    if action not in {"approve", "reject"} or not sig or not secret:
        return False
    current_ts = int(time.time()) if now_ts is None else now_ts
    if current_ts > exp_ts:
        return False
    _, expected = sign_email_action_token(order_id, action, secret, exp_ts=exp_ts)  # type: ignore[arg-type]
    return hmac.compare_digest(expected, sig.strip())


def build_email_action_urls(
    order_id: str,
    api_base_url: str,
    signing_key: bytes,
) -> dict[str, str]:
    base = api_base_url.rstrip("/")
    app_exp, app_sig = sign_email_action_token(order_id, "approve", signing_key)
    rej_exp, rej_sig = sign_email_action_token(order_id, "reject", signing_key)
    return {
        "approve_url": (
            f"{base}/api/billing/upi/email-action?order_id={quote(order_id)}&action=approve&exp={app_exp}&sig={app_sig}"
        ),
        "reject_url": (
            f"{base}/api/billing/upi/email-action?order_id={quote(order_id)}&action=reject&exp={rej_exp}&sig={rej_sig}"
        ),
    }


def build_upi_approval_email(
    order: dict[str, Any],
    utr: str,
    payer_label: str,
    urls: dict[str, str],
) -> tuple[str, str, str]:
    """Return `(subject, text_body, html_body)` with 1-click signed approve/reject buttons."""
    order_id = str(order.get("order_id", ""))
    amount_inr = int(order.get("amount_inr", 0))
    scans_added = int(order.get("scans_added", 0))
    upi_id = str(order.get("upi_id", ""))

    subject = f"[Preflight UPI] Verify ₹{amount_inr:,} ({order_id}) — UTR {utr}"
    text_body = (
        f"New Preflight UPI Payment Awaiting Your Approval\n\n"
        f"Order ID : {order_id}\n"
        f"Amount   : INR {amount_inr:,} (+{scans_added} scans)\n"
        f"UPI VPA  : {upi_id}\n"
        f"UTR Ref  : {utr}\n"
        f"Buyer    : {payer_label}\n\n"
        f"Approve & credit +{scans_added} scans:\n{urls['approve_url']}\n\n"
        f"Reject payment:\n{urls['reject_url']}\n"
    )

    e_order = html.escape(order_id)
    e_utr = html.escape(utr)
    e_payer = html.escape(payer_label)
    e_upi = html.escape(upi_id)
    e_app = html.escape(urls["approve_url"], quote=True)
    e_rej = html.escape(urls["reject_url"], quote=True)

    html_body = (
        '<div style="font-family:Inter,system-ui,sans-serif;background:#13111c;color:#f4f4f5;padding:24px;border-radius:12px;max-width:560px;">'
        '<div style="font-size:12px;color:#a792c8;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;">Preflight Billing · Direct UPI</div>'
        f'<h2 style="margin:8px 0 12px;font-size:20px;color:#ffffff;">Verify ₹{amount_inr:,} UPI Payment</h2>'
        '<p style="margin:0 0 16px;font-size:14px;color:#a1a1aa;">Check your PhonePe / bank alert for the matching credit, then click Approve below to unlock credits immediately.</p>'
        '<table style="width:100%;border-collapse:collapse;background:#0f0d1a;border:1px solid #27272a;border-radius:8px;font-size:13px;">'
        f'<tr><td style="padding:10px 12px;color:#71717a;">Order ID</td><td style="padding:10px 12px;font-family:monospace;color:#f4f4f5;">{e_order}</td></tr>'
        f'<tr><td style="padding:10px 12px;color:#71717a;">Amount / Scans</td><td style="padding:10px 12px;color:#10b981;font-weight:600;">₹{amount_inr:,} (+{scans_added} scans)</td></tr>'
        f'<tr><td style="padding:10px 12px;color:#71717a;">UTR Reference</td><td style="padding:10px 12px;font-family:monospace;color:#ffffff;font-weight:600;">{e_utr}</td></tr>'
        f'<tr><td style="padding:10px 12px;color:#71717a;">UPI VPA</td><td style="padding:10px 12px;font-family:monospace;color:#d4d4d8;">{e_upi}</td></tr>'
        f'<tr><td style="padding:10px 12px;color:#71717a;">Buyer</td><td style="padding:10px 12px;color:#d4d4d8;">{e_payer}</td></tr>'
        '</table>'
        '<div style="margin-top:20px;display:flex;gap:12px;">'
        f'<a href="{e_app}" style="display:inline-block;background:#10b981;color:#052e16;font-weight:600;font-size:14px;padding:10px 18px;border-radius:8px;text-decoration:none;margin-right:10px;">Approve &amp; Credit +{scans_added} Scans</a>'
        f'<a href="{e_rej}" style="display:inline-block;background:#1a1626;color:#fda4af;border:1px solid #4c1d2e;font-weight:500;font-size:14px;padding:10px 16px;border-radius:8px;text-decoration:none;">Reject Payment</a>'
        '</div>'
        '</div>'
    )
    return subject, text_body, html_body


def notify_owner_upi_pending(
    order: dict[str, Any],
    utr: str,
    payer_label: str,
    api_base_url: str,
    signing_key: bytes,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Send 1-click approve/reject email to PREFLIGHT_OWNER_NOTIFY_EMAIL via Resend or SMTP."""
    to_email = os.environ.get("PREFLIGHT_OWNER_NOTIFY_EMAIL", "").strip()
    urls = build_email_action_urls(str(order["order_id"]), api_base_url, signing_key)
    subject, text_body, html_body = build_upi_approval_email(order, utr, payer_label, urls)

    if not to_email:
        return {"sent": False, "transport": "none", "reason": "PREFLIGHT_OWNER_NOTIFY_EMAIL not set", **urls}

    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    if resend_key:
        from_email = os.environ.get("RESEND_FROM_EMAIL", "Preflight Billing <onboarding@resend.dev>").strip()
        owns = http_client is None
        client = http_client or httpx.Client(timeout=10.0)
        try:
            resp = client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {resend_key}"},
                json={"from": from_email, "to": [to_email], "subject": subject, "text": text_body, "html": html_body},
            )
            resp.raise_for_status()
            return {"sent": True, "transport": "resend", "to": to_email, **urls}
        except httpx.HTTPError as exc:
            return {"sent": False, "transport": "resend", "error": str(exc), **urls}
        finally:
            if owns:
                client.close()

    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    if smtp_user and smtp_pass:
        smtp_host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip() or "smtp.gmail.com"
        smtp_port = int(os.environ.get("SMTP_PORT", "587") or "587")
        from_email = os.environ.get("SMTP_FROM", smtp_user).strip() or smtp_user

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = from_email
        msg["To"] = to_email
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")
        try:
            if smtp_port == 465:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15) as server:
                    server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                    server.starttls()
                    server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            return {"sent": True, "transport": "smtp", "to": to_email, **urls}
        except OSError as exc:
            return {"sent": False, "transport": "smtp", "error": str(exc), **urls}

    return {
        "sent": False,
        "transport": "none",
        "reason": "Configure SMTP_USER + SMTP_PASS (Gmail App Password) or RESEND_API_KEY to send automatically.",
        **urls,
    }
