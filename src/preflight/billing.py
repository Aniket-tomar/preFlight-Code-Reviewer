"""Plan billing & upgrade state (Pro upgrades Coming Soon; dev-only sandbox toggle)."""

from __future__ import annotations

import os
from typing import Literal

from pydantic import BaseModel

from preflight.auth import PLAN_LIMITS, AuthStore, PlanName, UserAccount

BillingProvider = Literal["sandbox"]


class CheckoutSessionResponse(BaseModel):
    provider: str
    mode: Literal["live", "sandbox"]
    checkout_url: str = ""
    upgraded_plan: PlanName | None = None
    message: str = ""


def resolve_billing_state() -> dict[str, str]:
    """Return effective billing mode (`coming_soon` or non-production `sandbox`).

    Sandbox instant upgrades are never active in production (`PREFLIGHT_ENV=production`)
    and require explicit `PREFLIGHT_BILLING_MODE=sandbox` in non-production environments.
    """
    env = os.environ.get("PREFLIGHT_ENV", "").strip().lower()
    is_prod = env in {"prod", "production"}
    raw_mode = os.environ.get("PREFLIGHT_BILLING_MODE", "coming_soon").strip().lower() or "coming_soon"
    effective_mode = "sandbox" if (raw_mode == "sandbox" and not is_prod) else "coming_soon"
    return {"billing_mode": effective_mode}


def create_checkout_session(
    user: UserAccount,
    provider: BillingProvider,
    frontend_url: str,
    auth_store: AuthStore,
) -> CheckoutSessionResponse:
    del frontend_url
    if user.plan == "pro":
        return CheckoutSessionResponse(
            provider=provider,
            mode="sandbox",
            upgraded_plan="pro",
            message="Your account is already on the Pro plan.",
        )

    state = resolve_billing_state()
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
