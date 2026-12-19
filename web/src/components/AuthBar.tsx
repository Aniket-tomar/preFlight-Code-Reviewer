"use client";

import Link from "next/link";
import { ArrowUpRight, LogOut, Sparkles, User } from "lucide-react";
import { logoutUser } from "@/lib/api";
import type { AuthMeResponse } from "@/lib/types";

interface AuthBarProps {
  auth: AuthMeResponse | null;
  onAuthChange: () => void;
  onOpenLogin: () => void;
}

export function AuthBar({
  auth,
  onAuthChange,
  onOpenLogin,
}: AuthBarProps) {
  async function handleLogout() {
    await logoutUser();
    onAuthChange();
  }

  if (auth?.user) {
    const isGuest = !!auth.user.is_guest || auth.user.plan === "guest";
    const isPro = (auth.usage?.plan ?? auth.user.plan) === "pro";
    const proReady = !!auth.stripe_enabled || !!auth.razorpay_enabled || auth.billing_mode === "sandbox";
    const label = auth.user.github_login
      ? `@${auth.user.github_login}`
      : isGuest
      ? "Guest"
      : auth.user.email || "Account";

    const remaining = auth.usage
      ? Math.max(0, auth.usage.scans_limit - auth.usage.scans_used)
      : null;

    return (
      <div className="flex items-center gap-2.5 text-sm">
        {auth.usage && (
          <span
            className="hidden items-center gap-1.5 text-xs text-zinc-400 tabular-nums sm:inline-flex"
            title={`${auth.usage.scans_used} used of ${auth.usage.scans_limit} available scans`}
          >
            <span className="capitalize text-zinc-300">{auth.usage.plan}</span>
            <span>·</span>
            <span>
              {auth.usage.scans_used}/{auth.usage.scans_limit} scans
            </span>
            {remaining === 0 && (
              <span className="text-amber-400">· Limit reached</span>
            )}
          </span>
        )}

        {!isPro && (
          <Link
            href="/account"
            title={proReady ? "Upgrade to Pro" : "Go Pro — Coming soon"}
            className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/15 bg-[#0a0a0c] px-3 text-xs font-medium text-zinc-200 transition-colors hover:border-white/30 hover:text-white"
          >
            <Sparkles className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
            <span>Go Pro</span>
            {!proReady && (
              <span className="rounded bg-white/10 px-1.5 py-0.5 text-[10px] font-normal text-zinc-400">
                Soon
              </span>
            )}
          </Link>
        )}

        {isGuest && (
          <button
            type="button"
            onClick={onOpenLogin}
            className="hidden h-8 items-center gap-1 rounded-full border border-white/10 px-3 text-xs font-medium text-zinc-300 transition-colors hover:border-white/25 hover:text-white sm:inline-flex"
          >
            <span>Sign in</span>
            <ArrowUpRight className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
          </button>
        )}

        <Link
          href="/account"
          title="Account, plan & usage"
          className={`h-8 items-center gap-1.5 rounded-full border border-white/10 px-2.5 text-xs text-zinc-300 transition-colors hover:border-white/25 hover:text-white ${
            isGuest ? "inline-flex sm:hidden" : "inline-flex"
          }`}
        >
          <User className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
          <span className="max-w-32 truncate">{label}</span>
        </Link>

        {!isGuest && (
          <Link
            href="/account"
            className="hidden h-8 items-center rounded-full border border-white/10 px-3 text-xs text-zinc-300 transition-colors hover:border-white/25 hover:text-white md:inline-flex"
          >
            Account
          </Link>
        )}

        <button
          type="button"
          onClick={() => void handleLogout()}
          title="Sign out"
          className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs text-zinc-400 transition-colors hover:text-white"
        >
          <LogOut className="h-4 w-4" strokeWidth={1.5} />
          <span className="hidden md:inline">Sign out</span>
        </button>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-2.5">
      <button
        type="button"
        onClick={onOpenLogin}
        className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/20 bg-[#0a0a0c] px-3.5 text-xs font-medium text-white transition-colors hover:border-white/40 hover:bg-[#141417]"
      >
        <span>Sign in</span>
      </button>
    </div>
  );
}
