"use client";

import { useState, type FormEvent } from "react";
import { ArrowUpRight, GitBranch, LogOut, Sparkles, User, X } from "lucide-react";
import { createCheckout, getApiBase, loginEmail, logoutUser, registerEmail } from "@/lib/api";
import type { AuthMeResponse } from "@/lib/types";

interface AuthBarProps {
  auth: AuthMeResponse | null;
  onAuthChange: () => void;
}

export function AuthBar({ auth, onAuthChange }: AuthBarProps) {
  const [open, setOpen] = useState(false);
  const [upgradeOpen, setUpgradeOpen] = useState(false);
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [upgradeMsg, setUpgradeMsg] = useState("");
  const [loading, setLoading] = useState(false);
  const [upgrading, setUpgrading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      if (mode === "login") {
        await loginEmail(email, password);
      } else {
        await registerEmail(email, password);
      }
      setOpen(false);
      setPassword("");
      onAuthChange();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    await logoutUser();
    setUpgradeOpen(false);
    setUpgradeMsg("");
    onAuthChange();
  }

  async function handleUpgrade(provider: "stripe" | "razorpay" | "sandbox") {
    setUpgrading(true);
    setUpgradeMsg("");
    try {
      const res = await createCheckout(provider);
      if (res.mode === "live" && res.checkout_url) {
        window.location.href = res.checkout_url;
        return;
      }
      setUpgradeMsg(res.message || "Upgraded to Pro.");
      setUpgradeOpen(false);
      onAuthChange();
    } catch (err) {
      setUpgradeMsg(err instanceof Error ? err.message : "Upgrade failed.");
    } finally {
      setUpgrading(false);
    }
  }

  if (auth?.user) {
    const label = auth.user.github_login ? `@${auth.user.github_login}` : auth.user.email;
    const isFree = auth.user.plan === "free";

    return (
      <div className="relative flex items-center gap-2 text-xs">
        {auth.usage && (
          <span className="hidden sm:inline-flex items-center rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-zinc-400">
            <span className="font-medium text-zinc-200 uppercase mr-1.5">{auth.usage.plan}</span>
            {auth.usage.scans_used}/{auth.usage.scans_limit}
          </span>
        )}
        {isFree && (
          <button
            type="button"
            onClick={() => {
              setUpgradeOpen((v) => !v);
              setUpgradeMsg("");
            }}
            className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-zinc-200 transition hover:border-zinc-600 hover:bg-zinc-800"
          >
            <Sparkles className="h-3 w-3 text-zinc-400" />
            <span>Upgrade</span>
          </button>
        )}
        <span className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900/70 px-2.5 py-1 text-zinc-300">
          <User className="h-3.5 w-3.5 text-zinc-500" />
          <span className="max-w-[140px] truncate">{label}</span>
        </span>
        <button
          type="button"
          onClick={() => void handleLogout()}
          title="Sign out"
          className="inline-flex items-center gap-1 rounded-md border border-zinc-800 px-2.5 py-1 text-zinc-400 transition hover:border-zinc-700 hover:text-zinc-100"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Sign out</span>
        </button>

        {upgradeOpen && (
          <div className="absolute right-0 top-full z-30 mt-2 w-64 space-y-2.5 rounded-lg border border-zinc-800 bg-zinc-950 p-3.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-100">Upgrade to Pro</span>
              <button
                type="button"
                onClick={() => setUpgradeOpen(false)}
                className="rounded p-0.5 text-zinc-500 hover:text-zinc-200"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <p className="text-[11px] text-zinc-400">
              200 scans/month and up to 500 files per repository.
            </p>
            <div className="space-y-1.5">
              {auth.stripe_enabled && (
                <button
                  type="button"
                  disabled={upgrading}
                  onClick={() => void handleUpgrade("stripe")}
                  className="flex w-full items-center justify-between rounded-md bg-zinc-100 px-3 py-1.5 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
                >
                  <span>Checkout with Stripe</span>
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              )}
              {auth.razorpay_enabled && (
                <button
                  type="button"
                  disabled={upgrading}
                  onClick={() => void handleUpgrade("razorpay")}
                  className="flex w-full items-center justify-between rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-100 transition hover:bg-zinc-800 disabled:opacity-50"
                >
                  <span>Pay with Razorpay</span>
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              )}
              {(auth.billing_mode === "sandbox" || (!auth.stripe_enabled && !auth.razorpay_enabled)) && (
                <button
                  type="button"
                  disabled={upgrading}
                  onClick={() => void handleUpgrade("sandbox")}
                  className="w-full rounded-md bg-zinc-100 px-3 py-1.5 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
                >
                  {upgrading ? "Upgrading..." : "Activate Pro (Sandbox)"}
                </button>
              )}
            </div>
            {upgradeMsg && <div className="text-[11px] text-amber-300">{upgradeMsg}</div>}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="relative">
      <div className="flex items-center gap-2">
        {auth?.github_oauth_enabled && (
          <a
            href={`${getApiBase()}/api/auth/github/login`}
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-800"
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>GitHub</span>
          </a>
        )}
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900/70 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-zinc-700 hover:text-zinc-100"
        >
          <User className="h-3.5 w-3.5 text-zinc-500" />
          <span>{auth?.auth_required ? "Sign in" : "Account"}</span>
        </button>
      </div>

      {open && (
        <form
          onSubmit={handleSubmit}
          className="absolute right-0 z-30 mt-2 w-72 space-y-3 rounded-lg border border-zinc-800 bg-zinc-950 p-4"
        >
          <div className="flex items-center justify-between">
            <div className="flex gap-1 rounded-md border border-zinc-800 bg-zinc-900 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setMode("login")}
                className={`rounded px-2.5 py-1 font-medium transition ${
                  mode === "login" ? "bg-zinc-100 text-zinc-950" : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Sign in
              </button>
              <button
                type="button"
                onClick={() => setMode("register")}
                className={`rounded px-2.5 py-1 font-medium transition ${
                  mode === "register" ? "bg-zinc-100 text-zinc-950" : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Register
              </button>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="rounded p-1 text-zinc-500 hover:text-zinc-200"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            className="w-full rounded-md border border-zinc-800 bg-zinc-900/60 px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
          />
          <input
            type="password"
            required
            minLength={6}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Password (min 6 chars)"
            className="w-full rounded-md border border-zinc-800 bg-zinc-900/60 px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
          />
          {error && <div className="text-xs text-red-400">{error}</div>}
          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-zinc-100 py-1.5 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
          >
            {loading ? "Working..." : mode === "login" ? "Sign in" : "Create account"}
          </button>
        </form>
      )}
    </div>
  );
}
