"use client";

import { useState, type FormEvent } from "react";
import { createCheckout, getApiBase, loginEmail, logoutUser, registerEmail } from "@/lib/api";
import type { AuthMeResponse } from "@/lib/types";

interface AuthBarProps {
  auth: AuthMeResponse | null;
  onAuthChange: () => void;
}

export function AuthBar({ auth, onAuthChange }: AuthBarProps) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [upgradeMsg, setUpgradeMsg] = useState("");
  const [upgrading, setUpgrading] = useState(false);

  async function handleUpgrade(provider: "stripe" | "razorpay" | "sandbox") {
    setUpgradeMsg("");
    setUpgrading(true);
    try {
      const res = await createCheckout(provider);
      if (res.checkout_url) {
        window.location.href = res.checkout_url;
        return;
      }
      setUpgradeMsg(res.message || "Upgraded to Pro!");
      onAuthChange();
    } catch (err) {
      setUpgradeMsg(err instanceof Error ? err.message : "Upgrade failed.");
    } finally {
      setUpgrading(false);
    }
  }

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
    onAuthChange();
  }

  if (auth?.user) {
    const label = auth.user.github_login ? `@${auth.user.github_login}` : auth.user.email;
    const isFree = auth.user.plan === "free";
    return (
      <div className="relative flex items-center gap-2.5 text-xs">
        {auth.usage && (
          <span className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-300">
            {auth.usage.plan.toUpperCase()} · {auth.usage.scans_used}/{auth.usage.scans_limit} scans
          </span>
        )}
        {isFree && (
          <button
            type="button"
            disabled={upgrading}
            onClick={() =>
              void handleUpgrade(
                auth.stripe_enabled ? "stripe" : auth.razorpay_enabled ? "razorpay" : "sandbox"
              )
            }
            className="rounded-md bg-amber-600 px-2.5 py-1 font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
          >
            {upgrading ? "Upgrading..." : "Upgrade to Pro"}
          </button>
        )}
        <span className="text-slate-300">{label}</span>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-300 hover:bg-slate-700"
        >
          Sign out
        </button>
        {upgradeMsg && (
          <span className="text-[11px] text-emerald-300">{upgradeMsg}</span>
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
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            GitHub Sign In
          </a>
        )}
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
        >
          {auth?.auth_required ? "Sign In (Required)" : "Account / Quota"}
        </button>
      </div>

      {open && (
        <form
          onSubmit={handleSubmit}
          className="absolute right-0 z-20 mt-2 w-72 space-y-2.5 rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-xl"
        >
          <div className="flex gap-2 text-xs">
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`flex-1 rounded py-1 font-medium ${mode === "login" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300"}`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`flex-1 rounded py-1 font-medium ${mode === "register" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300"}`}
            >
              Create Account
            </button>
          </div>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          />
          <input
            type="password"
            required
            minLength={6}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Password (min 6 chars)"
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          />
          {error && <div className="text-xs text-red-400">{error}</div>}
          <button
            type="submit"
            disabled={loading}
            className="w-full rounded bg-blue-600 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            {loading ? "..." : mode === "login" ? "Sign In" : "Register (Free Plan)"}
          </button>
        </form>
      )}
    </div>
  );
}
