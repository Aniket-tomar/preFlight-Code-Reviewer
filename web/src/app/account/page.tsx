"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowUpRight, Check, CreditCard, GitBranch, Lock, ShieldCheck, Sparkles, Unlock } from "lucide-react";
import { AuthBar } from "@/components/AuthBar";
import { BillingModal } from "@/components/BillingModal";
import { LoginModal } from "@/components/LoginModal";
import { PreflightLogo } from "@/components/PreflightLogo";
import { consumeAuthTokenFromHash, createCheckout, getApiBase, getAuthMe, loginAsGuest } from "@/lib/api";
import type { AuthMeResponse, UpiConfirmResponse, UsageInfo, UserAccount } from "@/lib/types";

export default function AccountPage() {
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [upgrading, setUpgrading] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const [billingModalOpen, setBillingModalOpen] = useState(false);

  const loadAccount = useCallback(async () => {
    try {
      const me = await getAuthMe();
      setAuth(me);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load account status");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    consumeAuthTokenFromHash();
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) void loadAccount();
    });
    return () => {
      cancelled = true;
    };
  }, [loadAccount]);

  async function handleEnsureSession(): Promise<boolean> {
    if (auth?.user) return true;
    try {
      const guest = await loginAsGuest();
      setAuth((prev) => (prev ? { ...prev, user: guest.user, usage: guest.usage } : prev));
      return true;
    } catch {
      return false;
    }
  }

  function handleAuthenticated(payload: { user: UserAccount; usage: UsageInfo }) {
    setAuth((prev) => (prev ? { ...prev, user: payload.user, usage: payload.usage } : prev));
    void loadAccount();
  }

  function handleBillingSuccess(confirmed: UpiConfirmResponse) {
    setAuth((prev) => (prev ? { ...prev, user: confirmed.user, usage: confirmed.usage } : prev));
    void loadAccount();
  }

  async function handleUpgrade(provider: "razorpay" | "stripe" | "sandbox") {
    setError("");
    setNotice("");
    setUpgrading(provider);
    try {
      const session = await createCheckout(provider);
      if (session.checkout_url) {
        window.location.href = session.checkout_url;
        return;
      }
      setNotice(session.message || "Pro plan activated.");
      await loadAccount();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upgrade request failed");
    } finally {
      setUpgrading(null);
    }
  }

  const user = auth?.user ?? null;
  const usage = auth?.usage ?? null;
  const plan = user?.plan ?? "free";
  const isPro = plan === "pro";

  const scanPct =
    usage && usage.scans_limit > 0
      ? Math.min(100, Math.round((usage.scans_used / usage.scans_limit) * 100))
      : 0;
  const aiLimit = usage?.ai_limit ?? 25;
  const aiUsed = usage?.ai_used ?? 0;
  const aiPct = aiLimit > 0 ? Math.min(100, Math.round((aiUsed / aiLimit) * 100)) : 0;

  return (
    <div className="min-h-screen bg-black text-zinc-100">
      <header className="border-b border-white/[0.08] bg-black/85 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-[1200px] items-center justify-between gap-4 px-6">
          <div className="flex items-center gap-4">
            <Link href="/" className="inline-flex items-center gap-2.5 text-white">
              <PreflightLogo size={24} withWordmark />
            </Link>
            <Link
              href="/audit"
              className="inline-flex items-center gap-1.5 rounded-full border border-white/12 px-3 py-1 text-xs text-zinc-300 transition-colors hover:border-white/25 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.6} />
              <span>Audit workspace</span>
            </Link>
          </div>
          <AuthBar
            auth={auth}
            onAuthChange={() => void loadAccount()}
            onOpenLogin={() => setLoginModalOpen(true)}
            onOpenBilling={() => setBillingModalOpen(true)}
          />
        </div>
      </header>

      <main className="mx-auto max-w-[1040px] px-6 py-10 space-y-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="font-mono text-xs text-zinc-500">Account &amp; Plan Entitlements</div>
            <h1 className="mt-1 font-serif text-4xl font-normal tracking-[-0.02em] text-white">
              Plan &amp; usage telemetry
            </h1>
          </div>
          {!user && !loading && (
            <button
              type="button"
              onClick={() => setLoginModalOpen(true)}
              className="obsidian-pill inline-flex h-10 items-center gap-2 rounded-full px-5 text-xs font-medium text-white"
            >
              <span>Sign in to manage account</span>
            </button>
          )}
        </div>

        {error && (
          <div className="rounded-xl border border-red-900/60 bg-red-950/20 px-4 py-3 text-xs text-red-300">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-xl border border-emerald-900/60 bg-emerald-950/20 px-4 py-3 text-xs text-emerald-300">
            {notice}
          </div>
        )}

        <div className="grid gap-6 md:grid-cols-2">
          {/* Identity & GitHub Scope Card */}
          <section className="obsidian-card rounded-2xl p-6 space-y-5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-zinc-500">IDENTITY &amp; OAUTH SCOPES</span>
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] uppercase ${
                  isPro
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
                    : "border-white/15 bg-white/[0.04] text-zinc-300"
                }`}
              >
                {plan} plan
              </span>
            </div>

            {user ? (
              <div className="space-y-4">
                <div className="space-y-1">
                  <div className="text-lg font-medium text-white">
                    {user.github_login ? `@${user.github_login}` : user.is_guest ? "Guest session" : user.email}
                  </div>
                  <div className="font-mono text-xs text-zinc-500">{user.email || user.user_id}</div>
                </div>

                <div className="rounded-xl border border-white/[0.08] bg-[#070709] p-4 space-y-3">
                  <div className="flex items-center justify-between text-xs">
                    <span className="inline-flex items-center gap-2 font-medium text-zinc-200">
                      <GitBranch className="h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                      <span>GitHub repository access</span>
                    </span>
                    {user.has_github_token ? (
                      user.github_private_access ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-400">
                          <Unlock className="h-3 w-3" /> Private + public
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-zinc-400">
                          <Lock className="h-3 w-3" /> Read-only public
                        </span>
                      )
                    ) : (
                      <span className="font-mono text-[11px] text-zinc-500">Not connected</span>
                    )}
                  </div>

                  <p className="text-[11px] leading-4 text-zinc-500">
                    GitHub OAuth tokens are encrypted at rest with Fernet and issued in an <code className="text-zinc-300">httpOnly</code> JWT cookie. We only request <code className="text-zinc-300">repo</code> scope if you explicitly opt in for private repositories.
                  </p>

                  {auth?.github_oauth_enabled && (!user.has_github_token || !user.github_private_access) && (
                    <a
                      href={`${getApiBase()}/api/auth/github/login${user.has_github_token ? "?private=true" : ""}`}
                      className="inline-flex h-9 items-center gap-2 rounded-full border border-white/15 bg-white/[0.05] px-4 text-xs font-medium text-white transition-colors hover:border-white/30 hover:bg-white/[0.1]"
                    >
                      <span>{user.has_github_token ? "Request private repo access" : "Connect GitHub (read-only)"}</span>
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              </div>
            ) : (
              <div className="space-y-3 text-xs text-zinc-400">
                <p>No active session yet. Continue as guest for 3 free scans or sign in with GitHub.</p>
                <button
                  type="button"
                  onClick={() => setLoginModalOpen(true)}
                  className="inline-flex h-9 items-center rounded-full bg-white px-4 text-xs font-medium text-black hover:bg-zinc-200"
                >
                  Sign in / Guest
                </button>
              </div>
            )}
          </section>

          {/* Usage Telemetry Card */}
          <section className="obsidian-card rounded-2xl p-6 space-y-5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-zinc-500">MONTHLY QUOTA ({usage?.month || "current"})</span>
              <span className="font-mono text-xs text-zinc-400 tabular-nums">
                Max {usage?.max_files ?? 50} files/scan
              </span>
            </div>

            <div className="space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-zinc-300">Repository &amp; live scans</span>
                  <span className="font-mono text-white tabular-nums">
                    {usage?.scans_used ?? 0} / {usage?.scans_limit ?? 3}
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.07]">
                  <div
                    className={`h-full rounded-full transition-all ${
                      scanPct >= 100 ? "bg-red-400" : "bg-emerald-400"
                    }`}
                    style={{ width: `${scanPct}%` }}
                  />
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-zinc-300">Ask AI &amp; triage queries</span>
                  <span className="font-mono text-white tabular-nums">
                    {aiUsed} / {aiLimit}
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.07]">
                  <div
                    className="h-full rounded-full bg-zinc-200 transition-all"
                    style={{ width: `${aiPct}%` }}
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2 border-t border-white/[0.08] pt-4 text-[11px]">
              {[
                ["Deep LLM Review", usage?.deep_review],
                ["Full History", usage?.history_enabled],
                ["MD / PDF Export", usage?.export_enabled],
              ].map(([label, enabled]) => (
                <div
                  key={String(label)}
                  className={`rounded-lg border px-2.5 py-2 ${
                    enabled
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-white/[0.08] bg-[#070709] text-zinc-500"
                  }`}
                >
                  <div className="font-medium">{label}</div>
                  <div className="mt-0.5 font-mono text-[10px]">{enabled ? "ENABLED" : "PRO ONLY"}</div>
                </div>
              ))}
            </div>
          </section>
        </div>

        {/* Plan Comparison & Upgrade */}
        <section className="grid gap-6 md:grid-cols-2">
          <div className="obsidian-card rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-medium text-white">Free Tier</h2>
              <span className="font-mono text-sm text-zinc-400">₹0 / mo</span>
            </div>
            <ul className="space-y-2 text-xs text-zinc-400">
              <li className="flex items-center gap-2"><Check className="h-3.5 w-3.5 text-zinc-400" /> 3 scans per month</li>
              <li className="flex items-center gap-2"><Check className="h-3.5 w-3.5 text-zinc-400" /> Up to 50 files per repository</li>
              <li className="flex items-center gap-2"><Check className="h-3.5 w-3.5 text-zinc-400" /> Full AST/SAST tool findings + concise LLM summary</li>
              <li className="flex items-center gap-2"><Check className="h-3.5 w-3.5 text-zinc-400" /> Read-only public GitHub OAuth (private repos opt-in)</li>
            </ul>
          </div>

          <div className="obsidian-card rounded-2xl border-emerald-500/30 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="inline-flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-emerald-400" />
                <h2 className="text-lg font-medium text-white">Pro Tier</h2>
              </div>
              <span className="font-mono text-sm text-emerald-400">
                {isPro ? "ACTIVE" : "₹999 / mo"}
              </span>
            </div>
            <ul className="space-y-2 text-xs text-zinc-300">
              <li className="flex items-center gap-2"><ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> 200 scans/month &amp; 500 files per repo</li>
              <li className="flex items-center gap-2"><ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Deep 2-pass LangChain architecture review &amp; triage</li>
              <li className="flex items-center gap-2"><ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Full audit history &amp; commit regression diffs</li>
              <li className="flex items-center gap-2"><ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Executive Markdown &amp; PDF report exports</li>
            </ul>

            {!isPro && (
              <div className="flex flex-wrap gap-2.5 pt-2">
                {auth?.razorpay_enabled && (
                  <button
                    type="button"
                    disabled={!user || upgrading !== null}
                    onClick={() => void handleUpgrade("razorpay")}
                    className="inline-flex h-10 items-center gap-2 rounded-full bg-white px-5 text-xs font-medium text-black hover:bg-zinc-200 disabled:opacity-50"
                  >
                    <CreditCard className="h-3.5 w-3.5" />
                    <span>{upgrading === "razorpay" ? "Opening Razorpay..." : "Upgrade via Razorpay"}</span>
                  </button>
                )}
                {auth?.stripe_enabled && (
                  <button
                    type="button"
                    disabled={!user || upgrading !== null}
                    onClick={() => void handleUpgrade("stripe")}
                    className="inline-flex h-10 items-center gap-2 rounded-full bg-white px-5 text-xs font-medium text-black hover:bg-zinc-200 disabled:opacity-50"
                  >
                    <CreditCard className="h-3.5 w-3.5" />
                    <span>{upgrading === "stripe" ? "Opening Stripe..." : "Upgrade via Stripe"}</span>
                  </button>
                )}
                {auth?.billing_mode === "sandbox" && (
                  <button
                    type="button"
                    disabled={!user || upgrading !== null}
                    onClick={() => void handleUpgrade("sandbox")}
                    className="obsidian-pill inline-flex h-10 items-center gap-2 rounded-full px-5 text-xs font-medium text-white disabled:opacity-50"
                  >
                    <span>{upgrading === "sandbox" ? "Upgrading..." : "Instant Sandbox Pro Upgrade"}</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setBillingModalOpen(true)}
                  className="inline-flex h-10 items-center rounded-full border border-white/15 px-4 text-xs text-zinc-300 transition-colors hover:border-white/30 hover:text-white"
                >
                  Pay via Direct UPI (0% fee)
                </button>
              </div>
            )}
          </div>
        </section>
      </main>

      <LoginModal
        open={loginModalOpen}
        onClose={() => setLoginModalOpen(false)}
        onAuthenticated={handleAuthenticated}
        githubOAuthEnabled={!!auth?.github_oauth_enabled}
      />

      <BillingModal
        open={billingModalOpen}
        onClose={() => setBillingModalOpen(false)}
        usage={auth?.usage ?? null}
        packs={auth?.scan_packs}
        onEnsureSession={handleEnsureSession}
        onSuccess={handleBillingSuccess}
      />
    </div>
  );
}
