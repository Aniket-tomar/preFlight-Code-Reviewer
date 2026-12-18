"use client";

import { useEffect, useState, type FormEvent } from "react";
import { ArrowRight, ChevronDown, Loader2, UserCheck, X } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { PreflightLogo } from "@/components/PreflightLogo";
import { getApiBase, loginAsGuest, loginEmail, registerEmail } from "@/lib/api";
import type { UsageInfo, UserAccount } from "@/lib/types";

interface LoginModalProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated: (payload: { user: UserAccount; usage: UsageInfo }) => void;
  githubOAuthEnabled: boolean;
  canDismiss?: boolean;
  initialError?: string;
}

export function LoginModal({
  open,
  onClose,
  onAuthenticated,
  githubOAuthEnabled,
  canDismiss = true,
  initialError = "",
}: LoginModalProps) {
  const [guestLoading, setGuestLoading] = useState(false);
  const [showEmail, setShowEmail] = useState(false);
  const [emailMode, setEmailMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [emailLoading, setEmailLoading] = useState(false);
  const [error, setError] = useState("");
  const [oauthNotice, setOauthNotice] = useState("");

  useEffect(() => {
    if (!open || !canDismiss) return;
    function handleKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, canDismiss, onClose]);

  if (!open) return null;

  async function handleContinueGuest() {
    setError("");
    setOauthNotice("");
    setGuestLoading(true);
    try {
      const res = await loginAsGuest();
      onAuthenticated({ user: res.user, usage: res.usage });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start guest session");
    } finally {
      setGuestLoading(false);
    }
  }

  function handleGithubSetupFallback() {
    setError("");
    setOauthNotice(
      "GitHub sign-in is not enabled on this deployment yet. Continue as Guest or sign in with email below."
    );
    setShowEmail(true);
  }

  async function handleEmailSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setEmailLoading(true);
    try {
      const res =
        emailMode === "register"
          ? await registerEmail(email.trim(), password)
          : await loginEmail(email.trim(), password);
      onAuthenticated({ user: res.user, usage: res.usage });
      setEmail("");
      setPassword("");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setEmailLoading(false);
    }
  }

  const githubButtonClass =
    "group flex w-full items-center justify-between rounded-lg bg-white px-4 py-3.5 text-left text-black transition-colors hover:bg-zinc-200";
  const githubRowContent = (
    <>
      <div className="flex items-center gap-3">
        <svg
          className="h-4 w-4 shrink-0"
          viewBox="0 0 16 16"
          fill="currentColor"
          aria-hidden="true"
        >
          <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
        </svg>
        <div>
          <div className="text-sm font-medium">Login with GitHub</div>
          <div className="text-xs text-zinc-600">
            3 free monthly scans · read-only public scopes by default
          </div>
        </div>
      </div>
      <ArrowRight
        className="h-4 w-4 shrink-0 text-zinc-700 transition-transform group-hover:translate-x-0.5"
        strokeWidth={1.5}
      />
    </>
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="login-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && canDismiss) onClose();
      }}
    >
      <FadeContent trigger="mount" duration={0.2} className="w-full max-w-md">
        <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <PreflightLogo size={20} />
                <span>Preflight access</span>
              </div>
              <h2
                id="login-modal-title"
                className="text-xl font-medium tracking-[-0.02em] text-white"
              >
                Choose how to continue
              </h2>
              <p className="text-xs leading-5 text-zinc-400">
                Run 3 free repository audits as a guest, or sign in with GitHub to access private repos and sync history.
              </p>
            </div>
            {canDismiss && (
              <button
                type="button"
                onClick={onClose}
                aria-label="Close sign in dialog"
                className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/10 text-zinc-400 transition-colors hover:border-white/20 hover:text-white"
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            )}
          </div>

          <div className="mt-6 space-y-3">
            {/* Primary option: GitHub OAuth when configured, otherwise Guest access */}
            {githubOAuthEnabled ? (
              <a
                href={`${getApiBase()}/api/auth/github/login`}
                className={githubButtonClass}
              >
                {githubRowContent}
              </a>
            ) : (
              <button
                type="button"
                onClick={handleContinueGuest}
                disabled={guestLoading}
                className="group flex w-full items-center justify-between rounded-lg bg-white px-4 py-3.5 text-left text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
              >
                <div className="flex items-center gap-3">
                  {guestLoading ? (
                    <Loader2 className="h-4 w-4 shrink-0 animate-spin text-zinc-700" strokeWidth={1.5} />
                  ) : (
                    <UserCheck className="h-4 w-4 shrink-0 text-zinc-700" strokeWidth={1.5} />
                  )}
                  <div>
                    <div className="text-sm font-medium">Continue as Guest</div>
                    <div className="text-xs text-zinc-600">
                      Instant workspace without an account
                    </div>
                  </div>
                </div>
                <span className="shrink-0 rounded border border-black/15 bg-black/5 px-2 py-0.5 font-mono text-xs text-zinc-700 tabular-nums">
                  3 scans
                </span>
              </button>
            )}

            {/* Secondary option: Continue as Guest (when GitHub enabled) or disabled GitHub fallback */}
            {githubOAuthEnabled ? (
              <button
                type="button"
                onClick={handleContinueGuest}
                disabled={guestLoading}
                className="group flex w-full items-center justify-between rounded-lg border border-white/15 bg-[#141417] px-4 py-3.5 text-left transition-colors hover:border-white/30 hover:bg-[#18181c] disabled:opacity-50"
              >
                <div className="flex items-center gap-3">
                  {guestLoading ? (
                    <Loader2 className="h-4 w-4 shrink-0 animate-spin text-zinc-300" strokeWidth={1.5} />
                  ) : (
                    <UserCheck className="h-4 w-4 shrink-0 text-zinc-300" strokeWidth={1.5} />
                  )}
                  <div>
                    <div className="text-sm font-medium text-white">Continue as Guest</div>
                    <div className="text-xs text-zinc-400">
                      Instant workspace without an account
                    </div>
                  </div>
                </div>
                <span className="shrink-0 rounded border border-white/10 bg-black px-2 py-0.5 font-mono text-xs text-zinc-300 tabular-nums">
                  3 scans
                </span>
              </button>
            ) : (
              <button
                type="button"
                onClick={handleGithubSetupFallback}
                className="group flex w-full items-center justify-between rounded-lg border border-white/10 bg-[#141417]/70 px-4 py-3.5 text-left text-zinc-300 transition-colors hover:border-white/20 hover:bg-[#18181c]"
              >
                <div className="flex items-center gap-3">
                  <svg
                    className="h-4 w-4 shrink-0 text-zinc-400"
                    viewBox="0 0 16 16"
                    fill="currentColor"
                    aria-hidden="true"
                  >
                    <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
                  </svg>
                  <div>
                    <div className="text-sm font-medium text-zinc-200">Login with GitHub</div>
                    <div className="text-xs text-zinc-500">
                      Not enabled on this server yet
                    </div>
                  </div>
                </div>
                <span className="shrink-0 rounded border border-white/10 bg-black px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                  Unavailable
                </span>
              </button>
            )}
          </div>

          {oauthNotice && (
            <div className="mt-4 rounded-lg border border-amber-800/50 bg-amber-950/20 px-3.5 py-2.5 text-xs leading-5 text-amber-200">
              {oauthNotice}
            </div>
          )}

          {(error || initialError) && (
            <div className="mt-4 rounded-lg border border-red-900/60 bg-red-950/20 px-3.5 py-2.5 text-xs text-red-300">
              {error || initialError}
            </div>
          )}

          {/* Subtle expandable email option */}
          <div className="mt-5 border-t border-white/10 pt-4">
            <button
              type="button"
              onClick={() => setShowEmail((prev) => !prev)}
              className="flex w-full items-center justify-between text-xs text-zinc-400 transition-colors hover:text-zinc-200"
            >
              <span>Use email and password instead</span>
              <ChevronDown
                className={`h-4 w-4 transition-transform ${showEmail ? "rotate-180" : ""}`}
                strokeWidth={1.5}
              />
            </button>

            {showEmail && (
              <form onSubmit={handleEmailSubmit} className="mt-4 space-y-3">
                <div className="flex items-center gap-4 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setEmailMode("login");
                      setError("");
                    }}
                    className={`border-b pb-1 transition-colors ${
                      emailMode === "login"
                        ? "border-white font-medium text-white"
                        : "border-transparent text-zinc-500 hover:text-zinc-300"
                    }`}
                  >
                    Sign in
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEmailMode("register");
                      setError("");
                    }}
                    className={`border-b pb-1 transition-colors ${
                      emailMode === "register"
                        ? "border-white font-medium text-white"
                        : "border-transparent text-zinc-500 hover:text-zinc-300"
                    }`}
                  >
                    Create account
                  </button>
                </div>

                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="h-9 w-full rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                />
                <input
                  type="password"
                  required
                  minLength={6}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password (min 6 characters)"
                  className="h-9 w-full rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={emailLoading}
                  className="inline-flex h-9 w-full items-center justify-center rounded-lg border border-white/15 bg-[#141417] text-xs font-medium text-white transition-colors hover:border-white/30 disabled:opacity-50"
                >
                  {emailLoading
                    ? "Signing in..."
                    : emailMode === "register"
                    ? "Create account (10 monthly scans)"
                    : "Sign in with email"}
                </button>
              </form>
            )}
          </div>
        </div>
      </FadeContent>
    </div>
  );
}
