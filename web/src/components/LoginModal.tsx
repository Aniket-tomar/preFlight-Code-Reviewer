"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Loader2, X } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { getAuthMe, loginAsGuest, loginEmail, openGitHubLogin, registerEmail } from "@/lib/api";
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
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [githubLoading, setGithubLoading] = useState(false);
  const [emailLoading, setEmailLoading] = useState(false);
  const [guestLoading, setGuestLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open || !canDismiss) return;
    function handleKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, canDismiss, onClose]);

  if (!open) return null;

  const busy = githubLoading || emailLoading || guestLoading;
  const visibleError = error || initialError;

  async function handleGitHubLogin() {
    setError("");
    setGithubLoading(true);
    try {
      await openGitHubLogin();
      const me = await getAuthMe();
      if (!me.user || !me.usage) {
        throw new Error("GitHub sign-in completed, but session could not be loaded.");
      }
      onAuthenticated({ user: me.user, usage: me.usage });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "GitHub sign-in failed");
    } finally {
      setGithubLoading(false);
    }
  }

  async function handleEmailSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setEmailLoading(true);
    try {
      const res =
        mode === "register"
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

  async function handleContinueGuest() {
    setError("");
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
      <FadeContent trigger="mount" duration={0.2} className="w-full max-w-sm">
        <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-6">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2
                id="login-modal-title"
                className="text-lg font-medium tracking-[-0.01em] text-white"
              >
                {mode === "register" ? "Create your account" : "Sign in to Preflight"}
              </h2>
              <p className="mt-1 text-xs text-zinc-400">
                Audit your repositories before you ship.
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

          <div className="mt-5">
            <button
              type="button"
              disabled={!githubOAuthEnabled || busy}
              onClick={() => void handleGitHubLogin()}
              className="flex h-10 w-full items-center justify-center gap-2.5 rounded-lg bg-white px-4 text-sm font-medium text-black transition-colors hover:bg-zinc-200 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {githubLoading ? (
                <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.75} />
              ) : (
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                  <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
                </svg>
              )}
              <span>{githubLoading ? "Waiting for GitHub…" : "Continue with GitHub"}</span>
            </button>
            {!githubOAuthEnabled && (
              <p className="mt-1.5 text-center text-[11px] text-zinc-500">
                GitHub sign-in isn&apos;t set up on this server yet.
              </p>
            )}
          </div>

          <div className="my-5 flex items-center gap-3 text-xs text-zinc-500">
            <div className="h-px flex-1 bg-white/10" />
            <span>or</span>
            <div className="h-px flex-1 bg-white/10" />
          </div>

          <form onSubmit={handleEmailSubmit} className="space-y-3">
            <div>
              <label htmlFor="login-email" className="mb-1.5 block text-xs text-zinc-300">
                Email
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="h-9 w-full rounded-lg border border-white/12 bg-black px-3 text-sm text-zinc-100 placeholder-zinc-500 focus:border-white/30 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="mb-1.5 block text-xs text-zinc-300">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                required
                minLength={6}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Min 6 characters"
                className="h-9 w-full rounded-lg border border-white/12 bg-black px-3 text-sm text-zinc-100 placeholder-zinc-500 focus:border-white/30 focus:outline-none"
              />
            </div>

            {visibleError && (
              <div className="rounded-lg border border-red-900/60 bg-red-950/20 px-3 py-2 text-xs text-red-300">
                {visibleError}
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="inline-flex h-9 w-full items-center justify-center gap-2 rounded-lg border border-white/15 bg-[#141417] text-sm font-medium text-white transition-colors hover:border-white/30 disabled:opacity-50"
            >
              {emailLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.75} />}
              <span>{mode === "register" ? "Create account" : "Sign in"}</span>
            </button>
          </form>

          <p className="mt-4 text-center text-xs text-zinc-400">
            {mode === "login" ? (
              <>
                Don&apos;t have an account?{" "}
                <button
                  type="button"
                  onClick={() => {
                    setMode("register");
                    setError("");
                  }}
                  className="font-medium text-white underline underline-offset-4 hover:text-zinc-200"
                >
                  Create one
                </button>
              </>
            ) : (
              <>
                Already have an account?{" "}
                <button
                  type="button"
                  onClick={() => {
                    setMode("login");
                    setError("");
                  }}
                  className="font-medium text-white underline underline-offset-4 hover:text-zinc-200"
                >
                  Sign in
                </button>
              </>
            )}
          </p>

          <div className="mt-4 border-t border-white/10 pt-3 text-center">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleContinueGuest()}
              className="text-xs text-zinc-400 transition-colors hover:text-white disabled:opacity-50"
            >
              {guestLoading ? "Starting guest session…" : "Continue as guest (3 free scans)"}
            </button>
          </div>
        </div>
      </FadeContent>
    </div>
  );
}
