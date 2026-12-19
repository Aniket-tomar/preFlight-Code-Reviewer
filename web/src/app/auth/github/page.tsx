"use client";

import { useEffect } from "react";
import { GITHUB_AUTH_CHANNEL, setAuthToken } from "@/lib/api";

export default function GitHubCallbackPage() {
  useEffect(() => {
    const hashParams = new URLSearchParams((window.location.hash || "").replace(/^#/, ""));
    const searchParams = new URLSearchParams(window.location.search || "");
    const rawToken = hashParams.get("token")?.trim() || "";
    const token = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(rawToken) ? rawToken : "";
    const error =
      searchParams.get("oauth_error")?.trim() ||
      (rawToken && !token ? "Invalid session token format received from GitHub sign-in." : "");

    const msg = token
      ? { type: "preflight:github-auth", token }
      : { type: "preflight:github-auth", error: error || "GitHub sign-in did not complete." };

    try {
      if (typeof BroadcastChannel !== "undefined") {
        const channel = new BroadcastChannel(GITHUB_AUTH_CHANNEL);
        channel.postMessage(msg);
        channel.close();
      }
    } catch {
      // Ignore BroadcastChannel errors
    }

    try {
      if (window.opener) {
        window.opener.postMessage(msg, window.location.origin);
      }
    } catch {
      // Ignore postMessage errors when COOP isolates opener
    }

    try {
      window.close();
    } catch {
      // Ignore close failures in non-popup contexts
    }

    const fallbackTimer = window.setTimeout(() => {
      if (token) {
        setAuthToken(token);
        window.location.replace("/audit");
      } else {
        window.location.replace(`/audit?oauth_error=${encodeURIComponent(msg.error || "GitHub sign-in failed.")}`);
      }
    }, 400);

    return () => window.clearTimeout(fallbackTimer);
  }, []);

  return (
    <div className="flex min-h-screen items-center justify-center bg-black px-4 text-xs text-zinc-400">
      Finishing GitHub sign-in…
    </div>
  );
}
