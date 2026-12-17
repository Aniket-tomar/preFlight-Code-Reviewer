"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, Check, Copy } from "lucide-react";
import AnimatedContent from "@/components/AnimatedContent";
import { FlowingField } from "@/components/FlowingField";
import { PreflightLogo } from "@/components/PreflightLogo";
import { consumeAuthTokenFromHash } from "@/lib/api";

const CLI_SNIPPET = "uvx preflight-audit scan . --context \"Describe what your app does\"";

export default function LandingPage() {
  const router = useRouter();
  const [copied, setCopied] = useState(false);

  // Consume #token=... from GitHub OAuth callback (or forward oauth_error) directly into /audit.
  useEffect(() => {
    if (typeof window === "undefined") return;
    if (window.location.hash.includes("token=")) {
      consumeAuthTokenFromHash();
      router.replace("/audit");
      return;
    }
    if (window.location.search.includes("oauth_error=")) {
      router.replace(`/audit${window.location.search}`);
    }
  }, [router]);

  async function handleCopyCli() {
    try {
      await navigator.clipboard.writeText(CLI_SNIPPET);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#13111c] text-zinc-100">
      {/* Subtle neutral depth highlight behind hero */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-[620px] bg-[radial-gradient(ellipse_75%_55%_at_50%_26%,rgba(255,255,255,0.035),transparent_78%)]"
      />

      {/* Centered Hero Section with Flowing Dot-Terrain Background */}
      <section className="relative z-10 flex min-h-screen flex-col items-center justify-center px-6 py-16">
        <div className="pointer-events-none absolute inset-0">
          <FlowingField />
          <div className="absolute inset-0 bg-gradient-to-b from-transparent via-transparent to-[#12101b]" />
        </div>

        <div className="relative z-10 mx-auto flex max-w-4xl flex-col items-center text-center">
          <AnimatedContent trigger="mount" distance={22} duration={0.7}>
            <div className="animate-float-slow flex flex-col items-center">
              <div className="mb-6 inline-flex items-center gap-3 rounded-full border border-white/10 bg-[#0f0d1a]/85 px-4 py-1.5 backdrop-blur-sm">
                <PreflightLogo size={24} />
                <span className="text-sm font-medium tracking-tight text-white">Preflight</span>
                <span className="text-xs text-zinc-500">·</span>
                <span className="text-xs text-zinc-300">Pre-Ship Auditor</span>
              </div>

              <h1 className="font-serif text-5xl font-medium leading-[1.03] tracking-[-0.02em] text-white sm:text-7xl md:text-[5.5rem]">
                Is your vibe-coded
                <br />
                <span className="text-zinc-200">project safe?</span>
              </h1>
            </div>
          </AnimatedContent>

          <AnimatedContent trigger="mount" distance={18} duration={0.7} delay={0.12}>
            <p className="mt-6 max-w-xl text-base leading-relaxed text-zinc-400 sm:text-lg">
              Audit AI-generated repos in seconds on Preflight. Map your codebase, catch leaked secrets &amp; production bugs, and verify live routes before shipping.
            </p>
          </AnimatedContent>

          <AnimatedContent trigger="mount" distance={16} duration={0.7} delay={0.22}>
            <div className="mt-9 flex flex-wrap items-center justify-center gap-3">
              <Link
                href="/audit"
                className="group inline-flex h-11 items-center gap-2.5 rounded-lg bg-[#5c487d] px-6 text-sm font-medium text-white transition-all duration-200 hover:-translate-y-0.5 hover:bg-[#6b5590] active:translate-y-0"
              >
                <span>Let&apos;s go</span>
                <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-0.5" strokeWidth={2} />
              </Link>

              <button
                type="button"
                onClick={() => void handleCopyCli()}
                className="inline-flex h-11 items-center gap-2 rounded-lg border border-white/15 bg-[#0f0d1a] px-5 text-sm font-medium text-zinc-200 transition-colors hover:border-white/30 hover:bg-[#191626] hover:text-white"
              >
                {copied ? (
                  <>
                    <Check className="h-4 w-4 text-[#10b981]" strokeWidth={2} />
                    <span>Copied CLI</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4 text-zinc-400" strokeWidth={1.8} />
                    <span>Copy CLI scan</span>
                  </>
                )}
              </button>
            </div>
          </AnimatedContent>
        </div>
      </section>
    </div>
  );
}
