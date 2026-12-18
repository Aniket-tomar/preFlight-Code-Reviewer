"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { motion } from "motion/react";
import { ArrowRight, Check, Terminal } from "lucide-react";
import { BreakItShowcase } from "@/components/BreakItShowcase";
import { FractureCube3D } from "@/components/FractureCube3D";
import { MorphNav } from "@/components/MorphNav";
import { PreflightLogo } from "@/components/PreflightLogo";
import { consumeAuthTokenFromHash } from "@/lib/api";

const CLI_SNIPPET = 'uvx preflight-audit scan . --context "Multi-tenant SaaS API"';

export default function LandingPage() {
  const router = useRouter();
  const [copied, setCopied] = useState(false);
  const [fractured, setFractured] = useState(false);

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

  const handleCopyCli = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(CLI_SNIPPET);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  }, []);

  const toggleFracture = useCallback(() => {
    setFractured((v) => !v);
  }, []);

  // Keyboard-first navigation inspired by Resend (A = Audit, D = Demo, B = Break 3D Cube, C = Copy CLI)
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;

      const key = e.key.toLowerCase();
      if (key === "b") {
        e.preventDefault();
        setFractured((v) => !v);
      } else if (key === "a") {
        router.push("/audit");
      } else if (key === "d") {
        router.push("/audit?demo=vulnerable-vibe-saas");
      } else if (key === "c") {
        void handleCopyCli();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [router, handleCopyCli]);

  return (
    <div className="relative min-h-screen overflow-x-hidden bg-black text-zinc-100">
      {/* Resend-inspired pure black ambient geometry: diagonal floor reflection beam & subtle top specular wash */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 overflow-hidden"
      >
        <div className="absolute -top-44 right-[-10%] h-[640px] w-[780px] rounded-full bg-[radial-gradient(circle,rgba(255,255,255,0.055)_0%,transparent_68%)]" />
        <div
          className="absolute top-[52vh] left-[-15%] h-[220px] w-[135%] -rotate-[11deg] bg-[linear-gradient(180deg,rgba(255,255,255,0.045)_0%,rgba(255,255,255,0.008)_38%,transparent_100%)] blur-xl"
        />
      </div>

      <MorphNav onCopyCli={() => void handleCopyCli()} />

      {/* Asymmetric Split Hero (Editorial Serif Left + Interactive 3D Obsidian Monolith Right) */}
      <section className="relative z-10 mx-auto flex min-h-screen max-w-[1320px] items-center px-6 pt-24 pb-16">
        <div className="grid w-full items-center gap-12 lg:grid-cols-[1.05fr_0.95fr] lg:gap-8">
          {/* Left Text Column */}
          <div className="max-w-xl">
            <motion.div
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, ease: [0.22, 1, 0.36, 1] }}
            >
              <div className="mb-6 inline-flex items-center gap-2.5 rounded-full border border-white/10 bg-white/[0.03] px-3.5 py-1 text-xs text-zinc-300">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                <span>Code-to-live pre-ship stress auditor</span>
              </div>

              <h1 className="font-serif text-5xl font-normal leading-[0.99] tracking-[-0.025em] text-white sm:text-7xl lg:text-[5.15rem]">
                Break it before
                <br />
                they do
              </h1>
            </motion.div>

            <motion.p
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, delay: 0.1, ease: [0.22, 1, 0.36, 1] }}
              className="mt-6 max-w-lg text-base leading-7 text-zinc-400 sm:text-[17px]"
            >
              Is your vibe-coded project safe to ship? Map subsystem blast radius, catch leaked secrets, SQL injection, and unsigned webhooks, and generate agent-ready fixes in seconds.
            </motion.p>

            <motion.div
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, delay: 0.18, ease: [0.22, 1, 0.36, 1] }}
              className="mt-9 flex flex-wrap items-center gap-4"
            >
              <Link
                href="/audit"
                data-cursor="Launch auditor"
                data-cursor-key="A"
                className="obsidian-pill group inline-flex h-11 items-center gap-2.5 rounded-full px-6 text-sm font-medium text-white transition-colors"
              >
                <span>Get started</span>
                <ArrowRight
                  className="h-4 w-4 text-zinc-300 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:text-white"
                  strokeWidth={1.7}
                />
              </Link>

              <button
                type="button"
                onClick={() => void handleCopyCli()}
                data-cursor="Copy CLI command"
                data-cursor-key="C"
                className="inline-flex h-11 items-center gap-2 rounded-full px-3 text-sm text-zinc-400 transition-colors hover:text-white"
              >
                {copied ? (
                  <>
                    <Check className="h-4 w-4 text-emerald-400" strokeWidth={1.8} />
                    <span className="text-white">Copied setup command</span>
                  </>
                ) : (
                  <>
                    <Terminal className="h-4 w-4 text-zinc-500" strokeWidth={1.6} />
                    <span>Setup CLI</span>
                  </>
                )}
              </button>
            </motion.div>

            {/* Subtle keyboard shortcut legend */}
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ duration: 0.6, delay: 0.32 }}
              className="mt-10 hidden items-center gap-5 text-xs text-zinc-500 sm:flex"
            >
              <span className="inline-flex items-center gap-1.5">
                <kbd className="rounded border border-white/12 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                  A
                </kbd>
                <span>Open auditor</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <kbd className="rounded border border-white/12 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                  B
                </kbd>
                <span>Fracture 3D core</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <kbd className="rounded border border-white/12 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                  D
                </kbd>
                <span>1-click vulnerable demo</span>
              </span>
            </motion.div>
          </div>

          {/* Right Interactive 3D Obsidian Monolith */}
          <motion.div
            initial={{ opacity: 0, scale: 0.94 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.75, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
            className="flex items-center justify-center"
          >
            <FractureCube3D fractured={fractured} onToggleFracture={toggleFracture} />
          </motion.div>
        </div>
      </section>

      <BreakItShowcase
        cliSnippet={CLI_SNIPPET}
        copied={copied}
        onCopyCli={() => void handleCopyCli()}
      />

      <footer className="relative z-10 border-t border-white/[0.07] py-10">
        <div className="mx-auto flex max-w-[1320px] flex-wrap items-center justify-between gap-4 px-6 text-xs text-zinc-500">
          <PreflightLogo size={20} withWordmark wordmarkClassName="text-sm font-semibold tracking-tight text-zinc-200" />
          <div className="flex items-center gap-6">
            <Link href="/audit" className="transition-colors hover:text-zinc-200">
              Workspace
            </Link>
            <Link href="/audit?demo=vulnerable-vibe-saas" className="transition-colors hover:text-zinc-200">
              Sample Demo
            </Link>
            <span>Read-only pre-ship verification</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
