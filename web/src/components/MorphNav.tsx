"use client";

import { useState } from "react";
import Link from "next/link";
import { AnimatePresence, motion } from "motion/react";
import { ArrowUpRight, ChevronDown, Cpu, FileCode2, GitPullRequest, Layers, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";
import { PreflightLogo } from "@/components/PreflightLogo";

type MenuKey = "capabilities" | "engine" | "demos" | null;

/**
 * Resend-inspired pure black top navigation with spring-morphing mega-popovers,
 * embedded micro-illustrations, and keyboard shortcut cursor hints.
 */
export function MorphNav({ onCopyCli }: { onCopyCli?: () => void }) {
  const [openMenu, setOpenMenu] = useState<MenuKey>(null);

  return (
    <header
      onMouseLeave={() => setOpenMenu(null)}
      className="fixed inset-x-0 top-0 z-40 border-b border-white/[0.06] bg-black/75 backdrop-blur-xl"
    >
      <div className="mx-auto flex h-16 max-w-[1320px] items-center justify-between px-6">
        <Link
          href="/"
          data-cursor="preFlight home"
          className="inline-flex items-center gap-2.5 text-white transition-opacity hover:opacity-90"
        >
          <PreflightLogo size={25} withWordmark />
        </Link>

        {/* Center morphing triggers */}
        <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
          {(
            [
              ["capabilities", "Capabilities"],
              ["engine", "Stress Engine"],
              ["demos", "Live Demos"],
            ] as const
          ).map(([key, label]) => {
            const active = openMenu === key;
            return (
              <button
                key={key}
                type="button"
                onMouseEnter={() => setOpenMenu(key)}
                onFocus={() => setOpenMenu(key)}
                onClick={() => setOpenMenu(active ? null : key)}
                className={`relative inline-flex h-9 items-center gap-1.5 rounded-full px-3.5 text-[13px] transition-colors ${
                  active ? "text-white" : "text-zinc-400 hover:text-zinc-100"
                }`}
              >
                {active && (
                  <motion.span
                    layoutId="morph-nav-pill"
                    transition={{ type: "spring", stiffness: 460, damping: 34 }}
                    className="absolute inset-0 rounded-full bg-white/[0.07]"
                  />
                )}
                <span className="relative z-10">{label}</span>
                <ChevronDown
                  className={`relative z-10 h-3.5 w-3.5 transition-transform duration-200 ${
                    active ? "rotate-180 text-white" : "text-zinc-500"
                  }`}
                  strokeWidth={1.6}
                />
              </button>
            );
          })}

          <a
            href="#stress-lab"
            onMouseEnter={() => setOpenMenu(null)}
            data-cursor="Interactive lab"
            className="inline-flex h-9 items-center rounded-full px-3.5 text-[13px] text-zinc-400 transition-colors hover:text-zinc-100"
          >
            Stress Lab
          </a>

          {onCopyCli && (
            <button
              type="button"
              onMouseEnter={() => setOpenMenu(null)}
              onClick={onCopyCli}
              data-cursor="Copy CLI command"
              data-cursor-key="C"
              className="inline-flex h-9 items-center rounded-full px-3.5 text-[13px] text-zinc-400 transition-colors hover:text-zinc-100"
            >
              CLI
            </button>
          )}
        </nav>

        {/* Right actions */}
        <div className="flex items-center gap-4">
          <Link
            href="/account"
            data-cursor="Account & usage"
            className="hidden text-[13px] font-medium text-zinc-400 transition-colors hover:text-white sm:inline-block"
          >
            Account
          </Link>
          <Link
            href="/audit"
            data-cursor="Launch auditor"
            data-cursor-key="A"
            className="obsidian-pill inline-flex h-9 items-center gap-1.5 rounded-full px-4 text-[13px] font-medium text-white transition-colors"
          >
            <span>Get started</span>
          </Link>
        </div>
      </div>

      {/* Floating Morphing Mega-Popover */}
      <AnimatePresence>
        {openMenu && (
          <div className="pointer-events-none absolute inset-x-0 top-full flex justify-center pt-2.5">
            <motion.div
              key="mega-shell"
              layout
              initial={{ opacity: 0, y: -6, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -6, scale: 0.98 }}
              transition={{ type: "spring", stiffness: 440, damping: 32 }}
              className="obsidian-card pointer-events-auto mx-6 w-full max-w-[680px] overflow-hidden rounded-2xl p-4 backdrop-blur-2xl"
            >
              {openMenu === "capabilities" && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ duration: 0.16 }}
                  className="grid gap-4 sm:grid-cols-[1.15fr_1fr]"
                >
                  <div className="grid grid-cols-2 gap-1.5">
                    {[
                      { icon: FileCode2, title: "AST & SAST", desc: "SQLi, NoSQLi, SSRF, XSS sinks" },
                      { icon: Layers, title: "Topology Graph", desc: "8 subsystems & blast radius" },
                      { icon: ShieldAlert, title: "SaaS Hardening", desc: "HMAC webhooks & tenant scope" },
                      { icon: Cpu, title: "OSV.dev Sweep", desc: "Live CVE dependency checks" },
                      { icon: GitPullRequest, title: "Commit Diffing", desc: "Regression gates across scans" },
                      { icon: Terminal, title: "Agent Fix Prompts", desc: "Advisory remediation briefs" },
                    ].map((item) => (
                      <Link
                        key={item.title}
                        href="/audit"
                        className="group rounded-xl p-2.5 transition-colors hover:bg-white/[0.05]"
                      >
                        <div className="flex items-center gap-2 text-xs font-medium text-zinc-100">
                          <item.icon className="h-3.5 w-3.5 text-zinc-400 transition-colors group-hover:text-white" strokeWidth={1.5} />
                          <span>{item.title}</span>
                        </div>
                        <p className="mt-1 text-[11px] leading-4 text-zinc-500">{item.desc}</p>
                      </Link>
                    ))}
                  </div>

                  {/* Tactile hardware mini-cards like Resend Features dropdown */}
                  <div className="flex flex-col gap-2.5">
                    <Link
                      href="/audit"
                      className="group relative flex flex-1 flex-col justify-between overflow-hidden rounded-xl border border-white/[0.08] bg-[#070709] p-3.5 transition-colors hover:border-white/20"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-white">Architecture Graph</span>
                        <ArrowUpRight className="h-3.5 w-3.5 text-zinc-500 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-white" />
                      </div>
                      <svg viewBox="0 0 180 48" className="mt-2 h-11 w-full" aria-hidden="true">
                        <path d="M22 24 L84 12 M22 24 L84 36 M84 12 L154 24 M84 36 L154 24" stroke="rgba(255,255,255,0.16)" strokeWidth="1.2" fill="none" />
                        <circle cx="22" cy="24" r="5" fill="#18181b" stroke="rgba(255,255,255,0.45)" strokeWidth="1.2" />
                        <circle cx="84" cy="12" r="5" fill="#18181b" stroke="#f87171" strokeWidth="1.2" />
                        <circle cx="84" cy="36" r="5" fill="#18181b" stroke="#34d399" strokeWidth="1.2" />
                        <circle cx="154" cy="24" r="5" fill="#18181b" stroke="rgba(255,255,255,0.45)" strokeWidth="1.2" />
                      </svg>
                    </Link>

                    <Link
                      href="/audit"
                      className="group relative flex flex-1 flex-col justify-between overflow-hidden rounded-xl border border-white/[0.08] bg-[#070709] p-3.5 transition-colors hover:border-white/20"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-white">CI Release Gate</span>
                        <span className="font-mono text-[10px] text-emerald-400">fail-under 75</span>
                      </div>
                      <div className="mt-2 rounded border border-white/[0.06] bg-black px-2.5 py-1.5 font-mono text-[10px] text-zinc-400">
                        preflight scan . --fail-under 75
                      </div>
                    </Link>
                  </div>
                </motion.div>
              )}

              {openMenu === "engine" && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ duration: 0.16 }}
                  className="grid gap-4 sm:grid-cols-[0.9fr_1.3fr]"
                >
                  <div className="space-y-1.5 py-1">
                    <div className="px-2 text-[11px] font-medium text-zinc-500">Verification pipeline</div>
                    {[
                      ["Deterministic AST first", "Zero hallucinated line numbers"],
                      ["Two-pass LangChain triage", "Filters false positives with context"],
                      ["Read-only guarantee", "Never mutates your repository"],
                    ].map(([t, d]) => (
                      <div key={t} className="rounded-lg px-2 py-1.5">
                        <div className="text-xs font-medium text-zinc-200">{t}</div>
                        <div className="text-[11px] text-zinc-500">{d}</div>
                      </div>
                    ))}
                  </div>

                  {/* Resend Enterprise-inspired mini chart card */}
                  <Link
                    href="/audit"
                    className="group flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#070709] p-4 transition-colors hover:border-white/20"
                  >
                    <div className="flex items-start justify-between">
                      <div>
                        <div className="text-xs font-medium text-white">From vibe draft to flight-ready</div>
                        <div className="mt-0.5 text-[11px] text-zinc-500">Readiness trajectory across 3 commits</div>
                      </div>
                      <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-400 tabular-nums">
                        41 → 98
                      </span>
                    </div>

                    <svg viewBox="0 0 280 86" className="mt-3 h-20 w-full" aria-hidden="true">
                      <defs>
                        <linearGradient id="navChartFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.18" />
                          <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
                        </linearGradient>
                      </defs>
                      <line x1="0" y1="22" x2="280" y2="22" stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" />
                      <line x1="0" y1="54" x2="280" y2="54" stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" />
                      <path
                        d="M6 72 C 58 68, 86 58, 132 46 C 178 34, 216 16, 274 10 L 274 84 L 6 84 Z"
                        fill="url(#navChartFill)"
                      />
                      <path
                        d="M6 72 C 58 68, 86 58, 132 46 C 178 34, 216 16, 274 10"
                        fill="none"
                        stroke="#ffffff"
                        strokeWidth="1.6"
                      />
                      <circle cx="274" cy="10" r="3" fill="#34d399" />
                    </svg>
                  </Link>
                </motion.div>
              )}

              {openMenu === "demos" && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ duration: 0.16 }}
                  className="grid gap-3 sm:grid-cols-2"
                >
                  <Link
                    href="/audit?demo=vulnerable-vibe-saas"
                    data-cursor="Run broken demo"
                    className="group rounded-xl border border-white/[0.08] bg-[#070709] p-4 transition-colors hover:border-red-500/40"
                  >
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-2 text-xs font-medium text-white">
                        <ShieldAlert className="h-3.5 w-3.5 text-red-400" strokeWidth={1.6} />
                        <span>Vulnerable Vibe-Coded SaaS</span>
                      </span>
                      <span className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] text-red-300">
                        NOT_READY
                      </span>
                    </div>
                    <p className="mt-2 text-[11px] leading-4 text-zinc-400">
                      1-click audit on a deliberately broken FastAPI + React SaaS with leaked keys, SQLi, and unsigned Stripe webhooks.
                    </p>
                  </Link>

                  <Link
                    href="/audit?demo=production-ready-api"
                    data-cursor="Run clean demo"
                    className="group rounded-xl border border-white/[0.08] bg-[#070709] p-4 transition-colors hover:border-emerald-500/40"
                  >
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-2 text-xs font-medium text-white">
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" strokeWidth={1.6} />
                        <span>Production-Ready FastAPI</span>
                      </span>
                      <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-400">
                        READY
                      </span>
                    </div>
                    <p className="mt-2 text-[11px] leading-4 text-zinc-400">
                      1-click baseline audit on a hardened service with HMAC webhooks, non-root Docker, pinned deps, and health checks.
                    </p>
                  </Link>
                </motion.div>
              )}
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </header>
  );
}
