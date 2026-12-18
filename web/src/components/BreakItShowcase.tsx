"use client";

import { useState, type MouseEvent, type ReactNode } from "react";
import Link from "next/link";
import { motion } from "motion/react";
import {
  ArrowRight,
  Check,
  Copy,
  FileCode2,
  GitBranch,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";

/**
 * Floating machined obsidian card with cursor-tracking radial border spotlight.
 */
function SpotlightCard({
  children,
  className = "",
  cursorLabel,
}: {
  children: ReactNode;
  className?: string;
  cursorLabel?: string;
}) {
  const [coords, setCoords] = useState({ x: -200, y: -200, hovered: false });

  function handleMove(e: MouseEvent<HTMLDivElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    setCoords({
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
      hovered: true,
    });
  }

  return (
    <div
      onMouseMove={handleMove}
      onMouseLeave={() => setCoords((c) => ({ ...c, hovered: false }))}
      data-cursor={cursorLabel}
      className={`obsidian-card relative overflow-hidden rounded-2xl transition-transform duration-300 ease-out ${className}`}
    >
      {/* Dynamic cursor-tracked specular sheen */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 transition-opacity duration-300"
        style={{
          opacity: coords.hovered ? 1 : 0,
          background: `radial-gradient(420px circle at ${coords.x}px ${coords.y}px, rgba(255,255,255,0.075), transparent 65%)`,
        }}
      />
      <div className="relative z-10 h-full">{children}</div>
    </div>
  );
}

const SUBSYSTEM_NODES = [
  {
    id: "auth",
    label: "Auth & Session",
    x: 72,
    y: 44,
    rule: "PY-WEAK-HASH · JWT_SECRET",
    detail: "Catches hardcoded JWT secrets, MD5 password hashing, and cookies missing HttpOnly/Secure.",
    critical: true,
  },
  {
    id: "api",
    label: "API & Webhooks",
    x: 190,
    y: 44,
    rule: "SEC-WEBHOOK-NO-SIGNATURE",
    detail: "Detects payment & event webhook endpoints accepting forged JSON without HMAC verification.",
    critical: true,
  },
  {
    id: "db",
    label: "Database Layer",
    x: 306,
    y: 44,
    rule: "PY-SQL-INJECTION · TENANT-SCOPE",
    detail: "Flags dynamic f-string SQL queries, unbounded SELECTs, and multi-tenant queries missing organization_id.",
    critical: true,
  },
  {
    id: "ui",
    label: "Frontend UI",
    x: 130,
    y: 122,
    rule: "JS-XSS-DANGEROUS-HTML",
    detail: "Traces raw HTML injection sinks and leaked client-side secret environment variables.",
    critical: false,
  },
  {
    id: "infra",
    label: "Docker & Infra",
    x: 250,
    y: 122,
    rule: "CFG-COMMITTED-ENV · DOCKER-ROOT",
    detail: "Audits committed .env credentials, root containers, unpinned tags, and missing /health endpoints.",
    critical: false,
  },
] as const;

export function BreakItShowcase({
  cliSnippet,
  copied,
  onCopyCli,
}: {
  cliSnippet: string;
  copied: boolean;
  onCopyCli: () => void;
}) {
  // Interactive Instrument 1: Webhook Forgery Simulator
  const [hmacArmed, setHmacArmed] = useState(false);

  // Interactive Instrument 2: Blast Radius Node Inspector
  const [activeNodeId, setActiveNodeId] = useState<string>("api");
  const activeNode = SUBSYSTEM_NODES.find((n) => n.id === activeNodeId) ?? SUBSYSTEM_NODES[1];

  // Interactive Instrument 3: Vibe Draft vs Hardened Release toggle
  const [hardenedCommit, setHardenedCommit] = useState(false);

  return (
    <div className="relative z-10 space-y-32 pb-28">
      {/* Telemetry Divider Strip */}
      <div className="mx-auto max-w-[1320px] px-6">
        <div className="grid grid-cols-2 gap-6 border-y border-white/[0.07] py-7 sm:grid-cols-4">
          {[
            ["40+ AST & SAST rules", "Python, TypeScript, Docker & env"],
            ["OSV.dev CVE sweep", "Zero-config lockfile auditing"],
            ["2-pass LangChain triage", "Context-aware false-positive filter"],
            ["Read-only execution", "Advisory diffs, zero repo mutation"],
          ].map(([metric, caption]) => (
            <div key={metric} className="space-y-1">
              <div className="font-mono text-sm font-medium text-white tabular-nums">{metric}</div>
              <div className="text-xs text-zinc-500">{caption}</div>
            </div>
          ))}
        </div>
      </div>

      {/* SECTION 1: Interactive "Break It Till You Make It" Stress Lab */}
      <section id="stress-lab" className="mx-auto max-w-[1320px] px-6">
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: "-80px" }}
          transition={{ duration: 0.55, ease: [0.22, 1, 0.36, 1] }}
          className="max-w-2xl space-y-3"
        >
          <div className="font-mono text-xs text-zinc-500">01 / Adversarial stress lab</div>
          <h2 className="font-serif text-4xl font-normal tracking-[-0.02em] leading-[1.08] text-white sm:text-5xl">
            Break it till you make it
          </h2>
          <p className="text-sm leading-6 text-zinc-400 sm:text-base">
            AI coding agents ship features in minutes—and silently ship unsigned webhooks, unpinned packages, and SQL string interpolation with them. Interact with three real failure modes preFlight catches before deploy.
          </p>
        </motion.div>

        <div className="mt-12 grid gap-6 lg:grid-cols-3">
          {/* Card 1: Forged Webhook Simulator */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, margin: "-60px" }}
            transition={{ duration: 0.5, delay: 0.04, ease: [0.22, 1, 0.36, 1] }}
          >
            <SpotlightCard className="flex h-full flex-col justify-between p-6">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-zinc-500">VECTOR 01 · WEBHOOKS</span>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] tabular-nums ${
                      hmacArmed
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : "border-red-500/30 bg-red-500/10 text-red-300"
                    }`}
                  >
                    {hmacArmed ? "401 DEFLECTED" : "200 FORGED BREACH"}
                  </span>
                </div>
                <h3 className="mt-3 text-base font-medium text-white">
                  Unsigned payment webhook
                </h3>
                <p className="mt-1.5 text-xs leading-5 text-zinc-400">
                  Test what happens when an attacker sends a forged JSON credit event to <code className="text-zinc-200">/billing/webhook</code>.
                </p>

                {/* Animated SVG packet gate illustration */}
                <div className="mt-5 rounded-xl border border-white/[0.07] bg-black/80 p-4">
                  <svg viewBox="0 0 320 116" className="h-28 w-full" aria-hidden="true">
                    {/* Grid */}
                    <line x1="160" y1="10" x2="160" y2="106" stroke={hmacArmed ? "#34d399" : "rgba(255,255,255,0.14)"} strokeWidth="1.5" strokeDasharray={hmacArmed ? "none" : "4 4"} />
                    {/* Attacker node */}
                    <rect x="12" y="40" width="76" height="36" rx="7" fill="#0d0d10" stroke="rgba(255,255,255,0.16)" />
                    <text x="50" y="56" textAnchor="middle" fill="#e4e4e7" fontSize="9" fontFamily="monospace">POST /hook</text>
                    <text x="50" y="68" textAnchor="middle" fill="#f87171" fontSize="8" fontFamily="monospace">forged JSON</text>

                    {/* Gate shield */}
                    <circle
                      cx="160"
                      cy="58"
                      r="16"
                      fill="#09090b"
                      stroke={hmacArmed ? "#34d399" : "#f87171"}
                      strokeWidth="1.5"
                    />
                    <text x="160" y="61" textAnchor="middle" fill={hmacArmed ? "#34d399" : "#f87171"} fontSize="8.5" fontFamily="monospace">
                      {hmacArmed ? "HMAC" : "OPEN"}
                    </text>

                    {/* Database ledger node */}
                    <rect x="228" y="40" width="80" height="36" rx="7" fill="#0d0d10" stroke={hmacArmed ? "rgba(255,255,255,0.16)" : "rgba(248,113,113,0.5)"} />
                    <text x="268" y="56" textAnchor="middle" fill="#e4e4e7" fontSize="9" fontFamily="monospace">credits_db</text>
                    <text x="268" y="68" textAnchor="middle" fill={hmacArmed ? "#34d399" : "#f87171"} fontSize="8" fontFamily="monospace">
                      {hmacArmed ? "untouched" : "+9999 leaked"}
                    </text>

                    {/* Animated packet trajectory */}
                    <motion.circle
                      key={hmacArmed ? "armed" : "open"}
                      r="4"
                      cy="58"
                      fill={hmacArmed ? "#34d399" : "#f87171"}
                      initial={{ cx: 92, opacity: 1 }}
                      animate={
                        hmacArmed
                          ? { cx: [92, 142, 118], opacity: [1, 1, 0] }
                          : { cx: [92, 224], opacity: [1, 1] }
                      }
                      transition={{ duration: 1.5, repeat: Infinity, ease: "easeInOut" }}
                    />
                  </svg>
                </div>
              </div>

              <div className="mt-5 flex items-center justify-between border-t border-white/[0.07] pt-4">
                <code className="text-[11px] text-zinc-500">SEC-WEBHOOK-NO-SIGNATURE</code>
                <button
                  type="button"
                  onClick={() => setHmacArmed((v) => !v)}
                  data-cursor={hmacArmed ? "Simulate breach" : "Arm HMAC guard"}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/15 bg-white/[0.06] px-3 text-xs font-medium text-white transition-colors hover:border-white/30 hover:bg-white/[0.12]"
                >
                  <Lock className="h-3 w-3" strokeWidth={1.6} />
                  <span>{hmacArmed ? "Break guard" : "Arm HMAC fix"}</span>
                </button>
              </div>
            </SpotlightCard>
          </motion.div>

          {/* Card 2: Interactive Blast-Radius Subsystem Map */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, margin: "-60px" }}
            transition={{ duration: 0.5, delay: 0.11, ease: [0.22, 1, 0.36, 1] }}
          >
            <SpotlightCard className="flex h-full flex-col justify-between p-6">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-zinc-500">VECTOR 02 · BLAST RADIUS</span>
                  <span className="font-mono text-[10px] text-zinc-400">Click node to probe</span>
                </div>
                <h3 className="mt-3 text-base font-medium text-white">
                  Subsystem attack-surface map
                </h3>
                <p className="mt-1.5 text-xs leading-5 text-zinc-400">
                  Groups every file across auth, API routes, database, UI, and Docker so you see where risks cluster.
                </p>

                <div className="mt-5 rounded-xl border border-white/[0.07] bg-black/80 p-3">
                  <svg viewBox="0 0 378 164" className="h-32 w-full">
                    {/* Connecting edges */}
                    <path
                      d="M72 44 L190 44 L306 44 M130 122 L190 44 L250 122 M72 44 L130 122"
                      stroke="rgba(255,255,255,0.12)"
                      strokeWidth="1.2"
                      fill="none"
                    />
                    {SUBSYSTEM_NODES.map((node) => {
                      const selected = node.id === activeNode.id;
                      return (
                        <g
                          key={node.id}
                          onClick={() => setActiveNodeId(node.id)}
                          className="cursor-pointer"
                        >
                          {selected && (
                            <circle
                              cx={node.x}
                              cy={node.y}
                              r="24"
                              fill="none"
                              stroke={node.critical ? "rgba(248,113,113,0.35)" : "rgba(255,255,255,0.28)"}
                              strokeWidth="1"
                            />
                          )}
                          <rect
                            x={node.x - 46}
                            y={node.y - 15}
                            width="92"
                            height="30"
                            rx="7"
                            fill={selected ? "#17171c" : "#0b0b0e"}
                            stroke={
                              selected
                                ? node.critical
                                  ? "#f87171"
                                  : "#ffffff"
                                : "rgba(255,255,255,0.14)"
                            }
                            strokeWidth={selected ? "1.4" : "1"}
                          />
                          <text
                            x={node.x}
                            y={node.y + 3}
                            textAnchor="middle"
                            fill={selected ? "#ffffff" : "#a1a1aa"}
                            fontSize="9.5"
                            fontFamily="sans-serif"
                          >
                            {node.label}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>
              </div>

              <div className="mt-4 rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
                <div className="font-mono text-[10px] text-amber-300">{activeNode.rule}</div>
                <p className="mt-1 text-[11px] leading-4 text-zinc-400">{activeNode.detail}</p>
              </div>
            </SpotlightCard>
          </motion.div>

          {/* Card 3: Commit Readiness Diff Morph */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, margin: "-60px" }}
            transition={{ duration: 0.5, delay: 0.18, ease: [0.22, 1, 0.36, 1] }}
          >
            <SpotlightCard className="flex h-full flex-col justify-between p-6">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-zinc-500">VECTOR 03 · RELEASE GATE</span>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] tabular-nums ${
                      hardenedCommit
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : "border-red-500/30 bg-red-500/10 text-red-300"
                    }`}
                  >
                    {hardenedCommit ? "READY · 98/100" : "NOT_READY · 41/100"}
                  </span>
                </div>
                <h3 className="mt-3 text-base font-medium text-white">
                  Deterministic readiness score
                </h3>
                <p className="mt-1.5 text-xs leading-5 text-zinc-400">
                  Compare commits side-by-side and verify every critical finding is closed before merging to main.
                </p>

                <div className="mt-5 space-y-3 rounded-xl border border-white/[0.07] bg-black/80 p-4">
                  {[
                    { label: "Security & Auth", before: 28, after: 100 },
                    { label: "Config & Docker", before: 45, after: 96 },
                    { label: "Dependencies (OSV)", before: 52, after: 100 },
                    { label: "Reliability & DB", before: 40, after: 95 },
                  ].map((row) => {
                    const val = hardenedCommit ? row.after : row.before;
                    return (
                      <div key={row.label} className="space-y-1.5">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="text-zinc-300">{row.label}</span>
                          <span className="font-mono text-zinc-400 tabular-nums">{val}/100</span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]">
                          <motion.div
                            animate={{ width: `${val}%` }}
                            transition={{ type: "spring", stiffness: 260, damping: 28 }}
                            className={`h-full rounded-full ${
                              hardenedCommit ? "bg-emerald-400" : "bg-red-400"
                            }`}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="mt-5 flex items-center justify-between border-t border-white/[0.07] pt-4">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-zinc-500">
                  <GitBranch className="h-3.5 w-3.5" strokeWidth={1.5} />
                  <span>{hardenedCommit ? "commit e84b20" : "commit a19f3c"}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setHardenedCommit((v) => !v)}
                  data-cursor={hardenedCommit ? "Inspect broken draft" : "Apply agent fixes"}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/15 bg-white/[0.06] px-3 text-xs font-medium text-white transition-colors hover:border-white/30 hover:bg-white/[0.12]"
                >
                  <Zap className="h-3 w-3" strokeWidth={1.6} />
                  <span>{hardenedCommit ? "View draft (41)" : "Harden commit (98)"}</span>
                </button>
              </div>
            </SpotlightCard>
          </motion.div>
        </div>
      </section>

      {/* SECTION 2: Floating Asymmetric Product Architecture Deck */}
      <section className="mx-auto max-w-[1320px] px-6">
        <div className="grid gap-6 lg:grid-cols-[1.35fr_0.95fr]">
          {/* Wide Live Terminal / 1-Click Evaluator Sandbox */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, margin: "-70px" }}
            transition={{ duration: 0.55, ease: [0.22, 1, 0.36, 1] }}
          >
            <SpotlightCard className="flex h-full flex-col justify-between p-7 sm:p-8">
              <div>
                <div className="font-mono text-xs text-zinc-500">02 / Instant verification sandbox</div>
                <h3 className="mt-2 font-serif text-3xl font-normal tracking-[-0.02em] text-white sm:text-4xl">
                  Test-fire preFlight in one click
                </h3>
                <p className="mt-2 max-w-xl text-sm leading-6 text-zinc-400">
                  No repository URL on hand? Launch a live audit against our built-in vulnerable SaaS fixture or hardened FastAPI service and inspect the full architecture graph, PDF bundle, and codebase Q&amp;A.
                </p>

                {/* Realistic audit console preview */}
                <div className="mt-6 overflow-hidden rounded-xl border border-white/[0.08] bg-[#050506]">
                  <div className="flex items-center justify-between border-b border-white/[0.07] px-4 py-2.5 text-[11px] font-mono text-zinc-500">
                    <span>vulnerable-vibe-saas-report/</span>
                    <span className="text-zinc-400">AST · OSV · LangChain</span>
                  </div>
                  <div className="divide-y divide-white/[0.05] px-4 py-2 font-mono text-xs">
                    {[
                      ["CRITICAL", "PY-SQL-INJECTION", "routes/orders.py:16", "text-red-400"],
                      ["HIGH", "SEC-WEBHOOK-NO-SIGNATURE", "routes/orders.py:21", "text-amber-300"],
                      ["HIGH", "CFG-COMMITTED-ENV", ".env:1", "text-amber-300"],
                      ["MEDIUM", "JS-XSS-DANGEROUS-HTML", "frontend/Checkout.tsx:2", "text-zinc-300"],
                    ].map(([sev, rule, loc, color]) => (
                      <div key={rule} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                        <div className="flex items-center gap-3">
                          <span className={`w-16 text-[10px] font-semibold ${color}`}>{sev}</span>
                          <span className="text-zinc-100">{rule}</span>
                        </div>
                        <span className="text-zinc-500">{loc}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="mt-7 flex flex-wrap items-center gap-3">
                <Link
                  href="/audit?demo=vulnerable-vibe-saas"
                  data-cursor="Audit broken SaaS"
                  data-cursor-key="D"
                  className="inline-flex h-10 items-center gap-2 rounded-full bg-white px-5 text-xs font-medium text-black transition-colors hover:bg-zinc-200"
                >
                  <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.8} />
                  <span>Audit vulnerable SaaS demo</span>
                  <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.8} />
                </Link>

                <Link
                  href="/audit?demo=production-ready-api"
                  data-cursor="Audit hardened API"
                  className="obsidian-pill inline-flex h-10 items-center gap-2 rounded-full px-5 text-xs font-medium text-zinc-100 transition-colors"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" strokeWidth={1.8} />
                  <span>Audit clean FastAPI demo</span>
                </Link>
              </div>
            </SpotlightCard>
          </motion.div>

          {/* Right Stacked Column */}
          <div className="flex flex-col gap-6">
            <motion.div
              initial={{ opacity: 0, y: 24 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true, margin: "-70px" }}
              transition={{ duration: 0.55, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
              className="flex-1"
            >
              <SpotlightCard className="h-full p-7">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-zinc-500">AI TRIAGE &amp; Q&amp;A</span>
                  <FileCode2 className="h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                </div>
                <h4 className="mt-3 text-lg font-medium text-white">
                  Copy-paste prompts for your coding agent
                </h4>
                <p className="mt-2 text-xs leading-5 text-zinc-400">
                  preFlight never mutates your repository behind your back. Every finding includes exact file:line evidence, false-positive triage, and a clean advisory prompt you can paste straight into Cursor, Claude Code, or Antigravity.
                </p>
              </SpotlightCard>
            </motion.div>

            <motion.div
              initial={{ opacity: 0, y: 24 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true, margin: "-70px" }}
              transition={{ duration: 0.55, delay: 0.14, ease: [0.22, 1, 0.36, 1] }}
              className="flex-1"
            >
              <SpotlightCard className="h-full p-7">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-zinc-500">ISOLATED BUNDLES</span>
                  <Terminal className="h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                </div>
                <h4 className="mt-3 text-lg font-medium text-white">
                  Exportable architecture &amp; executive PDFs
                </h4>
                <p className="mt-2 text-xs leading-5 text-zinc-400">
                  Every scan writes an isolated <code className="text-zinc-200">&lt;repo&gt;-report/</code> bundle containing <code className="text-zinc-200">REPORT.pdf</code>, <code className="text-zinc-200">ARCHITECTURE.md</code>, <code className="text-zinc-200">REPORT.md</code>, and machine-readable JSON.
                </p>
              </SpotlightCard>
            </motion.div>
          </div>
        </div>
      </section>

      {/* SECTION 3: Closing Flight-Check Horizon CTA */}
      <section className="mx-auto max-w-[1320px] px-6">
        <motion.div
          initial={{ opacity: 0, y: 24 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: "-70px" }}
          transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
          className="obsidian-card relative overflow-hidden rounded-3xl px-6 py-16 text-center sm:px-12 sm:py-20"
        >
          {/* Specular top arc */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 top-0 h-48 bg-[radial-gradient(ellipse_60%_50%_at_50%_0%,rgba(255,255,255,0.11),transparent_75%)]"
          />

          <div className="relative z-10 mx-auto max-w-2xl">
            <h2 className="font-serif text-4xl font-normal tracking-[-0.02em] leading-[1.06] text-white sm:text-6xl">
              Put your repository through preFlight
            </h2>
            <p className="mx-auto mt-4 max-w-lg text-sm leading-6 text-zinc-400 sm:text-base">
              Run 3 instant audits as a guest, connect GitHub for private repos, or run locally from your terminal.
            </p>

            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Link
                href="/audit"
                data-cursor="Open audit workspace"
                data-cursor-key="A"
                className="inline-flex h-11 items-center gap-2 rounded-full bg-white px-6 text-sm font-medium text-black transition-colors hover:bg-zinc-200"
              >
                <span>Start preFlight</span>
                <ArrowRight className="h-4 w-4" strokeWidth={1.8} />
              </Link>

              <button
                type="button"
                onClick={onCopyCli}
                data-cursor="Copy CLI command"
                data-cursor-key="C"
                className="obsidian-pill inline-flex h-11 items-center gap-2.5 rounded-full px-5 font-mono text-xs text-zinc-200 transition-colors"
              >
                {copied ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" strokeWidth={2} />
                    <span className="text-white">Copied to clipboard</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.6} />
                    <span className="max-w-[260px] truncate sm:max-w-none">{cliSnippet}</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </motion.div>
      </section>
    </div>
  );
}
