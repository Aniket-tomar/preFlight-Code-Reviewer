"use client";

import { useEffect, useState, type DragEvent, type FormEvent } from "react";
import {
  ArrowRight,
  FileArchive,
  FileText,
  FolderGit2,
  GitBranch,
  Globe,
  Sparkles,
  Upload,
} from "lucide-react";
import Link from "next/link";
import FadeContent from "@/components/FadeContent";
import { createDemoScan, createScan, getApiBase, getGitHubRepos, uploadZipScan } from "@/lib/api";
import type { GitHubRepoItem, LlmConfigInput, LlmStatusResponse, ScanJob } from "@/lib/types";

interface ScanFormProps {
  onJobCreated: (job: ScanJob) => void;
  llmConfig?: LlmConfigInput;
  onLlmConfigChange?: (next: LlmConfigInput) => void;
  llmStatus?: LlmStatusResponse | null;
  githubConnected?: boolean;
  githubPrivateAccess?: boolean;
  githubOAuthEnabled?: boolean;
  onOpenBilling?: () => void;
  onOpenLogin?: () => void;
  onEnsureSession?: () => Promise<boolean>;
}

type InputMode = "github" | "zip";

export function ScanForm({
  onJobCreated,
  llmConfig,
  llmStatus,
  githubConnected = false,
  githubPrivateAccess = false,
  githubOAuthEnabled = false,
  onOpenBilling,
  onOpenLogin,
  onEnsureSession,
}: ScanFormProps) {
  const [mode, setMode] = useState<InputMode>("github");
  const [target, setTarget] = useState("");
  const [ghRepos, setGhRepos] = useState<GitHubRepoItem[]>([]);
  const [ghLoading, setGhLoading] = useState(false);
  const [ghError, setGhError] = useState("");

  useEffect(() => {
    if (!githubConnected) {
      return;
    }
    let cancelled = false;
    Promise.resolve().then(() => {
      if (!cancelled) {
        setGhLoading(true);
        setGhError("");
      }
    });
    getGitHubRepos(50)
      .then((items) => {
        if (!cancelled) setGhRepos(items);
      })
      .catch((err) => {
        if (!cancelled) {
          setGhRepos([]);
          setGhError(err instanceof Error ? err.message : "Failed to load GitHub repositories");
        }
      })
      .finally(() => {
        if (!cancelled) setGhLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [githubConnected]);

  const visibleGhRepos = githubConnected ? ghRepos : [];
  const visibleGhError = githubConnected ? ghError : "";

  const [zipFile, setZipFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [contextText, setContextText] = useState("");

  const llmProvider = llmConfig?.provider ?? "auto";
  const llmModel = llmConfig?.model ?? "";
  const llmApiKey = llmConfig?.apiKey ?? "";

  const [submitting, setSubmitting] = useState(false);
  const [demoLoading, setDemoLoading] = useState<"vulnerable-vibe-saas" | "production-ready-api" | null>(null);
  const [error, setError] = useState("");
  const [quotaBlocked, setQuotaBlocked] = useState(false);

  async function handleDemoScan(preset: "vulnerable-vibe-saas" | "production-ready-api") {
    setError("");
    setQuotaBlocked(false);
    setDemoLoading(preset);
    try {
      if (onEnsureSession) {
        await onEnsureSession();
      }
      const job = await createDemoScan({
        preset,
        llm_provider: llmProvider,
        llm_model: llmModel.trim(),
        llm_api_key: llmApiKey.trim(),
      });
      onJobCreated(job);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to start demo audit";
      setError(msg);
      const lower = msg.toLowerCase();
      if (lower.includes("limit") || lower.includes("quota")) {
        setQuotaBlocked(true);
        onOpenBilling?.();
      } else if (lower.includes("authentication") || lower.includes("sign in")) {
        setQuotaBlocked(false);
        onOpenLogin?.();
      } else {
        setQuotaBlocked(false);
      }
    } finally {
      setDemoLoading(null);
    }
  }

  function handleDrop(e: DragEvent<HTMLLabelElement>) {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      setZipFile(dropped);
      setError("");
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setQuotaBlocked(false);
    setSubmitting(true);
    try {
      let job: ScanJob;
      if (mode === "zip") {
        if (!zipFile) {
          throw new Error("Select or drop a .zip archive first");
        }
        const fd = new FormData();
        fd.append("file", zipFile);
        fd.append("context_text", contextText);
        fd.append("live_url", "");
        fd.append("verify_token", "");
        fd.append("allow_localhost", "false");
        fd.append("llm_provider", llmProvider);
        fd.append("llm_model", llmModel.trim());
        fd.append("llm_api_key", llmApiKey.trim());
        fd.append("run_external_tools", "true");
        job = await uploadZipScan(fd);
      } else {
        if (!target.trim()) {
          throw new Error("Enter a GitHub repository URL");
        }
        job = await createScan({
          target: target.trim(),
          context_text: contextText,
          live_url: "",
          verify_token: "",
          allow_localhost: false,
          llm_provider: llmProvider,
          llm_model: llmModel.trim(),
          llm_api_key: llmApiKey.trim(),
          run_external_tools: true,
        });
      }
      onJobCreated(job);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to start audit";
      setError(msg);
      const lower = msg.toLowerCase();
      if (lower.includes("limit") || lower.includes("quota")) {
        setQuotaBlocked(true);
        onOpenBilling?.();
      } else if (lower.includes("authentication") || lower.includes("sign in")) {
        setQuotaBlocked(false);
        onOpenLogin?.();
      } else {
        setQuotaBlocked(false);
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <FadeContent trigger="mount" duration={0.28}>
      <div className="grid gap-10 pt-4 lg:grid-cols-[1.35fr_0.85fr] lg:gap-12">
        {/* Primary Editorial Column */}
        <form onSubmit={handleSubmit} className="space-y-8">
          <div className="space-y-3">
            <h1 className="font-serif text-4xl font-medium tracking-[-0.02em] leading-[1.08] text-white sm:text-5xl">
              Pre-ship verification for code and live routes
            </h1>
            <p className="max-w-xl text-sm leading-6 text-zinc-400">
              Map repository architecture, catch security and runtime bugs, and generate agent-ready fixes before deploy.
            </p>
          </div>

          {/* 1-Click Evaluator Demo Presets */}
          <div className="obsidian-card rounded-xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Sparkles className="h-3.5 w-3.5 text-zinc-300" strokeWidth={1.75} />
                <span className="text-xs font-medium text-zinc-200">Quick demo for evaluators</span>
              </div>
              <span className="text-[11px] text-zinc-500">1-click sample audit · no repo URL needed</span>
            </div>
            <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                disabled={submitting || demoLoading !== null}
                onClick={() => void handleDemoScan("vulnerable-vibe-saas")}
                data-cursor="Run broken demo"
                className="group flex items-start justify-between gap-3 rounded-lg border border-white/10 bg-[#070709] px-3.5 py-2.5 text-left transition-colors hover:border-red-500/40 hover:bg-white/[0.03] disabled:opacity-50"
              >
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-zinc-100">
                    <span>Vulnerable Vibe-Coded SaaS</span>
                    <span className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-medium text-rose-300">
                      NOT READY
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-4 text-zinc-400">
                    Leaked keys, unverified Stripe webhook, SQLi &amp; CORS *
                  </p>
                </div>
                <ArrowRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-200" />
              </button>

              <button
                type="button"
                disabled={submitting || demoLoading !== null}
                onClick={() => void handleDemoScan("production-ready-api")}
                data-cursor="Run clean demo"
                className="group flex items-start justify-between gap-3 rounded-lg border border-white/10 bg-[#070709] px-3.5 py-2.5 text-left transition-colors hover:border-emerald-500/40 hover:bg-white/[0.03] disabled:opacity-50"
              >
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-zinc-100">
                    <span>Production-Ready FastAPI</span>
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-[#10b981]">
                      READY
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-4 text-zinc-400">
                    Scoped CORS, HMAC webhook, Docker, CI &amp; tests
                  </p>
                </div>
                <ArrowRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-200" />
              </button>
            </div>
            {demoLoading && (
              <p className="mt-2.5 text-[11px] text-zinc-400">
                Staging {demoLoading === "vulnerable-vibe-saas" ? "Vulnerable Vibe-Coded SaaS" : "Production-Ready FastAPI"} sample repository...
              </p>
            )}
          </div>

          <div className="space-y-5">
            {/* Source tabs — hairline underline style */}
            <div className="flex flex-wrap gap-6 border-b border-white/10">
              {(
                [
                  ["github", "GitHub repository", FolderGit2],
                  ["zip", "Archive (.zip)", FileArchive],
                ] as const
              ).map(([key, label, Icon]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setMode(key);
                    setError("");
                    setQuotaBlocked(false);
                  }}
                  className={`inline-flex h-10 items-center gap-2 border-b-2 text-sm transition-colors ${
                    mode === key
                      ? "border-white font-medium text-white"
                      : "border-transparent font-normal text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  <Icon className="h-4 w-4" strokeWidth={1.5} />
                  <span>{label}</span>
                </button>
              ))}
              <button
                type="button"
                disabled
                aria-disabled="true"
                title="Live URL auditing is coming soon"
                className="inline-flex h-10 cursor-not-allowed items-center gap-2 border-b-2 border-transparent text-sm font-normal text-zinc-500 opacity-75"
              >
                <Globe className="h-4 w-4" strokeWidth={1.5} />
                <span>Live URL audit</span>
                <span className="rounded-full border border-white/10 bg-[#0c0c0f] px-2 py-0.5 text-[10px] font-medium text-zinc-400">
                  Coming soon
                </span>
              </button>
            </div>

            {/* Primary input */}
            {mode === "zip" ? (
              <div className="space-y-4">
                <label
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={handleDrop}
                  className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-6 py-8 text-center backdrop-blur-sm transition-colors ${
                    dragging
                      ? "border-white/50 bg-[#141418]"
                      : "border-white/12 bg-[#09090b]/90 hover:border-white/25"
                  }`}
                >
                  <Upload className="mb-2 h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                  <span className="text-sm font-medium text-zinc-200">
                    {zipFile ? zipFile.name : "Drop a .zip archive here, or browse"}
                  </span>
                  <span className="mt-1 text-xs text-zinc-500 tabular-nums">
                    {zipFile ? `${(zipFile.size / 1024 / 1024).toFixed(2)} MB` : "Max 50 MB"}
                  </span>
                  <input
                    type="file"
                    accept=".zip"
                    onChange={(e) => setZipFile(e.target.files?.[0] ?? null)}
                    className="sr-only"
                  />
                </label>
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={submitting}
                    data-cursor="Start scan"
                    className="inline-flex h-11 items-center gap-2 rounded-full bg-white px-6 text-sm font-medium text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
                  >
                    <span>{submitting ? "Starting..." : "Run audit"}</span>
                    <ArrowRight className="h-4 w-4" strokeWidth={1.5} />
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                {mode === "github" && !githubConnected && githubOAuthEnabled && (
                  <div className="flex items-center justify-between rounded-lg border border-white/10 bg-[#0a0a0c] px-4 py-2.5 text-xs text-zinc-400">
                    <span>Connect GitHub to select private or recent repositories</span>
                    <a
                      href={`${getApiBase()}/api/auth/github/login`}
                      className="inline-flex items-center gap-1.5 font-medium text-white transition-colors hover:text-zinc-300"
                    >
                      <GitBranch className="h-4 w-4" strokeWidth={1.5} />
                      <span>Connect GitHub</span>
                    </a>
                  </div>
                )}
                {mode === "github" && githubConnected && (
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <GitBranch className="h-4 w-4 shrink-0 text-zinc-500" strokeWidth={1.5} />
                      <select
                        value={visibleGhRepos.some((r) => r.html_url === target) ? target : ""}
                        onChange={(e) => {
                          if (e.target.value) setTarget(e.target.value);
                        }}
                        disabled={ghLoading}
                        className="h-9 flex-1 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-200 focus:border-white/25 focus:outline-none"
                      >
                        <option value="">
                          {ghLoading
                            ? "Loading your GitHub repositories"
                            : visibleGhRepos.length > 0
                            ? `Select from ${visibleGhRepos.length} repositories`
                            : "No GitHub repositories found"}
                        </option>
                        {visibleGhRepos.map((repo) => (
                          <option key={repo.full_name} value={repo.html_url}>
                            {repo.full_name}
                            {repo.private ? " (private)" : ""}
                            {repo.language ? ` · ${repo.language}` : ""}
                          </option>
                        ))}
                      </select>
                    </div>
                    {visibleGhError && <div className="text-xs text-amber-300">{visibleGhError}</div>}
                    {!githubPrivateAccess && githubOAuthEnabled && (
                      <div className="flex items-center justify-between text-[11px] text-zinc-500">
                        <span>Connected with read-only public scopes.</span>
                        <a
                          href={`${getApiBase()}/api/auth/github/login?private=true`}
                          className="font-medium text-zinc-300 underline underline-offset-4 hover:text-white"
                        >
                          Grant private repo access
                        </a>
                      </div>
                    )}
                  </div>
                )}
                <div className="flex flex-col gap-3 sm:flex-row">
                  <input
                    type="text"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder="https://github.com/owner/repository"
                    className="h-11 flex-1 rounded-lg border border-white/12 bg-[#09090b]/90 px-4 text-sm text-zinc-100 placeholder-zinc-500 backdrop-blur-sm focus:border-white/35 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={submitting}
                    data-cursor="Start scan"
                    className="inline-flex h-11 shrink-0 items-center justify-center gap-2 rounded-full bg-white px-6 text-sm font-medium text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
                  >
                    <span>{submitting ? "Starting..." : "Run audit"}</span>
                    <ArrowRight className="h-4 w-4" strokeWidth={1.5} />
                  </button>
                </div>
              </div>
            )}

            {error && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-900/60 bg-red-950/20 px-4 py-2.5 text-xs text-red-300">
                <span>{error}</span>
                {quotaBlocked && (
                  <div className="flex items-center gap-3 shrink-0">
                    <Link
                      href="/account"
                      className="font-medium text-emerald-400 underline underline-offset-4 hover:text-emerald-300"
                    >
                      Upgrade to Pro
                    </Link>
                    {onOpenBilling && (
                      <button
                        type="button"
                        onClick={onOpenBilling}
                        className="font-medium text-white underline underline-offset-4 hover:text-zinc-200"
                      >
                        Buy scan pack
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Always-visible open Project Context section */}
            <div className="space-y-2 border-t border-white/10 pt-5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <label
                  htmlFor="project-context-input"
                  className="inline-flex items-center gap-2 font-medium text-zinc-200"
                >
                  <FileText className="h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                  <span>Project context</span>
                  <span className="rounded border border-white/10 bg-[#0c0c0f] px-1.5 py-0.5 text-[10px] font-normal text-zinc-400">
                    Optional
                  </span>
                </label>
                <span className="text-[11px] text-zinc-500">
                  Helps AI catch intent vs. implementation mismatches
                </span>
              </div>
              <textarea
                id="project-context-input"
                rows={3}
                value={contextText}
                onChange={(e) => setContextText(e.target.value)}
                placeholder="Describe intended app behavior, auth roles, multi-tenancy, or billing rules..."
                className="w-full rounded-lg border border-white/12 bg-[#09090b]/90 px-3.5 py-2.5 text-xs leading-5 text-zinc-100 placeholder-zinc-500 backdrop-blur-sm focus:border-white/35 focus:outline-none"
              />
            </div>
          </div>
        </form>

        {/* Secondary Asymmetric Column: Pipeline Ledger */}
        <aside className="space-y-6 lg:border-l lg:border-white/10 lg:pl-10">
          <div className="space-y-1">
            <div className="text-sm font-medium text-zinc-200">Verification stages</div>
            <p className="text-xs leading-5 text-zinc-500">
              Every target runs through deterministic analysis first, then optional AI triage and live probing.
            </p>
          </div>

          <ol className="divide-y divide-white/10 border-t border-b border-white/10">
            <li className="py-4 space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-zinc-200">Architecture map</span>
                <span className="font-mono text-zinc-500">01</span>
              </div>
              <p className="text-xs leading-5 text-zinc-400">
                Groups files across auth, API routes, database, and config while verifying Dockerfile, CI, and tests.
              </p>
            </li>
            <li className="py-4 space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-zinc-200">Static and vibe-bug checks</span>
                <span className="font-mono text-zinc-500">02</span>
              </div>
              <p className="text-xs leading-5 text-zinc-400">
                Flags hardcoded keys, unsafe redirects, path traversal, debug flags, and unpinned dependencies.
              </p>
            </li>
            <li className="py-4 space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-zinc-200">AI triage and live probe</span>
                <span className="font-mono text-zinc-500">03</span>
              </div>
              <p className="text-xs leading-5 text-zinc-400">
                Uses your key for codebase Q&amp;A, per-finding explanations, and agent fix prompts.
              </p>
            </li>
          </ol>

          <div className="flex items-center gap-2 text-xs text-zinc-500">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                llmStatus?.configured ? "bg-[#10b981]" : "bg-zinc-600"
              }`}
            />
            <span>
              {llmStatus?.configured
                ? `AI active via ${llmStatus.provider} (${llmStatus.model})`
                : "Deterministic mode active — add an API key to enable AI"}
            </span>
          </div>
        </aside>
      </div>
    </FadeContent>
  );
}
