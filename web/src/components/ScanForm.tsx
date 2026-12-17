"use client";

import { useEffect, useState, type DragEvent, type FormEvent } from "react";
import {
  ArrowRight,
  ChevronDown,
  FileArchive,
  FileText,
  FolderGit2,
  GitBranch,
  Globe,
  KeyRound,
  ShieldCheck,
  Upload,
} from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { createScan, generateVerifyToken, getApiBase, getGitHubRepos, uploadZipScan } from "@/lib/api";
import type { GitHubRepoItem, LlmConfigInput, LlmStatusResponse, ScanJob, VerifyTokenResponse } from "@/lib/types";

interface ScanFormProps {
  onJobCreated: (job: ScanJob) => void;
  llmConfig?: LlmConfigInput;
  onLlmConfigChange?: (next: LlmConfigInput) => void;
  llmStatus?: LlmStatusResponse | null;
  githubConnected?: boolean;
  githubOAuthEnabled?: boolean;
  onOpenBilling?: () => void;
  onOpenLogin?: () => void;
}

type InputMode = "github" | "zip" | "local";

export function ScanForm({
  onJobCreated,
  llmConfig,
  onLlmConfigChange,
  llmStatus,
  githubConnected = false,
  githubOAuthEnabled = false,
  onOpenBilling,
  onOpenLogin,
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

  const [showContext, setShowContext] = useState(false);
  const [contextText, setContextText] = useState("");

  const [showAi, setShowAi] = useState(false);
  const [showLive, setShowLive] = useState(false);

  const [liveUrl, setLiveUrl] = useState("");
  const [verifyToken, setVerifyToken] = useState("");
  const [allowLocalhost, setAllowLocalhost] = useState(false);
  const [tokenInfo, setTokenInfo] = useState<VerifyTokenResponse | null>(null);

  const [localLlmProvider, setLocalLlmProvider] = useState("auto");
  const [localLlmModel, setLocalLlmModel] = useState("");
  const [localLlmApiKey, setLocalLlmApiKey] = useState("");
  const llmProvider = llmConfig ? llmConfig.provider : localLlmProvider;
  const llmModel = llmConfig ? llmConfig.model : localLlmModel;
  const llmApiKey = llmConfig ? llmConfig.apiKey : localLlmApiKey;

  function setLlmProvider(provider: string) {
    if (onLlmConfigChange && llmConfig) {
      onLlmConfigChange({ ...llmConfig, provider });
    } else {
      setLocalLlmProvider(provider);
    }
  }

  function setLlmModel(model: string) {
    if (onLlmConfigChange && llmConfig) {
      onLlmConfigChange({ ...llmConfig, model });
    } else {
      setLocalLlmModel(model);
    }
  }

  function setLlmApiKey(apiKey: string) {
    if (onLlmConfigChange && llmConfig) {
      onLlmConfigChange({ ...llmConfig, apiKey });
    } else {
      setLocalLlmApiKey(apiKey);
    }
  }

  const [runExternalTools, setRunExternalTools] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [tokenLoading, setTokenLoading] = useState(false);
  const [error, setError] = useState("");
  const [quotaBlocked, setQuotaBlocked] = useState(false);

  async function handleGenerateToken() {
    if (!liveUrl.trim()) {
      setError("Enter a live or staging URL first");
      return;
    }
    setError("");
    setTokenLoading(true);
    try {
      const info = await generateVerifyToken(liveUrl.trim());
      setTokenInfo(info);
      setVerifyToken(info.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate token");
    } finally {
      setTokenLoading(false);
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
        fd.append("live_url", liveUrl.trim());
        fd.append("verify_token", verifyToken.trim());
        fd.append("allow_localhost", String(allowLocalhost));
        fd.append("llm_provider", llmProvider);
        fd.append("llm_model", llmModel.trim());
        fd.append("llm_api_key", llmApiKey.trim());
        fd.append("run_external_tools", String(runExternalTools));
        job = await uploadZipScan(fd);
      } else {
        if (!target.trim()) {
          throw new Error(
            mode === "github"
              ? "Enter a GitHub repository URL"
              : "Enter a local folder path or live URL"
          );
        }
        job = await createScan({
          target: target.trim(),
          context_text: contextText,
          live_url: liveUrl.trim(),
          verify_token: verifyToken.trim(),
          allow_localhost: allowLocalhost,
          llm_provider: llmProvider,
          llm_model: llmModel.trim(),
          llm_api_key: llmApiKey.trim(),
          run_external_tools: runExternalTools,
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

  const aiSummary =
    llmProvider === "none"
      ? "Disabled"
      : llmApiKey.trim()
      ? `${llmProvider === "auto" ? "Key set" : llmProvider} · BYOK`
      : llmStatus?.configured
      ? `${llmStatus.provider} · ${llmStatus.model}`
      : llmProvider === "ollama"
      ? "Ollama local"
      : "Optional";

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

          <div className="space-y-5">
            {/* Source tabs — hairline underline style */}
            <div className="flex flex-wrap gap-6 border-b border-white/10">
              {(
                [
                  ["github", "GitHub repository", FolderGit2],
                  ["zip", "Archive (.zip)", FileArchive],
                  ["local", "Local or live URL", Globe],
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
                      ? "border-[#5c487d] font-medium text-white"
                      : "border-transparent font-normal text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  <Icon className="h-4 w-4" strokeWidth={1.5} />
                  <span>{label}</span>
                </button>
              ))}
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
                      ? "border-[#5c487d] bg-[#1a1726]"
                      : "border-white/12 bg-[#0f0d1a]/90 hover:border-white/25"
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
                    className="inline-flex h-11 items-center gap-2 rounded-lg bg-[#5c487d] px-6 text-sm font-medium text-white transition-all hover:-translate-y-0.5 hover:bg-[#6b5590] disabled:opacity-50"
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
                  </div>
                )}
                <div className="flex flex-col gap-3 sm:flex-row">
                  <input
                    type="text"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder={
                      mode === "github"
                        ? "https://github.com/owner/repository"
                        : "C:\\Projects\\my-app or https://staging.example.com"
                    }
                    className="h-11 flex-1 rounded-lg border border-white/12 bg-[#0f0d1a]/90 px-4 text-sm text-zinc-100 placeholder-zinc-500 backdrop-blur-sm focus:border-white/30 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={submitting}
                    className="inline-flex h-11 shrink-0 items-center justify-center gap-2 rounded-lg bg-[#5c487d] px-6 text-sm font-medium text-white transition-all hover:-translate-y-0.5 hover:bg-[#6b5590] disabled:opacity-50"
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
                {quotaBlocked && onOpenBilling && (
                  <button
                    type="button"
                    onClick={onOpenBilling}
                    className="shrink-0 font-medium text-white underline underline-offset-4 hover:text-zinc-200"
                  >
                    Buy extra scans (UPI)
                  </button>
                )}
              </div>
            )}

            {/* Progressive configuration */}
            <div className="divide-y divide-white/10 border-t border-white/10">
              <div className="py-3">
                <button
                  type="button"
                  onClick={() => setShowContext((v) => !v)}
                  className="flex h-8 w-full items-center justify-between text-left text-xs text-zinc-300 transition-colors hover:text-white"
                >
                  <span className="inline-flex items-center gap-2 font-medium">
                    <FileText className="h-4 w-4 text-zinc-500" strokeWidth={1.5} />
                    <span>Project context</span>
                    <span className="font-normal text-zinc-500">
                      {contextText.trim() ? "Added" : "Optional"}
                    </span>
                  </span>
                  <ChevronDown
                    className={`h-4 w-4 text-zinc-500 transition-transform ${showContext ? "rotate-180" : ""}`}
                    strokeWidth={1.5}
                  />
                </button>
                {showContext && (
                  <div className="mt-3">
                    <textarea
                      rows={2}
                      value={contextText}
                      onChange={(e) => setContextText(e.target.value)}
                      placeholder="Describe intended app behavior to detect logic mismatches"
                      className="w-full rounded-lg border border-white/10 bg-[#0a0a0c] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                    />
                  </div>
                )}
              </div>

              <div className="py-3">
                <button
                  type="button"
                  onClick={() => setShowAi((v) => !v)}
                  className="flex h-8 w-full items-center justify-between text-left text-xs text-zinc-300 transition-colors hover:text-white"
                >
                  <span className="inline-flex items-center gap-2 font-medium">
                    <KeyRound className="h-4 w-4 text-zinc-500" strokeWidth={1.5} />
                    <span>AI reasoning and Q&A</span>
                    <span className="font-mono font-normal text-zinc-500">{aiSummary}</span>
                  </span>
                  <ChevronDown
                    className={`h-4 w-4 text-zinc-500 transition-transform ${showAi ? "rotate-180" : ""}`}
                    strokeWidth={1.5}
                  />
                </button>
                {showAi && (
                  <div className="mt-3 space-y-2">
                    <div className="grid gap-2 sm:grid-cols-2">
                      <select
                        value={llmProvider}
                        onChange={(e) => setLlmProvider(e.target.value)}
                        className="h-9 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-100 focus:border-white/25 focus:outline-none"
                      >
                        <option value="auto">Auto (env / key)</option>
                        <option value="openrouter">OpenRouter</option>
                        <option value="gemini">Gemini</option>
                        <option value="openai">OpenAI</option>
                        <option value="ollama">Ollama (Local)</option>
                        <option value="none">None (Deterministic only)</option>
                      </select>
                      <input
                        type="text"
                        value={llmModel}
                        onChange={(e) => setLlmModel(e.target.value)}
                        placeholder="Model override"
                        className="h-9 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                      />
                    </div>
                    <input
                      type="password"
                      value={llmApiKey}
                      onChange={(e) => setLlmApiKey(e.target.value)}
                      placeholder="API key (in-memory only)"
                      className="h-9 w-full rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                    />
                  </div>
                )}
              </div>

              <div className="py-3">
                <button
                  type="button"
                  onClick={() => setShowLive((v) => !v)}
                  className="flex h-8 w-full items-center justify-between text-left text-xs text-zinc-300 transition-colors hover:text-white"
                >
                  <span className="inline-flex items-center gap-2 font-medium">
                    <ShieldCheck className="h-4 w-4 text-zinc-500" strokeWidth={1.5} />
                    <span>Live deployment check and scanners</span>
                    <span className="font-normal text-zinc-500">
                      {liveUrl.trim() ? "Configured" : "Optional"}
                    </span>
                  </span>
                  <ChevronDown
                    className={`h-4 w-4 text-zinc-500 transition-transform ${showLive ? "rotate-180" : ""}`}
                    strokeWidth={1.5}
                  />
                </button>
                {showLive && (
                  <div className="mt-3 space-y-2">
                    <input
                      type="url"
                      value={liveUrl}
                      onChange={(e) => setLiveUrl(e.target.value)}
                      placeholder="https://staging.example.com"
                      className="h-9 w-full rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                    />
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={verifyToken}
                        onChange={(e) => setVerifyToken(e.target.value)}
                        placeholder="preflight-verify=..."
                        className="h-9 flex-1 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={handleGenerateToken}
                        disabled={tokenLoading}
                        className="h-9 rounded-lg border border-white/10 bg-[#141417] px-3 text-xs font-medium text-zinc-200 transition-colors hover:border-white/20 disabled:opacity-50"
                      >
                        {tokenLoading ? "..." : "Get token"}
                      </button>
                    </div>
                    {tokenInfo && (
                      <div className="space-y-1 rounded-lg border border-white/10 bg-[#0a0a0c] p-3 text-xs text-zinc-300">
                        <div>
                          <span className="text-zinc-500">DNS TXT:</span>{" "}
                          <code>{tokenInfo.dns_record}</code> = <code>{tokenInfo.token}</code>
                        </div>
                        <div>
                          <span className="text-zinc-500">HTTP:</span> <code>{tokenInfo.well_known_url}</code>
                        </div>
                      </div>
                    )}
                    <div className="flex flex-wrap gap-4 pt-1 text-xs text-zinc-400">
                      <label className="inline-flex cursor-pointer items-center gap-2">
                        <input
                          type="checkbox"
                          checked={allowLocalhost}
                          onChange={(e) => setAllowLocalhost(e.target.checked)}
                          className="rounded border-white/20 bg-black"
                        />
                        Allow localhost probing
                      </label>
                      <label className="inline-flex cursor-pointer items-center gap-2">
                        <input
                          type="checkbox"
                          checked={runExternalTools}
                          onChange={(e) => setRunExternalTools(e.target.checked)}
                          className="rounded border-white/20 bg-black"
                        />
                        Run Semgrep, Gitleaks, Bandit
                      </label>
                    </div>
                  </div>
                )}
              </div>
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
