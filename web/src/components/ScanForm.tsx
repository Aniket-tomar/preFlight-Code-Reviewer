"use client";

import { useEffect, useState, type DragEvent, type FormEvent } from "react";
import {
  ArrowRight,
  ChevronDown,
  FileArchive,
  FolderGit2,
  GitBranch,
  Globe,
  KeyRound,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { createScan, generateVerifyToken, getGitHubRepos, uploadZipScan } from "@/lib/api";
import type { GitHubRepoItem, LlmConfigInput, LlmStatusResponse, ScanJob, VerifyTokenResponse } from "@/lib/types";

interface ScanFormProps {
  onJobCreated: (job: ScanJob) => void;
  llmConfig?: LlmConfigInput;
  onLlmConfigChange?: (next: LlmConfigInput) => void;
  llmStatus?: LlmStatusResponse | null;
  githubConnected?: boolean;
}

type InputMode = "github" | "zip" | "local";

export function ScanForm({
  onJobCreated,
  llmConfig,
  onLlmConfigChange,
  llmStatus,
  githubConnected = false,
}: ScanFormProps) {
  const [mode, setMode] = useState<InputMode>("github");
  const [target, setTarget] = useState("");
  const [ghRepos, setGhRepos] = useState<GitHubRepoItem[]>([]);
  const [ghLoading, setGhLoading] = useState(false);

  useEffect(() => {
    if (!githubConnected) {
      setGhRepos([]);
      return;
    }
    let cancelled = false;
    setGhLoading(true);
    getGitHubRepos(30)
      .then((items) => {
        if (!cancelled) setGhRepos(items);
      })
      .catch(() => {
        if (!cancelled) setGhRepos([]);
      })
      .finally(() => {
        if (!cancelled) setGhLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [githubConnected]);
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

  async function handleGenerateToken() {
    if (!liveUrl.trim()) {
      setError("Enter a Live / Staging URL first to generate an ownership token.");
      return;
    }
    setError("");
    setTokenLoading(true);
    try {
      const info = await generateVerifyToken(liveUrl.trim());
      setTokenInfo(info);
      setVerifyToken(info.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate token.");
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
    setSubmitting(true);
    try {
      let job: ScanJob;
      if (mode === "zip") {
        if (!zipFile) {
          throw new Error("Select or drop a .zip archive first.");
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
              ? "Enter a GitHub repository URL."
              : "Enter a local folder path or live URL."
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
      setError(err instanceof Error ? err.message : "Failed to start audit.");
    } finally {
      setSubmitting(false);
    }
  }

  const aiSummary =
    llmProvider === "none"
      ? "Disabled"
      : llmApiKey.trim()
      ? `${llmProvider === "auto" ? "Key set" : llmProvider} (BYOK)`
      : llmStatus?.configured
      ? `${llmStatus.provider} (${llmStatus.model})`
      : llmProvider === "ollama"
      ? "Ollama local"
      : "Optional (no key)";

  return (
    <FadeContent trigger="mount" duration={0.28}>
      <form onSubmit={handleSubmit} className="mx-auto max-w-3xl space-y-5">
        <div className="space-y-1.5">
          <h2 className="text-2xl font-semibold tracking-tight text-zinc-100">Audit a repository</h2>
          <p className="text-sm text-zinc-400">
            Map architecture, catch security and vibe-code bugs, and ask AI questions about the codebase.
          </p>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 space-y-4">
          {/* Step 1: Source type */}
          <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-950 p-1">
            {(
              [
                ["github", "GitHub URL", FolderGit2],
                ["zip", "Upload .zip", FileArchive],
                ["local", "Local / Live URL", Globe],
              ] as const
            ).map(([key, label, Icon]) => (
              <button
                key={key}
                type="button"
                onClick={() => {
                  setMode(key);
                  setError("");
                }}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  mode === key
                    ? "bg-zinc-800 text-zinc-100"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            ))}
          </div>

          {/* Step 2: Target + primary action */}
          {mode === "zip" ? (
            <div className="space-y-3">
              <label
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-4 py-7 text-center transition ${
                  dragging
                    ? "border-zinc-500 bg-zinc-900"
                    : "border-zinc-800 bg-zinc-950/70 hover:border-zinc-700"
                }`}
              >
                <Upload className="mb-2 h-5 w-5 text-zinc-500" />
                <span className="text-sm font-medium text-zinc-200">
                  {zipFile ? zipFile.name : "Drop a .zip archive here, or click to browse"}
                </span>
                <span className="mt-1 text-xs text-zinc-500">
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
                  className="inline-flex items-center gap-2 rounded-lg bg-zinc-100 px-4 py-2 text-sm font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
                >
                  <span>{submitting ? "Starting..." : "Run Audit"}</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-2.5">
              {mode === "github" && githubConnected && (
                <div className="flex flex-wrap items-center gap-2">
                  <GitBranch className="h-3.5 w-3.5 text-zinc-500" />
                  <select
                    value={ghRepos.some((r) => r.html_url === target) ? target : ""}
                    onChange={(e) => {
                      if (e.target.value) setTarget(e.target.value);
                    }}
                    disabled={ghLoading}
                    className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-200 focus:border-zinc-600 focus:outline-none"
                  >
                    <option value="">
                      {ghLoading
                        ? "Loading your GitHub repositories..."
                        : ghRepos.length > 0
                        ? "Pick one of your GitHub repositories..."
                        : "No GitHub repositories found"}
                    </option>
                    {ghRepos.map((repo) => (
                      <option key={repo.full_name} value={repo.html_url}>
                        {repo.full_name}
                        {repo.private ? " (private)" : ""}
                        {repo.language ? ` · ${repo.language}` : ""}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder={
                    mode === "github"
                      ? "https://github.com/owner/repository"
                      : "C:\\Projects\\my-app  or  https://staging.example.com"
                  }
                  className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex items-center justify-center gap-2 rounded-lg bg-zinc-100 px-5 py-2.5 text-sm font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
                >
                  <span>{submitting ? "Starting..." : "Run Audit"}</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-red-900/70 bg-red-950/30 px-3.5 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          {/* Optional progressive disclosures */}
          <div className="divide-y divide-zinc-800/80 border-t border-zinc-800/80 pt-1">
            {/* 1. Context */}
            <div className="py-2.5">
              <button
                type="button"
                onClick={() => setShowContext((v) => !v)}
                className="flex w-full items-center justify-between text-left text-xs text-zinc-400 hover:text-zinc-200"
              >
                <span className="inline-flex items-center gap-2 font-medium text-zinc-300">
                  <Sparkles className="h-3.5 w-3.5 text-zinc-500" />
                  Project intent & context
                  <span className="font-normal text-zinc-500">
                    {contextText.trim() ? "(added)" : "(optional)"}
                  </span>
                </span>
                <ChevronDown className={`h-3.5 w-3.5 transition ${showContext ? "rotate-180" : ""}`} />
              </button>
              {showContext && (
                <div className="mt-2.5">
                  <textarea
                    rows={2}
                    value={contextText}
                    onChange={(e) => setContextText(e.target.value)}
                    placeholder="Briefly describe what this app should do so AI can spot intent mismatches..."
                    className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                  />
                </div>
              )}
            </div>

            {/* 2. AI / BYOK */}
            <div className="py-2.5">
              <button
                type="button"
                onClick={() => setShowAi((v) => !v)}
                className="flex w-full items-center justify-between text-left text-xs text-zinc-400 hover:text-zinc-200"
              >
                <span className="inline-flex items-center gap-2 font-medium text-zinc-300">
                  <KeyRound className="h-3.5 w-3.5 text-zinc-500" />
                  AI reasoning & Q&A
                  <span className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 text-[11px] font-normal text-zinc-400">
                    {aiSummary}
                  </span>
                </span>
                <ChevronDown className={`h-3.5 w-3.5 transition ${showAi ? "rotate-180" : ""}`} />
              </button>
              {showAi && (
                <div className="mt-3 space-y-2.5">
                  <div className="grid gap-2 sm:grid-cols-2">
                    <select
                      value={llmProvider}
                      onChange={(e) => setLlmProvider(e.target.value)}
                      className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-zinc-600 focus:outline-none"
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
                      placeholder="Model override (e.g. openai/gpt-4o-mini)"
                      className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                    />
                  </div>
                  <input
                    type="password"
                    value={llmApiKey}
                    onChange={(e) => setLlmApiKey(e.target.value)}
                    placeholder="Optional API key (in-memory only, reused in Q&A)"
                    className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                  />
                </div>
              )}
            </div>

            {/* 3. Live verification & external tools */}
            <div className="pt-2.5">
              <button
                type="button"
                onClick={() => setShowLive((v) => !v)}
                className="flex w-full items-center justify-between text-left text-xs text-zinc-400 hover:text-zinc-200"
              >
                <span className="inline-flex items-center gap-2 font-medium text-zinc-300">
                  <ShieldCheck className="h-3.5 w-3.5 text-zinc-500" />
                  Live deployment check & external scanners
                  <span className="font-normal text-zinc-500">
                    {liveUrl.trim() ? "(live URL set)" : "(optional)"}
                  </span>
                </span>
                <ChevronDown className={`h-3.5 w-3.5 transition ${showLive ? "rotate-180" : ""}`} />
              </button>
              {showLive && (
                <div className="mt-3 space-y-2.5">
                  <input
                    type="url"
                    value={liveUrl}
                    onChange={(e) => setLiveUrl(e.target.value)}
                    placeholder="Staging or live URL (e.g. https://staging.example.com)"
                    className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={verifyToken}
                      onChange={(e) => setVerifyToken(e.target.value)}
                      placeholder="Ownership token (preflight-verify=...)"
                      className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={handleGenerateToken}
                      disabled={tokenLoading}
                      className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-800 disabled:opacity-50"
                    >
                      {tokenLoading ? "..." : "Get token"}
                    </button>
                  </div>
                  {tokenInfo && (
                    <div className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 text-[11px] text-zinc-300 space-y-1">
                      <div>
                        <span className="text-zinc-500">DNS TXT:</span>{" "}
                        <code>{tokenInfo.dns_record}</code> = <code>{tokenInfo.token}</code>
                      </div>
                      <div>
                        <span className="text-zinc-500">OR HTTP:</span>{" "}
                        <code>{tokenInfo.well_known_url}</code>
                      </div>
                    </div>
                  )}
                  <div className="flex flex-wrap gap-4 pt-1 text-xs text-zinc-400">
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={allowLocalhost}
                        onChange={(e) => setAllowLocalhost(e.target.checked)}
                        className="rounded border-zinc-700 bg-zinc-950"
                      />
                      Allow localhost probing
                    </label>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={runExternalTools}
                        onChange={(e) => setRunExternalTools(e.target.checked)}
                        className="rounded border-zinc-700 bg-zinc-950"
                      />
                      Run installed scanners (Semgrep, Gitleaks, Bandit)
                    </label>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </form>
    </FadeContent>
  );
}
