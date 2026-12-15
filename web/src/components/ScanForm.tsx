"use client";

import { useState, type FormEvent } from "react";
import { createScan, generateVerifyToken, uploadZipScan } from "@/lib/api";
import type { LlmConfigInput, ScanJob, VerifyTokenResponse } from "@/lib/types";

interface ScanFormProps {
  onJobCreated: (job: ScanJob) => void;
  llmConfig?: LlmConfigInput;
  onLlmConfigChange?: (next: LlmConfigInput) => void;
}

type InputMode = "github" | "zip" | "local";

export function ScanForm({ onJobCreated, llmConfig, onLlmConfigChange }: ScanFormProps) {
  const [mode, setMode] = useState<InputMode>("github");
  const [target, setTarget] = useState("");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [contextText, setContextText] = useState("");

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

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      let job: ScanJob;
      if (mode === "zip") {
        if (!zipFile) {
          throw new Error("Please select a .zip archive to upload.");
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
              : "Enter a local folder path or live site URL."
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
      setError(err instanceof Error ? err.message : "Failed to launch scan.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-5 rounded-xl border border-slate-800 bg-slate-900/70 p-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Launch Pre-Ship Audit</h2>
        <p className="mt-1 text-sm text-slate-400">
          Generate a functional architecture map, audit code with deterministic + LangChain reasoning, and optionally verify a live deployment.
        </p>
      </div>

      {/* Source mode tabs */}
      <div className="flex flex-wrap gap-2">
        {(
          [
            ["github", "GitHub Repo URL"],
            ["zip", "Upload .zip"],
            ["local", "Local Path / Live URL"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => {
              setMode(key);
              setError("");
            }}
            className={`rounded-lg px-3.5 py-2 text-sm font-medium transition ${
              mode === key
                ? "bg-blue-600 text-white"
                : "border border-slate-700 bg-slate-800/80 text-slate-300 hover:bg-slate-800"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Primary target input */}
      {mode === "zip" ? (
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-300">Project Archive (.zip, max 50 MB)</label>
          <input
            type="file"
            accept=".zip"
            onChange={(e) => setZipFile(e.target.files?.[0] ?? null)}
            className="block w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 file:mr-4 file:rounded-md file:border-0 file:bg-blue-600 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-white hover:file:bg-blue-500"
          />
        </div>
      ) : (
        <div>
          <label className="mb-1.5 block text-sm font-medium text-slate-300">
            {mode === "github" ? "GitHub Repository URL" : "Local Directory Path or Live URL"}
          </label>
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={
              mode === "github"
                ? "https://github.com/owner/repository"
                : "C:\\Projects\\my-app  or  https://staging.myapp.com"
            }
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
      )}

      {/* App context */}
      <div>
        <label className="mb-1.5 block text-sm font-medium text-slate-300">
          Project Context <span className="text-slate-500">(optional — helps LangChain catch intent vs implementation mismatches)</span>
        </label>
        <textarea
          rows={2}
          value={contextText}
          onChange={(e) => setContextText(e.target.value)}
          placeholder="e.g., Multi-tenant SaaS API with JWT auth, Stripe billing webhooks, and Postgres..."
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
        />
      </div>

      {/* Live verification + LangChain options */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-200">Authorized Live-Site Verification</h3>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400">Optional</span>
          </div>
          <input
            type="url"
            value={liveUrl}
            onChange={(e) => setLiveUrl(e.target.value)}
            placeholder="https://staging.example.com"
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <div className="flex gap-2">
            <input
              type="text"
              value={verifyToken}
              onChange={(e) => setVerifyToken(e.target.value)}
              placeholder="Ownership token (preflight-verify=...)"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={handleGenerateToken}
              disabled={tokenLoading}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              {tokenLoading ? "..." : "Get Token"}
            </button>
          </div>
          {tokenInfo && (
            <div className="rounded border border-blue-900/60 bg-blue-950/30 p-2.5 text-xs text-blue-200">
              <div>
                <strong>DNS TXT:</strong> <code>{tokenInfo.dns_record}</code> = <code>{tokenInfo.token}</code>
              </div>
              <div className="mt-1">
                <strong>OR HTTP:</strong> <code>{tokenInfo.well_known_url}</code>
              </div>
            </div>
          )}
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={allowLocalhost}
              onChange={(e) => setAllowLocalhost(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900"
            />
            Explicitly allow localhost / 127.0.0.1 probing
          </label>
        </div>

        <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-200">LangChain Reasoning (BYOK)</h3>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400">Optional</span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <select
              value={llmProvider}
              onChange={(e) => setLlmProvider(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
            >
              <option value="auto">Auto (env / key)</option>
              <option value="gemini">Gemini (LangChain)</option>
              <option value="openrouter">OpenRouter (LangChain)</option>
              <option value="openai">OpenAI (LangChain)</option>
              <option value="ollama">Ollama (Local)</option>
              <option value="none">None (Deterministic only)</option>
            </select>
            <input
              type="text"
              value={llmModel}
              onChange={(e) => setLlmModel(e.target.value)}
              placeholder="Model override (optional)"
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <input
            type="password"
            value={llmApiKey}
            onChange={(e) => setLlmApiKey(e.target.value)}
            placeholder="Optional API key (in-memory only, never saved)"
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={runExternalTools}
              onChange={(e) => setRunExternalTools(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900"
            />
            Run installed external scanners (Semgrep, Gitleaks, Bandit, pip-audit)
          </label>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-800 bg-red-950/60 px-4 py-2.5 text-sm text-red-200">
          {error}
        </div>
      )}

      <div className="flex items-center justify-between pt-1">
        <span className="text-xs text-slate-500">
          Reports are isolated into <code>&lt;repo-name&gt;-report/</code> (JSON, Markdown, Architecture, HTML).
        </span>
        <button
          type="submit"
          disabled={submitting}
          className="rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow hover:bg-blue-500 disabled:opacity-50"
        >
          {submitting ? "Starting Scan..." : "Run Pre-Ship Audit"}
        </button>
      </div>
    </form>
  );
}
