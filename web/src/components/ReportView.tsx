"use client";

import { useState, type FormEvent } from "react";
import { artifactUrl, askScanQuestion, getCiWorkflow, getScanDiff } from "@/lib/api";
import type {
  Finding,
  LlmConfigInput,
  LlmStatusResponse,
  QAAnswer,
  ScanDetailResponse,
  ScanDiff,
  ScanJob,
  Severity,
} from "@/lib/types";

interface ReportViewProps {
  detail: ScanDetailResponse;
  allJobs: ScanJob[];
  llmConfig?: LlmConfigInput;
  onLlmConfigChange?: (next: LlmConfigInput) => void;
  llmStatus?: LlmStatusResponse | null;
}

const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-red-950 text-red-300 border-red-800",
  high: "bg-orange-950 text-orange-300 border-orange-800",
  medium: "bg-amber-950 text-amber-300 border-amber-800",
  low: "bg-blue-950 text-blue-300 border-blue-800",
  info: "bg-slate-800 text-slate-300 border-slate-700",
};

const SEV_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function ReportView({ detail, allJobs, llmConfig, onLlmConfigChange, llmStatus }: ReportViewProps) {
  const { job, report } = detail;
  const [tab, setTab] = useState<"findings" | "architecture" | "live" | "qa" | "diff">("findings");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [catFilter, setCatFilter] = useState<string>("all");
  const [showSuppressed, setShowSuppressed] = useState(false);

  const [localLlm, setLocalLlm] = useState<LlmConfigInput>({ provider: "auto", model: "", apiKey: "" });
  const activeLlm = llmConfig ?? localLlm;
  function updateLlm(patch: Partial<LlmConfigInput>) {
    const next = { ...activeLlm, ...patch };
    if (onLlmConfigChange) {
      onLlmConfigChange(next);
    } else {
      setLocalLlm(next);
    }
  }

  const [question, setQuestion] = useState("");
  const [qaHistory, setQaHistory] = useState<Array<{ q: string; a: QAAnswer }>>([]);
  const [qaLoading, setQaLoading] = useState(false);
  const [qaError, setQaError] = useState("");

  const [prevJobId, setPrevJobId] = useState("");
  const [diffResult, setDiffResult] = useState<ScanDiff | null>(null);
  const [ciYaml, setCiYaml] = useState("");
  const [diffError, setDiffError] = useState("");

  async function handleAsk(e: FormEvent, preset?: string) {
    e.preventDefault();
    const qText = (preset ?? question).trim();
    if (!qText) return;
    setQaError("");
    setQaLoading(true);
    try {
      const ans = await askScanQuestion(job.job_id, {
        question: qText,
        llm_provider: activeLlm.provider,
        llm_model: activeLlm.model.trim(),
        llm_api_key: activeLlm.apiKey.trim(),
      });
      setQaHistory((prev) => [...prev, { q: qText, a: ans }]);
      if (!preset) setQuestion("");
    } catch (err) {
      setQaError(err instanceof Error ? err.message : "Failed to answer question.");
    } finally {
      setQaLoading(false);
    }
  }

  async function handleCompare(targetPrevId: string) {
    setPrevJobId(targetPrevId);
    setDiffError("");
    if (!targetPrevId) {
      setDiffResult(null);
      return;
    }
    try {
      const d = await getScanDiff(job.job_id, targetPrevId);
      setDiffResult(d);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : "Failed to compare scans.");
    }
  }

  async function handleLoadCi() {
    try {
      const wf = await getCiWorkflow(75);
      setCiYaml(wf.yaml);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : "Failed to load CI workflow.");
    }
  }

  if (job.status === "queued" || job.status === "running") {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center">
        <div className="mx-auto mb-3 h-8 w-8 animate-spin rounded-full border-2 border-blue-500 border-t-transparent" />
        <h3 className="text-lg font-semibold text-slate-100">
          {job.status === "queued" ? "Queued" : "Analyzing"} <code>{job.repo_name}</code>...
        </h3>
        <p className="mt-1 text-sm text-slate-400">
          Building functional repo map, running static & vibe-bug checks, and preparing <code>{job.repo_name}-report/</code>.
        </p>
      </div>
    );
  }

  if (job.status === "failed" || !report) {
    return (
      <div className="rounded-xl border border-red-900 bg-red-950/40 p-6">
        <h3 className="text-base font-semibold text-red-200">Scan Failed for {job.repo_name}</h3>
        <p className="mt-2 text-sm text-red-300">{job.error || "Report data could not be loaded."}</p>
      </div>
    );
  }

  const verdictStyle =
    report.verdict === "READY"
      ? "border-emerald-600 text-emerald-400 bg-emerald-950/40"
      : report.verdict === "NEEDS_FIXES"
      ? "border-amber-500 text-amber-300 bg-amber-950/40"
      : "border-red-600 text-red-400 bg-red-950/40";

  const activeFindings = report.findings
    .filter((f) => (showSuppressed ? f.false_positive : !f.false_positive))
    .filter((f) => sevFilter === "all" || f.severity === sevFilter)
    .filter((f) => catFilter === "all" || f.category === catFilter)
    .sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);

  const suppressedCount = report.findings.filter((f) => f.false_positive).length;
  const activeCount = report.findings.length - suppressedCount;
  const sig = report.repo_map.production_signals;

  return (
    <div className="space-y-5">
      {/* Header summary */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-xl font-bold text-slate-100">{job.repo_name}</h2>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">{report.source_type}</span>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-400">LLM: {report.llm_used}</span>
          </div>
          <p className="text-xs text-slate-400">
            {report.repo_map.total_files} files ({report.repo_map.total_lines.toLocaleString()} lines) ·{" "}
            {report.repo_map.discovered_routes.length} routes · {report.duration_seconds.toFixed(2)}s
          </p>
          <p className="text-xs text-slate-500">
            Saved folder: <code>{job.report_dir}</code>
          </p>
        </div>

        <div className="flex items-center gap-4">
          <div className="flex flex-wrap gap-1.5">
            {(["REPORT.pdf", "REPORT.md", "ARCHITECTURE.md", "report.json", "report.html"] as const).map((art) => (
              <a
                key={art}
                href={artifactUrl(job.job_id, art)}
                target="_blank"
                rel="noreferrer"
                className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                {art}
              </a>
            ))}
          </div>
          <div className={`rounded-xl border-2 px-5 py-2.5 text-center ${verdictStyle}`}>
            <div className="text-2xl font-extrabold">{report.overall_score}/100</div>
            <div className="text-xs font-bold tracking-wider">{report.verdict}</div>
          </div>
        </div>
      </div>

      {/* Category score cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {report.category_scores.map((cs) => (
          <div key={cs.category} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-400">
              {cs.category.replace("_", " ")}
            </div>
            <div className="mt-1 text-2xl font-bold text-slate-100">
              {cs.score}
              <span className="text-sm font-normal text-slate-500">/100</span>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
              <span className="rounded bg-red-950 px-1.5 py-0.5 text-red-300">C: {cs.finding_counts.critical ?? 0}</span>
              <span className="rounded bg-orange-950 px-1.5 py-0.5 text-orange-300">H: {cs.finding_counts.high ?? 0}</span>
              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-amber-300">M: {cs.finding_counts.medium ?? 0}</span>
              <span className="rounded bg-blue-950 px-1.5 py-0.5 text-blue-300">L: {cs.finding_counts.low ?? 0}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Quick wins */}
      {report.quick_wins.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="text-sm font-semibold text-slate-200">Top Priority Fixes (Quick Wins)</h3>
          <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-xs text-slate-300">
            {report.quick_wins.map((qw, idx) => (
              <li key={idx}>{qw}</li>
            ))}
          </ol>
        </div>
      )}

      {/* Navigation tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setTab("findings")}
          className={`rounded-lg px-3.5 py-1.5 text-sm font-medium ${
            tab === "findings" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
          }`}
        >
          Findings ({activeCount})
        </button>
        <button
          type="button"
          onClick={() => setTab("architecture")}
          className={`rounded-lg px-3.5 py-1.5 text-sm font-medium ${
            tab === "architecture" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
          }`}
        >
          Functional Architecture Map
        </button>
        <button
          type="button"
          onClick={() => setTab("live")}
          className={`rounded-lg px-3.5 py-1.5 text-sm font-medium ${
            tab === "live" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
          }`}
        >
          Live Verification
        </button>
        <button
          type="button"
          onClick={() => setTab("qa")}
          className={`rounded-lg px-3.5 py-1.5 text-sm font-medium ${
            tab === "qa" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
          }`}
        >
          Ask Repo (Q&A)
        </button>
        <button
          type="button"
          onClick={() => {
            setTab("diff");
            if (!ciYaml) void handleLoadCi();
          }}
          className={`rounded-lg px-3.5 py-1.5 text-sm font-medium ${
            tab === "diff" ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
          }`}
        >
          Compare & CI Gate
        </button>
      </div>

      {/* Tab 1: Findings */}
      {tab === "findings" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              {(["all", "critical", "high", "medium", "low"] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSevFilter(s)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize ${
                    sevFilter === s ? "bg-blue-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                  }`}
                >
                  {s}
                </button>
              ))}
              <select
                value={catFilter}
                onChange={(e) => setCatFilter(e.target.value)}
                className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200"
              >
                <option value="all">All Categories</option>
                <option value="security">Security</option>
                <option value="reliability">Reliability</option>
                <option value="config">Config</option>
                <option value="dependencies">Dependencies</option>
                <option value="live_security">Live Security</option>
              </select>
            </div>
            {suppressedCount > 0 && (
              <button
                type="button"
                onClick={() => setShowSuppressed((v) => !v)}
                className="text-xs text-blue-400 hover:underline"
              >
                {showSuppressed ? "Show Active Findings" : `View ${suppressedCount} LangChain-Suppressed False Positives`}
              </button>
            )}
          </div>

          {activeFindings.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-sm text-slate-400">
              No findings match the current filter.
            </div>
          ) : (
            activeFindings.map((f: Finding) => (
              <div key={f.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold uppercase ${SEV_STYLE[f.severity]}`}>
                    {f.severity}
                  </span>
                  <span className="font-semibold text-slate-100">{f.title}</span>
                  <span className="ml-auto text-xs text-slate-500">
                    {f.rule} · {f.source}
                  </span>
                </div>
                <div className="text-xs text-blue-300">
                  <code>
                    {f.file}:{f.line_start}
                  </code>
                </div>
                <p className="text-sm text-slate-300">{f.message}</p>
                {f.evidence && (
                  <pre className="overflow-x-auto rounded-lg bg-slate-950 p-2.5 text-xs text-slate-300">
                    <code>{f.evidence}</code>
                  </pre>
                )}
                {f.false_positive && (
                  <div className="rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-2 text-xs text-slate-300">
                    <strong>False Positive Reason:</strong> {f.false_positive_reason}
                  </div>
                )}
                {f.fix_suggestion && !f.false_positive && (
                  <div className="rounded-lg border-l-2 border-emerald-500 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200">
                    <strong>Fix:</strong> {f.fix_suggestion}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* Tab 2: Functional Architecture Map */}
      {tab === "architecture" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-slate-200">Production Essentials & Frameworks</h3>
            <div className="mt-2 flex flex-wrap gap-2 text-xs">
              <span className="rounded bg-slate-800 px-2.5 py-1 text-slate-200">
                Frameworks: {report.repo_map.frameworks.join(", ") || "None detected"}
              </span>
              {(
                [
                  ["Dockerfile", sig.has_dockerfile],
                  [".env.example", sig.has_env_example],
                  [".gitignore", sig.has_gitignore],
                  ["CI Pipeline", sig.has_ci],
                  ["Tests", sig.has_tests],
                  ["/health Endpoint", sig.has_health_endpoint],
                ] as const
              ).map(([label, ok]) => (
                <span
                  key={label}
                  className={`rounded px-2.5 py-1 ${
                    ok ? "bg-emerald-950/70 text-emerald-300" : "bg-slate-800 text-slate-400"
                  }`}
                >
                  {ok ? "✓" : "✕"} {label}
                </span>
              ))}
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            {Object.entries(report.repo_map.groups).map(([groupName, files]) => (
              <div key={groupName} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                <h4 className="text-sm font-semibold capitalize text-slate-100">
                  {groupName.replace(/_/g, " ")} ({files.length})
                </h4>
                <ul className="mt-2 max-h-64 space-y-1.5 overflow-y-auto text-xs text-slate-300">
                  {files.slice(0, 30).map((fs) => (
                    <li key={fs.path} className="border-b border-slate-800/60 pb-1">
                      <code className="text-blue-300">{fs.path}</code>
                      <div className="text-slate-400">{fs.summary}</div>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          {report.repo_map.discovered_routes.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h4 className="mb-2 text-sm font-semibold text-slate-100">
                Discovered HTTP Routes ({report.repo_map.discovered_routes.length})
              </h4>
              <table className="w-full text-left text-xs text-slate-300">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-1.5 pr-3">Method</th>
                    <th className="py-1.5 pr-3">Path</th>
                    <th className="py-1.5 pr-3">Handler</th>
                    <th className="py-1.5 pr-3">Auth Hint</th>
                    <th className="py-1.5">Location</th>
                  </tr>
                </thead>
                <tbody>
                  {report.repo_map.discovered_routes.slice(0, 50).map((r, i) => (
                    <tr key={`${r.file}-${r.line}-${i}`} className="border-b border-slate-800/50">
                      <td className="py-1.5 pr-3 font-semibold text-blue-300">{r.method}</td>
                      <td className="py-1.5 pr-3">
                        <code>{r.path}</code>
                      </td>
                      <td className="py-1.5 pr-3">{r.handler || "-"}</td>
                      <td className="py-1.5 pr-3">{r.auth_hint ? "Yes" : "Unverified"}</td>
                      <td className="py-1.5 text-slate-400">
                        <code>
                          {r.file}:{r.line}
                        </code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Live Verification */}
      {tab === "live" && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          {!report.live_probe ? (
            <p className="text-sm text-slate-400">
              No live deployment URL was provided for this scan. Add a Live URL and verify ownership to run safe Code-to-Live verification probes.
            </p>
          ) : (
            <div className="space-y-2 text-sm text-slate-300">
              <div>
                <strong>Target URL:</strong> <code>{report.live_probe.target_url}</code>
              </div>
              <div>
                <strong>Ownership Verified:</strong>{" "}
                <span className={report.live_probe.verified ? "text-emerald-400" : "text-red-400"}>
                  {report.live_probe.verified
                    ? `Yes (${report.live_probe.verification_method})`
                    : `Blocked (${report.live_probe.verification_method})`}
                </span>
              </div>
              <div>
                <strong>Probes Run:</strong> {report.live_probe.probes_run} · <strong>Code Routes Checked:</strong>{" "}
                {report.live_probe.routes_checked}
              </div>
              <p className="rounded-lg bg-slate-950 p-3 text-xs text-slate-300">{report.live_probe.status_note}</p>
            </div>
          )}
        </div>
      )}

      {/* Tab 4: Interactive Repo & Audit Q&A */}
      {tab === "qa" && (
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Ask About This Repository & Audit</h3>
            <p className="text-xs text-slate-400">
              Grounded in the functional repo map, saved file excerpts, and findings (uses LangChain when an API key is configured, or deterministic matching otherwise).
            </p>
          </div>
          <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-slate-300">LangChain Q&A Model (BYOK)</span>
              {llmStatus && (
                <span
                  className={`rounded px-2 py-0.5 text-[11px] ${
                    llmStatus.configured
                      ? "bg-emerald-950/60 text-emerald-300"
                      : activeLlm.apiKey.trim() || activeLlm.provider === "ollama"
                      ? "bg-blue-950/60 text-blue-300"
                      : "bg-amber-950/60 text-amber-300"
                  }`}
                >
                  {llmStatus.configured
                    ? `Server env ready: ${llmStatus.provider} (${llmStatus.model})`
                    : activeLlm.apiKey.trim()
                    ? "Using in-memory BYOK API key"
                    : activeLlm.provider === "ollama"
                    ? "Using local Ollama"
                    : "No server env key — paste a key below or set GEMINI_API_KEY / OPENROUTER_API_KEY / OPENAI_API_KEY"}
                </span>
              )}
            </div>
            <div className="grid gap-2 sm:grid-cols-3">
              <select
                value={activeLlm.provider}
                onChange={(e) => updateLlm({ provider: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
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
                value={activeLlm.model}
                onChange={(e) => updateLlm({ model: e.target.value })}
                placeholder="Model override (optional)"
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="password"
                value={activeLlm.apiKey}
                onChange={(e) => updateLlm({ apiKey: e.target.value })}
                placeholder="API key (in-memory only)"
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {[
              "What is this project actually doing? Explain the architecture.",
              "How does authentication work in this repo?",
              "What are the highest-risk issues to fix before deploying?",
              "Which files handle database or external API calls?",
            ].map((prompt) => (
              <button
                key={prompt}
                type="button"
                onClick={(e) => void handleAsk(e, prompt)}
                className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700"
              >
                {prompt}
              </button>
            ))}
          </div>
          <form onSubmit={(e) => void handleAsk(e)} className="flex gap-2">
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask anything about files, routes, architecture, or findings..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder-slate-500"
            />
            <button
              type="submit"
              disabled={qaLoading}
              className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
            >
              {qaLoading ? "Thinking..." : "Ask"}
            </button>
          </form>
          {qaError && <div className="text-xs text-red-400">{qaError}</div>}
          <div className="space-y-3">
            {qaHistory.map((item, idx) => (
              <div key={idx} className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-4 text-xs">
                <div className="font-semibold text-blue-300">Q: {item.q}</div>
                <pre className="whitespace-pre-wrap font-sans text-sm text-slate-200">{item.a.answer}</pre>
                {!item.a.used_llm && item.a.llm_error && (
                  <div className="rounded border border-amber-900/60 bg-amber-950/30 px-2.5 py-1.5 text-[11px] text-amber-300">
                    LLM fallback reason: {item.a.llm_error}
                  </div>
                )}
                <div className="flex flex-wrap gap-1.5 text-[11px] text-slate-400">
                  <span>
                    Source:{" "}
                    {item.a.used_llm
                      ? `LangChain${item.a.llm_model ? ` (${item.a.llm_model})` : ""}`
                      : "Deterministic Index"}
                  </span>
                  {item.a.referenced_files.map((rf) => (
                    <code key={rf} className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                      {rf}
                    </code>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tab 5: Scan-to-Scan Diff & GitHub CI Gate */}
      {tab === "diff" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-100">Compare Against Previous Scan</h3>
            <select
              value={prevJobId}
              onChange={(e) => void handleCompare(e.target.value)}
              className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
            >
              <option value="">Select an earlier completed scan...</option>
              {allJobs
                .filter((j) => j.job_id !== job.job_id && j.status === "done")
                .map((j) => (
                  <option key={j.job_id} value={j.job_id}>
                    {j.repo_name} ({j.overall_score}/100 · {j.verdict}) — {j.created_at.slice(0, 19)}
                  </option>
                ))}
            </select>
            {diffError && <div className="text-xs text-red-400">{diffError}</div>}
            {diffResult && (
              <div className="space-y-3 pt-2 text-xs">
                <div className="flex flex-wrap gap-3">
                  <span className="rounded bg-slate-800 px-3 py-1.5 text-slate-200">
                    Delta:{" "}
                    <strong className={diffResult.score_delta >= 0 ? "text-emerald-400" : "text-red-400"}>
                      {diffResult.score_delta >= 0 ? `+${diffResult.score_delta}` : diffResult.score_delta}
                    </strong>{" "}
                    ({diffResult.previous_score} → {diffResult.current_score})
                  </span>
                  <span className="rounded bg-emerald-950/60 px-3 py-1.5 text-emerald-300">
                    Fixed: {diffResult.fixed_findings.length}
                  </span>
                  <span className="rounded bg-red-950/60 px-3 py-1.5 text-red-300">
                    New: {diffResult.new_findings.length}
                  </span>
                </div>
                <div>
                  <div className="mb-1 font-semibold text-slate-300">PR Review Comment Preview</div>
                  <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 text-slate-300">
                    {diffResult.pr_comment_markdown}
                  </pre>
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-2">
            <h3 className="text-sm font-semibold text-slate-100">GitHub Actions CI Gate (.github/workflows/preflight.yml)</h3>
            <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 text-xs text-slate-300">
              {ciYaml || "Loading workflow template..."}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
