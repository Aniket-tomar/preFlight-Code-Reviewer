"use client";

import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Download,
  FileCode2,
  GitCompare,
  Globe,
  KeyRound,
  Layers,
  MessageSquare,
  Search,
  Send,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import AnimatedContent from "@/components/AnimatedContent";
import CountUp from "@/components/CountUp";
import FadeContent from "@/components/FadeContent";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { artifactUrl, askScanQuestion, explainFinding, getApiBase, getCiWorkflow, getScanDiff } from "@/lib/api";
import type {
  Finding,
  FindingExplanation,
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

const SEV_BADGE: Record<Severity, string> = {
  critical: "border-red-900/70 bg-red-950/50 text-red-300",
  high: "border-orange-900/70 bg-orange-950/50 text-orange-300",
  medium: "border-amber-900/70 bg-amber-950/50 text-amber-300",
  low: "border-sky-900/70 bg-sky-950/50 text-sky-300",
  info: "border-zinc-800 bg-zinc-900 text-zinc-400",
};

const SEV_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable
    }
  }

  return (
    <button
      type="button"
      onClick={() => void onCopy()}
      className="inline-flex items-center gap-1 rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400 transition hover:border-zinc-700 hover:text-zinc-200"
    >
      {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

export function ReportView({ detail, allJobs, llmConfig, onLlmConfigChange, llmStatus }: ReportViewProps) {
  const { job, report } = detail;
  const [tab, setTab] = useState<"findings" | "qa" | "architecture" | "live" | "diff">("findings");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [catFilter, setCatFilter] = useState<string>("all");
  const [findingQuery, setFindingQuery] = useState("");
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [showQuickWins, setShowQuickWins] = useState(true);

  const [showQaSettings, setShowQaSettings] = useState(false);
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

  const [explanations, setExplanations] = useState<Record<string, FindingExplanation>>({});
  const [openExplanations, setOpenExplanations] = useState<Record<string, boolean>>({});
  const [explainingId, setExplainingId] = useState<Record<string, boolean>>({});
  const [explainErrors, setExplainErrors] = useState<Record<string, string>>({});

  const [prevJobId, setPrevJobId] = useState("");
  const [diffResult, setDiffResult] = useState<ScanDiff | null>(null);
  const [ciYaml, setCiYaml] = useState("");
  const [diffError, setDiffError] = useState("");

  async function handleExplainFinding(f: Finding) {
    if (explanations[f.id]) {
      setOpenExplanations((prev) => ({ ...prev, [f.id]: !prev[f.id] }));
      return;
    }
    setExplainErrors((prev) => ({ ...prev, [f.id]: "" }));
    setExplainingId((prev) => ({ ...prev, [f.id]: true }));
    try {
      const res = await explainFinding(job.job_id, f.id, {
        llm_provider: activeLlm.provider,
        llm_model: activeLlm.model.trim(),
        llm_api_key: activeLlm.apiKey.trim(),
      });
      setExplanations((prev) => ({ ...prev, [f.id]: res }));
      setOpenExplanations((prev) => ({ ...prev, [f.id]: true }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to generate explanation.";
      if (msg === "Not Found") {
        // Graceful fallback if the running API server hasn't been restarted since /explain was added
        try {
          const qa = await askScanQuestion(job.job_id, {
            question: `Explain the finding "${f.title}" (${f.rule}, severity ${f.severity}) at ${f.file}:${f.line_start}. Message: ${f.message}. Explain why it is risky and how to fix it.`,
            llm_provider: activeLlm.provider,
            llm_model: activeLlm.model.trim(),
            llm_api_key: activeLlm.apiKey.trim(),
          });
          setExplanations((prev) => ({
            ...prev,
            [f.id]: {
              finding_id: f.id,
              summary: qa.answer,
              risk_impact: "",
              remediation_steps: f.fix_suggestion ? [f.fix_suggestion] : [],
              suggested_patch: "",
              used_llm: qa.used_llm,
              llm_model: qa.llm_model,
              llm_error: qa.llm_error,
            },
          }));
          setOpenExplanations((prev) => ({ ...prev, [f.id]: true }));
          return;
        } catch (fallbackErr) {
          setExplainErrors((prev) => ({
            ...prev,
            [f.id]: fallbackErr instanceof Error ? fallbackErr.message : msg,
          }));
          return;
        }
      }
      setExplainErrors((prev) => ({
        ...prev,
        [f.id]: msg,
      }));
    } finally {
      setExplainingId((prev) => ({ ...prev, [f.id]: false }));
    }
  }

  function handleFollowUpFinding(f: Finding) {
    setTab("qa");
    setQuestion(`Explain how to fix "${f.title}" (${f.rule}) in ${f.file}:${f.line_start} safely.`);
  }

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
      <FadeContent trigger="mount" duration={0.25}>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-10 text-center">
          <div className="mx-auto mb-4 h-7 w-7 animate-spin rounded-full border-2 border-zinc-300 border-t-transparent" />
          <h3 className="text-base font-medium text-zinc-100">
            {job.status === "queued" ? "Queued" : "Auditing"} <code className="text-zinc-300">{job.repo_name}</code>
          </h3>
          <p className="mt-1.5 text-xs text-zinc-400">
            Mapping files, checking security &amp; production readiness, and building context index...
          </p>
        </div>
      </FadeContent>
    );
  }

  if (job.status === "failed" || !report) {
    return (
      <div className="rounded-xl border border-red-900/70 bg-red-950/20 p-6">
        <div className="flex items-center gap-2 text-sm font-medium text-red-300">
          <AlertTriangle className="h-4 w-4" />
          <span>Audit failed for {job.repo_name}</span>
        </div>
        <p className="mt-2 text-xs text-red-300/80">{job.error || "Report data could not be loaded."}</p>
      </div>
    );
  }

  const verdictMeta = {
    READY: {
      label: "Ready to ship",
      note: "Passed pre-ship checks",
      dot: "bg-emerald-400",
      badge: "border-emerald-900/60 bg-emerald-950/30 text-emerald-300",
      bar: "bg-emerald-400",
    },
    NEEDS_FIXES: {
      label: "Needs review",
      note: "Address flagged issues before deploy",
      dot: "bg-amber-400",
      badge: "border-amber-900/60 bg-amber-950/30 text-amber-300",
      bar: "bg-amber-400",
    },
    NOT_READY: {
      label: "Not ready",
      note: "Resolve critical blockers before deploy",
      dot: "bg-red-400",
      badge: "border-red-900/60 bg-red-950/30 text-red-300",
      bar: "bg-red-400",
    },
  }[report.verdict];

  const qLower = findingQuery.trim().toLowerCase();
  const activeFindings = report.findings
    .filter((f) => (showSuppressed ? f.false_positive : !f.false_positive))
    .filter((f) => sevFilter === "all" || f.severity === sevFilter)
    .filter((f) => catFilter === "all" || f.category === catFilter)
    .filter((f) => {
      if (!qLower) return true;
      return (
        f.title.toLowerCase().includes(qLower) ||
        f.file.toLowerCase().includes(qLower) ||
        f.rule.toLowerCase().includes(qLower) ||
        f.message.toLowerCase().includes(qLower)
      );
    })
    .sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);

  const suppressedCount = report.findings.filter((f) => f.false_positive).length;
  const activeCount = report.findings.length - suppressedCount;
  const sig = report.repo_map.production_signals;

  const qaReadyText = activeLlm.apiKey.trim()
    ? `BYOK (${activeLlm.provider === "auto" ? "auto" : activeLlm.provider})`
    : llmStatus?.configured
    ? `${llmStatus.provider} · ${activeLlm.model.trim() || llmStatus.model}`
    : activeLlm.provider === "ollama"
    ? "Ollama (local)"
    : "No key set";

  return (
    <FadeContent trigger="mount" duration={0.25} className="space-y-5">
      {/* Header Summary */}
      <div className="flex flex-col gap-4 rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="truncate text-xl font-semibold tracking-tight text-zinc-100">{job.repo_name}</h2>
            <span className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-400">
              {report.source_type}
            </span>
            <span className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-400">
              LLM: {report.llm_used}
            </span>
          </div>
          <p className="text-xs text-zinc-400">
            {report.repo_map.total_files} files ({report.repo_map.total_lines.toLocaleString()} lines) ·{" "}
            {report.repo_map.discovered_routes.length} routes · {report.duration_seconds.toFixed(2)}s
          </p>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {(["REPORT.md", "REPORT.pdf", "ARCHITECTURE.md", "report.json", "report.html"] as const).map((art) => (
              <a
                key={art}
                href={artifactUrl(job.job_id, art)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-300 transition hover:border-zinc-700 hover:text-zinc-100"
              >
                <Download className="h-3 w-3 text-zinc-500" />
                {art}
              </a>
            ))}
          </div>
        </div>

        <div className="min-w-[230px] shrink-0 rounded-xl border border-zinc-800 bg-zinc-950 p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-baseline gap-1 tabular-nums">
              <span className="text-2xl font-semibold tracking-tight text-zinc-100">
                <CountUp to={report.overall_score} duration={0.7} trigger="load" />
              </span>
              <span className="text-xs text-zinc-500">/ 100</span>
            </div>
            <Badge variant="outline" className={`gap-1.5 px-2.5 py-0.5 text-[11px] font-medium ${verdictMeta.badge}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${verdictMeta.dot}`} />
              {verdictMeta.label}
            </Badge>
          </div>
          <Progress
            value={report.overall_score}
            className="h-1.5 bg-zinc-800"
            indicatorClassName={verdictMeta.bar}
          />
          <p className="text-[11px] text-zinc-500">{verdictMeta.note}</p>
        </div>
      </div>

      {/* Category Scores */}
      <AnimatedContent
        trigger="mount"
        distance={8}
        duration={0.28}
        stagger={0.04}
        className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
      >
        {report.category_scores.map((cs) => (
          <div key={cs.category} className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              {cs.category.replace("_", " ")}
            </div>
            <div className="mt-1 text-2xl font-semibold text-zinc-100 tabular-nums">
              <CountUp to={cs.score} duration={0.6} trigger="load" />
              <span className="text-xs font-normal text-zinc-500">/100</span>
            </div>
            <div className="mt-2.5 flex flex-wrap gap-1.5 text-[11px] text-zinc-400">
              <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5">
                C {cs.finding_counts.critical ?? 0}
              </span>
              <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5">
                H {cs.finding_counts.high ?? 0}
              </span>
              <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5">
                M {cs.finding_counts.medium ?? 0}
              </span>
              <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5">
                L {cs.finding_counts.low ?? 0}
              </span>
            </div>
          </div>
        ))}
      </AnimatedContent>

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-zinc-800">
        {(
          [
            ["findings", `Findings (${activeCount})`, ShieldAlert],
            ["qa", "Ask AI", MessageSquare],
            ["architecture", "Architecture", Layers],
            ["live", "Live Check", Globe],
            ["diff", "Compare & CI", GitCompare],
          ] as const
        ).map(([key, label, Icon]) => (
          <button
            key={key}
            type="button"
            onClick={() => {
              setTab(key);
              if (key === "diff" && !ciYaml) void handleLoadCi();
            }}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3.5 py-2.5 text-xs font-medium transition ${
              tab === key
                ? "border-zinc-100 text-zinc-100"
                : "border-transparent text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Tab 1: Findings */}
      {tab === "findings" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-4">
          {report.quick_wins.length > 0 && (
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
              <button
                type="button"
                onClick={() => setShowQuickWins((v) => !v)}
                className="flex w-full items-center justify-between text-left"
              >
                <span className="text-xs font-medium text-zinc-200">
                  Top Priority Fixes ({report.quick_wins.length})
                </span>
                <ChevronDown className={`h-3.5 w-3.5 text-zinc-500 transition ${showQuickWins ? "rotate-180" : ""}`} />
              </button>
              {showQuickWins && (
                <ol className="mt-2.5 list-decimal space-y-1.5 pl-4 text-xs text-zinc-400">
                  {report.quick_wins.map((qw, idx) => (
                    <li key={idx}>{qw}</li>
                  ))}
                </ol>
              )}
            </div>
          )}

          {/* Search & Filters */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(["all", "critical", "high", "medium", "low"] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSevFilter(s)}
                  className={`rounded-md border px-2.5 py-1 text-xs capitalize transition ${
                    sevFilter === s
                      ? "border-zinc-600 bg-zinc-800 text-zinc-100"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {s}
                </button>
              ))}
              <select
                value={catFilter}
                onChange={(e) => setCatFilter(e.target.value)}
                className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-300 focus:border-zinc-600 focus:outline-none"
              >
                <option value="all">All categories</option>
                <option value="security">Security</option>
                <option value="reliability">Reliability</option>
                <option value="config">Config</option>
                <option value="dependencies">Dependencies</option>
                <option value="live_security">Live security</option>
              </select>
            </div>

            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                <input
                  type="text"
                  value={findingQuery}
                  onChange={(e) => setFindingQuery(e.target.value)}
                  placeholder="Filter findings..."
                  className="w-44 rounded-md border border-zinc-800 bg-zinc-950 py-1 pl-8 pr-2.5 text-xs text-zinc-200 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none sm:w-56"
                />
              </div>
              {suppressedCount > 0 && (
                <button
                  type="button"
                  onClick={() => setShowSuppressed((v) => !v)}
                  className="text-xs text-zinc-400 underline-offset-2 hover:text-zinc-200 hover:underline"
                >
                  {showSuppressed ? "Active" : `Suppressed (${suppressedCount})`}
                </button>
              )}
            </div>
          </div>

          {activeFindings.length === 0 ? (
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/30 p-8 text-center text-xs text-zinc-500">
              No findings match the current filter.
            </div>
          ) : (
            <div className="space-y-2.5">
              {activeFindings.map((f: Finding) => {
                const exp = explanations[f.id];
                const isOpen = !!openExplanations[f.id];
                const isBusy = !!explainingId[f.id];
                const expErr = explainErrors[f.id];

                return (
                  <div key={f.id} className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-medium uppercase ${SEV_BADGE[f.severity]}`}
                      >
                        {f.severity}
                      </span>
                      <span className="text-sm font-medium text-zinc-100">{f.title}</span>
                      <div className="ml-auto flex items-center gap-2">
                        <span className="hidden sm:inline text-[11px] text-zinc-500">
                          {f.rule} · {f.source}
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleExplainFinding(f)}
                          disabled={isBusy}
                          className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-900 disabled:opacity-50"
                        >
                          <Sparkles className="h-3 w-3 text-zinc-400" />
                          <span>
                            {isBusy
                              ? "Explaining..."
                              : exp
                              ? isOpen
                                ? "Hide AI"
                                : "Show AI"
                              : "Explain with AI"}
                          </span>
                        </button>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                      <span className="inline-flex items-center gap-1.5">
                        <FileCode2 className="h-3.5 w-3.5 text-zinc-500" />
                        <code className="text-zinc-300">
                          {f.file}:{f.line_start}
                        </code>
                      </span>
                      <span className="sm:hidden text-[11px] text-zinc-500">
                        · {f.rule}
                      </span>
                    </div>

                    <p className="text-xs leading-relaxed text-zinc-300">{f.message}</p>

                    {f.evidence && (
                      <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 text-[11px] text-zinc-300">
                        <code>{f.evidence}</code>
                      </pre>
                    )}

                    {f.ai_explanation && !exp && (
                      <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs text-zinc-300">
                        <span className="font-medium text-zinc-200">AI Triage:</span> {f.ai_explanation}
                      </div>
                    )}

                    {f.false_positive && (
                      <div className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-400">
                        <span className="font-medium text-zinc-300">Suppressed:</span> {f.false_positive_reason}
                      </div>
                    )}

                    {f.fix_suggestion && !f.false_positive && !isOpen && (
                      <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs text-zinc-300">
                        <span className="font-medium text-emerald-400">Fix:</span> {f.fix_suggestion}
                      </div>
                    )}

                    {expErr && (
                      <div className="rounded-md border border-red-900/60 bg-red-950/20 px-3 py-1.5 text-[11px] text-red-300">
                        {expErr}
                      </div>
                    )}

                    {exp && isOpen && (
                      <FadeContent
                        trigger="mount"
                        duration={0.2}
                        className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 pb-2">
                          <span className="inline-flex items-center gap-1.5 font-medium text-zinc-200">
                            <Sparkles className="h-3.5 w-3.5 text-zinc-400" />
                            <span>
                              {exp.used_llm
                                ? `AI Explanation (${exp.llm_model || "LangChain"})`
                                : "Grounded Explanation (Deterministic)"}
                            </span>
                          </span>
                          <div className="flex items-center gap-1.5">
                            <CopyButton
                              text={[
                                exp.summary,
                                exp.risk_impact ? `Impact: ${exp.risk_impact}` : "",
                                exp.remediation_steps.length
                                  ? `Steps:\n${exp.remediation_steps.map((s, i) => `${i + 1}. ${s}`).join("\n")}`
                                  : "",
                                exp.suggested_patch ? `Patch:\n${exp.suggested_patch}` : "",
                              ]
                                .filter(Boolean)
                                .join("\n\n")}
                            />
                            <button
                              type="button"
                              onClick={() => handleFollowUpFinding(f)}
                              className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 transition hover:border-zinc-700 hover:text-zinc-100"
                            >
                              Follow up in Ask AI
                            </button>
                          </div>
                        </div>

                        <div className="space-y-1">
                          <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                            What&apos;s happening
                          </div>
                          <p className="leading-relaxed text-zinc-200 whitespace-pre-wrap">{exp.summary}</p>
                        </div>

                        {exp.risk_impact && (
                          <div className="space-y-1">
                            <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                              Impact
                            </div>
                            <p className="leading-relaxed text-zinc-300">{exp.risk_impact}</p>
                          </div>
                        )}

                        {exp.remediation_steps.length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                              How to fix
                            </div>
                            <ol className="list-decimal space-y-1 pl-4 text-zinc-300">
                              {exp.remediation_steps.map((step, i) => (
                                <li key={i}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        )}

                        {exp.suggested_patch && (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between">
                              <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                                Suggested code
                              </span>
                              <CopyButton text={exp.suggested_patch} />
                            </div>
                            <pre className="overflow-x-auto rounded-md border border-zinc-800 bg-zinc-900/60 p-2.5 text-[11px] text-zinc-200">
                              <code>{exp.suggested_patch}</code>
                            </pre>
                          </div>
                        )}

                        {!exp.used_llm && exp.llm_error && (
                          <div className="rounded border border-amber-900/60 bg-amber-950/20 px-2.5 py-1.5 text-[11px] text-amber-300">
                            Fallback reason: {exp.llm_error}
                          </div>
                        )}
                      </FadeContent>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </FadeContent>
      )}

      {/* Tab 2: Ask AI (Q&A) */}
      {tab === "qa" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-4">
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-medium text-zinc-100">Ask about this repository</h3>
                <p className="text-xs text-zinc-400">
                  Grounded in scanned file excerpts, architecture map, and findings.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowQaSettings((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-300 transition hover:border-zinc-700"
              >
                <KeyRound className="h-3 w-3 text-zinc-500" />
                <span>{qaReadyText}</span>
                <ChevronDown className={`h-3 w-3 text-zinc-500 transition ${showQaSettings ? "rotate-180" : ""}`} />
              </button>
            </div>

            {showQaSettings && (
              <div className="grid gap-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3 sm:grid-cols-3">
                <select
                  value={activeLlm.provider}
                  onChange={(e) => updateLlm({ provider: e.target.value })}
                  className="rounded-md border border-zinc-800 bg-zinc-900/70 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-zinc-600 focus:outline-none"
                >
                  <option value="auto">Auto (env / key)</option>
                  <option value="openrouter">OpenRouter</option>
                  <option value="gemini">Gemini</option>
                  <option value="openai">OpenAI</option>
                  <option value="ollama">Ollama (Local)</option>
                  <option value="none">None (Deterministic)</option>
                </select>
                <input
                  type="text"
                  value={activeLlm.model}
                  onChange={(e) => updateLlm({ model: e.target.value })}
                  placeholder="Model override (optional)"
                  className="rounded-md border border-zinc-800 bg-zinc-900/70 px-2.5 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                />
                <input
                  type="password"
                  value={activeLlm.apiKey}
                  onChange={(e) => updateLlm({ apiKey: e.target.value })}
                  placeholder="BYOK key (in-memory only)"
                  className="rounded-md border border-zinc-800 bg-zinc-900/70 px-2.5 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
                />
              </div>
            )}

            <div className="flex flex-wrap gap-1.5">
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
                  className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-400 transition hover:border-zinc-700 hover:text-zinc-200"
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
                placeholder="Ask anything about files, routes, auth, or findings..."
                className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2 text-sm text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
              />
              <button
                type="submit"
                disabled={qaLoading}
                className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-100 px-4 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" />
                <span>{qaLoading ? "Thinking..." : "Ask"}</span>
              </button>
            </form>

            {qaError && <div className="text-xs text-red-400">{qaError}</div>}

            {qaHistory.length > 0 && (
              <div className="space-y-3 pt-1">
                {qaHistory.map((item, idx) => (
                  <FadeContent
                    key={idx}
                    trigger="mount"
                    duration={0.22}
                    className="space-y-2.5 rounded-lg border border-zinc-800 bg-zinc-950 p-4"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="text-xs font-medium text-zinc-200">{item.q}</div>
                      <CopyButton text={item.a.answer} />
                    </div>
                    <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed text-zinc-300">
                      {item.a.answer}
                    </pre>
                    {!item.a.used_llm && item.a.llm_error && (
                      <div className="rounded-md border border-amber-900/60 bg-amber-950/20 px-2.5 py-1.5 text-[11px] text-amber-300">
                        Fallback reason: {item.a.llm_error}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11px] text-zinc-500">
                      <span className="rounded border border-zinc-800 bg-zinc-900 px-2 py-0.5 text-zinc-300">
                        {item.a.used_llm
                          ? `LangChain · ${item.a.llm_model || "LLM"}`
                          : "Deterministic Index"}
                      </span>
                      {item.a.referenced_files.map((rf) => (
                        <code key={rf} className="rounded border border-zinc-800 bg-zinc-900/60 px-1.5 py-0.5 text-zinc-400">
                          {rf}
                        </code>
                      ))}
                    </div>
                  </FadeContent>
                ))}
              </div>
            )}
          </div>
        </FadeContent>
      )}

      {/* Tab 3: Architecture */}
      {tab === "architecture" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-4">
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 space-y-2.5">
            <div className="text-xs font-medium text-zinc-200">Production Checklist &amp; Stack</div>
            <div className="flex flex-wrap gap-1.5 text-xs">
              <span className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-zinc-300">
                Stack: {report.repo_map.frameworks.join(", ") || "None detected"}
              </span>
              {(
                [
                  ["Dockerfile", sig.has_dockerfile],
                  [".env.example", sig.has_env_example],
                  [".gitignore", sig.has_gitignore],
                  ["CI Pipeline", sig.has_ci],
                  ["Tests", sig.has_tests],
                  ["/health", sig.has_health_endpoint],
                ] as const
              ).map(([label, ok]) => (
                <span
                  key={label}
                  className={`rounded border px-2.5 py-1 ${
                    ok
                      ? "border-emerald-900/60 bg-emerald-950/30 text-emerald-300"
                      : "border-zinc-800 bg-zinc-950 text-zinc-500"
                  }`}
                >
                  {ok ? "✓" : "–"} {label}
                </span>
              ))}
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            {Object.entries(report.repo_map.groups).map(([groupName, files]) => (
              <div key={groupName} className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
                <h4 className="text-xs font-medium capitalize text-zinc-200">
                  {groupName.replace(/_/g, " ")} <span className="text-zinc-500">({files.length})</span>
                </h4>
                <ul className="mt-2.5 max-h-64 space-y-2 overflow-y-auto text-xs">
                  {files.slice(0, 30).map((fs) => (
                    <li key={fs.path} className="border-b border-zinc-800/60 pb-1.5 last:border-0">
                      <code className="text-zinc-200">{fs.path}</code>
                      <div className="mt-0.5 text-zinc-500">{fs.summary}</div>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          {report.repo_map.discovered_routes.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
              <h4 className="mb-3 text-xs font-medium text-zinc-200">
                Discovered HTTP Routes ({report.repo_map.discovered_routes.length})
              </h4>
              <table className="w-full text-left text-xs text-zinc-300">
                <thead className="border-b border-zinc-800 text-zinc-500">
                  <tr>
                    <th className="py-1.5 pr-3 font-medium">Method</th>
                    <th className="py-1.5 pr-3 font-medium">Path</th>
                    <th className="py-1.5 pr-3 font-medium">Handler</th>
                    <th className="py-1.5 pr-3 font-medium">Auth Hint</th>
                    <th className="py-1.5 font-medium">Location</th>
                  </tr>
                </thead>
                <tbody>
                  {report.repo_map.discovered_routes.slice(0, 50).map((r, i) => (
                    <tr key={`${r.file}-${r.line}-${i}`} className="border-b border-zinc-800/50 last:border-0">
                      <td className="py-1.5 pr-3 font-mono text-zinc-200">{r.method}</td>
                      <td className="py-1.5 pr-3">
                        <code>{r.path}</code>
                      </td>
                      <td className="py-1.5 pr-3 text-zinc-400">{r.handler || "-"}</td>
                      <td className="py-1.5 pr-3 text-zinc-400">{r.auth_hint ? "Yes" : "Unverified"}</td>
                      <td className="py-1.5 text-zinc-500">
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
        </FadeContent>
      )}

      {/* Tab 4: Live Verification */}
      {tab === "live" && (
        <FadeContent trigger="mount" duration={0.22}>
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
            {!report.live_probe ? (
              <p className="text-xs text-zinc-400">
                No live deployment URL was provided for this scan. Expand &ldquo;Live deployment check&rdquo; when
                launching a scan to run ownership-verified HTTP checks.
              </p>
            ) : (
              <div className="space-y-2.5 text-xs text-zinc-300">
                <div>
                  <span className="text-zinc-500">Target URL:</span>{" "}
                  <code className="text-zinc-100">{report.live_probe.target_url}</code>
                </div>
                <div>
                  <span className="text-zinc-500">Ownership Verified:</span>{" "}
                  <span className={report.live_probe.verified ? "text-emerald-400" : "text-red-400"}>
                    {report.live_probe.verified
                      ? `Yes (${report.live_probe.verification_method})`
                      : `Blocked (${report.live_probe.verification_method})`}
                  </span>
                </div>
                <div>
                  <span className="text-zinc-500">Probes Run:</span> {report.live_probe.probes_run} ·{" "}
                  <span className="text-zinc-500">Routes Checked:</span> {report.live_probe.routes_checked}
                </div>
                <p className="rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-zinc-300">
                  {report.live_probe.status_note}
                </p>
              </div>
            )}
          </div>
        </FadeContent>
      )}

      {/* Tab 5: Compare & CI */}
      {tab === "diff" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-4">
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 space-y-3">
            <h3 className="text-xs font-medium text-zinc-200">Compare against an earlier scan</h3>
            <select
              value={prevJobId}
              onChange={(e) => void handleCompare(e.target.value)}
              className="w-full max-w-md rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-200 focus:border-zinc-600 focus:outline-none"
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
              <div className="space-y-3 pt-1 text-xs">
                <div className="flex flex-wrap gap-2">
                  <span className="rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-zinc-300">
                    Delta:{" "}
                    <strong className={diffResult.score_delta >= 0 ? "text-emerald-400" : "text-red-400"}>
                      {diffResult.score_delta >= 0 ? `+${diffResult.score_delta}` : diffResult.score_delta}
                    </strong>{" "}
                    ({diffResult.previous_score} → {diffResult.current_score})
                  </span>
                  <span className="rounded-md border border-emerald-900/60 bg-emerald-950/30 px-3 py-1.5 text-emerald-300">
                    Fixed: {diffResult.fixed_findings.length}
                  </span>
                  <span className="rounded-md border border-red-900/60 bg-red-950/30 px-3 py-1.5 text-red-300">
                    New: {diffResult.new_findings.length}
                  </span>
                </div>
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="font-medium text-zinc-300">PR Review Comment</span>
                    <CopyButton text={diffResult.pr_comment_markdown} />
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-zinc-300">
                    {diffResult.pr_comment_markdown}
                  </pre>
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-medium text-zinc-200">
                GitHub Actions CI Gate (<code>.github/workflows/preflight.yml</code>)
              </h3>
              {ciYaml && <CopyButton text={ciYaml} />}
            </div>
            <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-300">
              {ciYaml || "Loading workflow template..."}
            </pre>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-medium text-zinc-200">GitHub Pull Request Webhook Bot</h3>
              <CopyButton text={`${getApiBase()}/api/webhooks/github`} label="Copy URL" />
            </div>
            <p className="text-xs text-zinc-400">
              Point a GitHub repository webhook (<code>pull_request</code> events,{" "}
              <code>application/json</code>) to{" "}
              <code className="text-zinc-200">{getApiBase()}/api/webhooks/github</code> with{" "}
              <code>GITHUB_WEBHOOK_SECRET</code> and <code>GITHUB_TOKEN</code> configured on the server to
              auto-audit PRs and post review comments.
            </p>
          </div>
        </FadeContent>
      )}
    </FadeContent>
  );
}
