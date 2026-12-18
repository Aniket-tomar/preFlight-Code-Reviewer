"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Cpu,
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
  Terminal,
  X,
} from "lucide-react";
import AnimatedContent from "@/components/AnimatedContent";
import { ArchitectureGraph } from "@/components/ArchitectureGraph";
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
  exportEnabled?: boolean;
}

const SEV_META: Record<Severity, { label: string; dot: string; text: string }> = {
  critical: { label: "Critical", dot: "bg-[#e5484d]", text: "text-[#e5484d]" },
  high: { label: "High", dot: "bg-[#e07a3d]", text: "text-[#e07a3d]" },
  medium: { label: "Medium", dot: "bg-[#d99a38]", text: "text-[#d99a38]" },
  low: { label: "Low", dot: "bg-sky-400", text: "text-sky-400" },
  info: { label: "Info", dot: "bg-zinc-500", text: "text-zinc-400" },
};

const SEV_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const CAT_LABELS: Record<string, string> = {
  security: "Security",
  reliability: "Reliability",
  config: "Configuration",
  dependencies: "Dependencies",
  live_security: "Live security",
};

function buildAgentFixPrompt(
  repoName: string,
  score: number,
  verdict: string,
  frameworks: string[],
  findings: Finding[],
  quickWins: string[]
): string {
  const lines: string[] = [
    `You are fixing issues found by Preflight in the repository "${repoName}".`,
    `Current audit status: ${score}/100 (${verdict}).`,
    `Detected stack: ${frameworks.length > 0 ? frameworks.join(", ") : "Unknown"}.`,
    "",
    "Instructions:",
    "1. Fix each issue below in priority order (critical -> high -> medium -> low).",
    "2. Inspect each referenced file carefully before editing so existing behavior stays intact.",
    "3. Keep changes clean, avoid introducing regressions or new security issues, and run the project's tests/build after your edits.",
    "4. Summarize each fix with the modified file paths and verification results.",
  ];

  if (quickWins.length > 0) {
    lines.push("", "Top priority fixes:");
    quickWins.forEach((qw, i) => lines.push(`${i + 1}. ${qw}`));
  }

  lines.push("", `Issues to fix (${findings.length}):`);
  findings.forEach((f, idx) => {
    lines.push(
      "",
      `### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title} (${f.rule})`,
      `- File: \`${f.file}:${f.line_start}\``,
      `- Category: ${f.category}`,
      `- Issue: ${f.message}`
    );
    if (f.evidence) {
      lines.push(`- Evidence:\n\`\`\`\n${f.evidence}\n\`\`\``);
    }
    if (f.ai_explanation) {
      lines.push(`- Context: ${f.ai_explanation}`);
    }
    if (f.fix_suggestion) {
      lines.push(`- Suggested fix: ${f.fix_suggestion}`);
    }
  });

  if (findings.length === 0) {
    lines.push("- No findings matched the selected filter.");
  }

  return lines.join("\n");
}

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
      className="inline-flex h-7 items-center gap-1.5 rounded-md border border-white/10 bg-[#141417] px-2.5 text-xs text-zinc-300 transition-colors hover:border-white/20 hover:text-white"
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-[#4cc38a]" strokeWidth={1.5} />
      ) : (
        <Copy className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
      )}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

export function ReportView({ detail, allJobs, llmConfig, onLlmConfigChange, llmStatus, exportEnabled = true }: ReportViewProps) {
  const { job, report } = detail;
  const [tab, setTab] = useState<"findings" | "qa" | "architecture" | "live" | "diff">("findings");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [catFilter, setCatFilter] = useState<string>("all");
  const [findingQuery, setFindingQuery] = useState("");
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [showQuickWins, setShowQuickWins] = useState(false);
  const [showFixPrompt, setShowFixPrompt] = useState(false);
  const [promptScope, setPromptScope] = useState<"high" | "all" | "filtered">("high");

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
      const msg = err instanceof Error ? err.message : "Failed to generate explanation";
      if (msg === "Not Found") {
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
    setQuestion(`Explain how to fix "${f.title}" (${f.rule}) in ${f.file}:${f.line_start} safely`);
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
      setQaError(err instanceof Error ? err.message : "Failed to answer question");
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
      setDiffError(err instanceof Error ? err.message : "Failed to compare scans");
    }
  }

  async function handleLoadCi() {
    try {
      const wf = await getCiWorkflow(75);
      setCiYaml(wf.yaml);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : "Failed to load CI workflow");
    }
  }

  if (job.status === "queued" || job.status === "running") {
    return (
      <FadeContent trigger="mount" duration={0.25}>
        <div className="border-t border-white/10 py-12">
          <div className="flex items-center gap-3">
            <div className="h-4 w-4 animate-spin rounded-full border-2 border-white border-t-transparent" />
            <h3 className="text-base font-medium text-white">
              {job.status === "queued" ? "Queued" : "Auditing"} {job.repo_name}
            </h3>
          </div>
          <p className="mt-2 text-xs text-zinc-400">
            Mapping files, running static and runtime checks, and indexing context
          </p>
        </div>
      </FadeContent>
    );
  }

  if (job.status === "failed" || !report) {
    return (
      <div className="rounded-xl border border-red-900/60 bg-red-950/20 p-6">
        <div className="flex items-center gap-2 text-sm font-medium text-red-300">
          <AlertTriangle className="h-4 w-4" strokeWidth={1.5} />
          <span>Audit failed for {job.repo_name}</span>
        </div>
        <p className="mt-2 text-xs text-red-300/80">{job.error || "Report data could not be loaded"}</p>
      </div>
    );
  }

  const verdictMeta = {
    READY: {
      label: "Ready to ship",
      note: "Passed pre-ship checks",
      dot: "bg-[#4cc38a]",
      badge: "border-emerald-900/60 bg-emerald-950/20 text-[#4cc38a]",
      bar: "bg-[#4cc38a]",
    },
    NEEDS_FIXES: {
      label: "Needs review",
      note: "Address flagged issues before deploy",
      dot: "bg-[#d99a38]",
      badge: "border-amber-900/60 bg-amber-950/20 text-[#d99a38]",
      bar: "bg-[#d99a38]",
    },
    NOT_READY: {
      label: "Not ready",
      note: "Resolve critical blockers before deploy",
      dot: "bg-[#e5484d]",
      badge: "border-red-900/60 bg-red-950/20 text-[#e5484d]",
      bar: "bg-[#e5484d]",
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

  const allSortedActive = report.findings
    .filter((f) => !f.false_positive)
    .sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  const highCriticalActive = allSortedActive.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  );
  const promptFindings =
    promptScope === "filtered"
      ? activeFindings
      : promptScope === "high" && highCriticalActive.length > 0
      ? highCriticalActive
      : allSortedActive;
  const generatedFixPrompt = showFixPrompt
    ? buildAgentFixPrompt(
        job.repo_name,
        report.overall_score,
        report.verdict,
        report.repo_map.frameworks,
        promptFindings,
        report.quick_wins
      )
    : "";

  const qaReadyText = activeLlm.apiKey.trim()
    ? `BYOK · ${activeLlm.provider === "auto" ? "auto" : activeLlm.provider}`
    : llmStatus?.configured
    ? `${llmStatus.provider} · ${activeLlm.model.trim() || llmStatus.model}`
    : activeLlm.provider === "ollama"
    ? "Ollama local"
    : "No key set";

  return (
    <FadeContent trigger="mount" duration={0.25} className="space-y-8">
      {/* Editorial Header Band */}
      <div className="flex flex-col gap-6 border-b border-white/10 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center gap-3 text-xs text-zinc-500">
            <span className="capitalize">{report.source_type}</span>
            <span>·</span>
            <span className="font-mono tabular-nums">{report.repo_map.total_files} files</span>
            <span>·</span>
            <span className="font-mono tabular-nums">{report.repo_map.total_lines.toLocaleString()} lines</span>
            <span>·</span>
            <span className="font-mono tabular-nums">{report.repo_map.discovered_routes.length} routes</span>
            <span>·</span>
            <span className="font-mono tabular-nums">{report.duration_seconds.toFixed(2)}s</span>
          </div>

          <h1 className="truncate text-3xl font-normal tracking-[-0.02em] text-white">
            {job.repo_name}
          </h1>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            {(["REPORT.md", "REPORT.pdf"] as const).map((art) =>
              exportEnabled ? (
                <a
                  key={art}
                  href={artifactUrl(job.job_id, art)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/12 bg-[#0a0a0c] px-3.5 text-xs text-zinc-300 transition-colors hover:border-white/25 hover:text-white"
                >
                  <Download className="h-3.5 w-3.5 text-zinc-500" strokeWidth={1.5} />
                  <span>{art}</span>
                </a>
              ) : (
                <Link
                  key={art}
                  href="/account"
                  title="Markdown and PDF exports require the Pro plan"
                  className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/12 bg-[#0a0a0c] px-3.5 text-xs text-zinc-400 transition-colors hover:border-white/25 hover:text-white"
                >
                  <Download className="h-3.5 w-3.5 text-zinc-500" strokeWidth={1.5} />
                  <span>{art}</span>
                  <span className="rounded bg-white/[0.08] px-1.5 py-0.5 font-mono text-[9px] text-zinc-300">
                    PRO
                  </span>
                </Link>
              )
            )}
            <button
              type="button"
              onClick={() => setShowFixPrompt((v) => !v)}
              className={`inline-flex h-8 items-center gap-1.5 rounded-full px-4 text-xs font-medium transition-colors ${
                showFixPrompt
                  ? "border border-white/25 bg-[#18181c] text-white"
                  : "bg-white text-black hover:bg-zinc-200"
              }`}
            >
              <Terminal className="h-3.5 w-3.5" strokeWidth={1.5} />
              <span>Get fix prompt</span>
            </button>
          </div>
        </div>

        {/* Readiness Telemetry Moment */}
        <div className="min-w-60 shrink-0 rounded-xl border border-white/10 bg-[#0a0a0c] p-4 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-baseline gap-1 tabular-nums">
              <span className="text-3xl font-medium tracking-tight text-white">
                <CountUp to={report.overall_score} duration={0.7} trigger="load" />
              </span>
              <span className="text-xs text-zinc-500">/ 100</span>
            </div>
            <Badge variant="outline" className={`gap-1.5 px-2.5 py-0.5 text-xs font-medium ${verdictMeta.badge}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${verdictMeta.dot}`} />
              {verdictMeta.label}
            </Badge>
          </div>
          <Progress
            value={report.overall_score}
            className="h-1 bg-white/10"
            indicatorClassName={verdictMeta.bar}
          />
          <p className="text-xs text-zinc-500">{verdictMeta.note}</p>
        </div>
      </div>

      {/* Fix Prompt Drawer */}
      {showFixPrompt && (
        <FadeContent trigger="mount" duration={0.2}>
          <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                <span className="text-sm font-medium text-zinc-100">
                  Agent fix prompt
                </span>
                <span className="font-mono text-xs text-zinc-500 tabular-nums">
                  {promptFindings.length} {promptFindings.length === 1 ? "issue" : "issues"}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded-lg border border-white/10 bg-black p-0.5 text-xs">
                  {(
                    [
                      ["high", "Critical & high"],
                      ["all", "All active"],
                      ["filtered", "Current filter"],
                    ] as const
                  ).map(([scopeKey, scopeLabel]) => (
                    <button
                      key={scopeKey}
                      type="button"
                      onClick={() => setPromptScope(scopeKey)}
                      className={`rounded-md px-2.5 py-1 transition-colors ${
                        promptScope === scopeKey
                          ? "bg-[#141417] text-white"
                          : "text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {scopeLabel}
                    </button>
                  ))}
                </div>
                <CopyButton text={generatedFixPrompt} label="Copy prompt" />
                <button
                  type="button"
                  onClick={() => setShowFixPrompt(false)}
                  title="Close"
                  className="rounded-md p-1 text-zinc-500 transition-colors hover:text-zinc-200"
                >
                  <X className="h-4 w-4" strokeWidth={1.5} />
                </button>
              </div>
            </div>
            <pre className="max-h-72 overflow-y-auto whitespace-pre-wrap rounded-lg border border-white/10 bg-black p-4 font-mono text-xs leading-6 text-zinc-300">
              {generatedFixPrompt}
            </pre>
          </div>
        </FadeContent>
      )}

      {/* Hairline-divided Category Ledger Strip (no stacked identical card shadows) */}
      <AnimatedContent
        trigger="mount"
        distance={8}
        duration={0.28}
        stagger={0.04}
        className="grid divide-y divide-white/10 rounded-xl border border-white/10 bg-[#0a0a0c] sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0"
      >
        {report.category_scores.map((cs) => (
          <div key={cs.category} className="p-5 space-y-2">
            <div className="text-xs text-zinc-400">
              {CAT_LABELS[cs.category] || cs.category.replace("_", " ")}
            </div>
            <div className="flex items-baseline gap-1 tabular-nums">
              <span className="text-2xl font-medium text-white">
                <CountUp to={cs.score} duration={0.6} trigger="load" />
              </span>
              <span className="text-xs text-zinc-500">/ 100</span>
            </div>
            <div className="flex flex-wrap gap-3 pt-1 font-mono text-xs text-zinc-500 tabular-nums">
              <span>C {cs.finding_counts.critical ?? 0}</span>
              <span>H {cs.finding_counts.high ?? 0}</span>
              <span>M {cs.finding_counts.medium ?? 0}</span>
              <span>L {cs.finding_counts.low ?? 0}</span>
            </div>
          </div>
        ))}
      </AnimatedContent>

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-6 border-b border-white/10">
        {(
          [
            ["findings", `Findings (${activeCount})`, ShieldAlert],
            ["qa", "Ask AI", MessageSquare],
            ["architecture", "Architecture", Layers],
            ["live", "Live check", Globe],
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
            className={`inline-flex h-10 items-center gap-2 border-b-2 text-sm transition-colors ${
              tab === key
                ? "border-white font-medium text-white"
                : "border-transparent font-normal text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Icon className="h-4 w-4" strokeWidth={1.5} />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Tab 1: Findings */}
      {tab === "findings" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-5">
          {report.quick_wins.length > 0 && (
            <div className="rounded-xl border border-white/10 bg-[#0a0a0c] px-4 py-3">
              <button
                type="button"
                onClick={() => setShowQuickWins((v) => !v)}
                className="flex w-full items-center justify-between text-left"
              >
                <span className="text-xs font-medium text-zinc-200">
                  Top priority fixes <span className="ml-1 font-mono text-zinc-500">{report.quick_wins.length}</span>
                </span>
                <ChevronDown
                  className={`h-4 w-4 text-zinc-500 transition-transform ${showQuickWins ? "rotate-180" : ""}`}
                  strokeWidth={1.5}
                />
              </button>
              {showQuickWins && (
                <ol className="mt-3 list-decimal space-y-2 border-t border-white/10 pt-3 pl-4 text-xs leading-5 text-zinc-400">
                  {report.quick_wins.map((qw, idx) => (
                    <li key={idx}>{qw}</li>
                  ))}
                </ol>
              )}
            </div>
          )}

          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {(["all", "critical", "high", "medium", "low"] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSevFilter(s)}
                  className={`h-8 rounded-lg border px-3 text-xs capitalize transition-colors ${
                    sevFilter === s
                      ? "border-white/20 bg-[#141417] font-medium text-white"
                      : "border-white/10 bg-black text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {s}
                </button>
              ))}
              <select
                value={catFilter}
                onChange={(e) => setCatFilter(e.target.value)}
                className="h-8 rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-300 focus:border-white/25 focus:outline-none"
              >
                <option value="all">All categories</option>
                <option value="security">Security</option>
                <option value="reliability">Reliability</option>
                <option value="config">Configuration</option>
                <option value="dependencies">Dependencies</option>
                <option value="live_security">Live security</option>
              </select>
            </div>

            <div className="flex items-center gap-3">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500"
                  strokeWidth={1.5}
                />
                <input
                  type="text"
                  value={findingQuery}
                  onChange={(e) => setFindingQuery(e.target.value)}
                  placeholder="Search"
                  className="h-8 w-44 rounded-lg border border-white/10 bg-[#0a0a0c] pl-8 pr-3 text-xs text-zinc-200 placeholder-zinc-500 focus:border-white/25 focus:outline-none sm:w-56"
                />
              </div>
              {suppressedCount > 0 && (
                <button
                  type="button"
                  onClick={() => setShowSuppressed((v) => !v)}
                  className="text-xs text-zinc-400 underline-offset-4 hover:text-white hover:underline"
                >
                  {showSuppressed ? "Active" : `Suppressed (${suppressedCount})`}
                </button>
              )}
            </div>
          </div>

          {activeFindings.length === 0 ? (
            <div className="border-t border-b border-white/10 py-10 text-center text-xs text-zinc-500">
              No findings match the current filter
            </div>
          ) : (
            <div className="divide-y divide-white/10 border-t border-b border-white/10">
              {activeFindings.map((f: Finding) => {
                const sev = SEV_META[f.severity];
                const exp = explanations[f.id];
                const isOpen = !!openExplanations[f.id];
                const isBusy = !!explainingId[f.id];
                const expErr = explainErrors[f.id];

                return (
                  <div key={f.id} className="py-5 space-y-3">
                    <div className="flex flex-wrap items-center gap-3">
                      <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${sev.text}`}>
                        <span className={`h-1.5 w-1.5 rounded-full ${sev.dot}`} />
                        {sev.label}
                      </span>
                      <span className="text-sm font-medium text-white">{f.title}</span>
                      <div className="ml-auto flex items-center gap-3">
                        <span className="hidden sm:inline font-mono text-xs text-zinc-500">
                          {f.rule} · {f.source}
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleExplainFinding(f)}
                          disabled={isBusy}
                          className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs font-medium text-zinc-200 transition-colors hover:border-white/20 hover:bg-[#141417] disabled:opacity-50"
                        >
                          <Cpu className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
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
                      <span className="inline-flex items-center gap-1.5 font-mono">
                        <FileCode2 className="h-4 w-4 text-zinc-500" strokeWidth={1.5} />
                        <span className="text-zinc-300">
                          {f.file}:{f.line_start}
                        </span>
                      </span>
                      <span className="sm:hidden font-mono text-zinc-500">· {f.rule}</span>
                    </div>

                    <p className="max-w-3xl text-sm leading-6 text-zinc-300">{f.message}</p>

                    {f.evidence && (
                      <pre className="overflow-x-auto rounded-lg border border-white/10 bg-[#0a0a0c] p-3 font-mono text-xs text-zinc-300">
                        <code>{f.evidence}</code>
                      </pre>
                    )}

                    {f.ai_explanation && !exp && (
                      <div className="border-l-2 border-white/20 pl-3 text-xs leading-5 text-zinc-300">
                        <span className="font-medium text-zinc-100">AI triage:</span> {f.ai_explanation}
                      </div>
                    )}

                    {f.false_positive && (
                      <div className="border-l-2 border-white/20 pl-3 text-xs leading-5 text-zinc-400">
                        <span className="font-medium text-zinc-200">Suppressed:</span> {f.false_positive_reason}
                      </div>
                    )}

                    {f.fix_suggestion && !f.false_positive && !isOpen && (
                      <div className="border-l-2 border-[#10b981]/60 pl-3 text-xs leading-5 text-zinc-300">
                        <span className="font-medium text-[#4cc38a]">Fix:</span> {f.fix_suggestion}
                      </div>
                    )}

                    {expErr && (
                      <div className="rounded-lg border border-red-900/60 bg-red-950/20 px-3 py-2 text-xs text-red-300">
                        {expErr}
                      </div>
                    )}

                    {exp && isOpen && (
                      <FadeContent
                        trigger="mount"
                        duration={0.2}
                        className="space-y-4 rounded-xl border border-white/10 bg-[#0a0a0c] p-4 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-3">
                          <span className="inline-flex items-center gap-2 font-medium text-zinc-200">
                            <Cpu className="h-4 w-4 text-zinc-400" strokeWidth={1.5} />
                            <span>
                              {exp.used_llm
                                ? `AI explanation · ${exp.llm_model || "LangChain"}`
                                : "Grounded explanation (Deterministic)"}
                            </span>
                          </span>
                          <div className="flex items-center gap-2">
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
                              className="inline-flex h-7 items-center rounded-md border border-white/10 bg-[#141417] px-2.5 text-xs text-zinc-300 transition-colors hover:border-white/20 hover:text-white"
                            >
                              Follow up in Ask AI
                            </button>
                          </div>
                        </div>

                        <div className="space-y-1.5">
                          <div className="font-medium text-zinc-400">Summary</div>
                          <p className="whitespace-pre-wrap text-sm leading-6 text-zinc-200">{exp.summary}</p>
                        </div>

                        {exp.risk_impact && (
                          <div className="space-y-1.5">
                            <div className="font-medium text-zinc-400">Impact</div>
                            <p className="text-xs leading-5 text-zinc-300">{exp.risk_impact}</p>
                          </div>
                        )}

                        {exp.remediation_steps.length > 0 && (
                          <div className="space-y-1.5">
                            <div className="font-medium text-zinc-400">Remediation steps</div>
                            <ol className="list-decimal space-y-1.5 pl-4 text-xs leading-5 text-zinc-300">
                              {exp.remediation_steps.map((step, i) => (
                                <li key={i}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        )}

                        {exp.suggested_patch && (
                          <div className="space-y-2">
                            <div className="flex items-center justify-between">
                              <span className="font-medium text-zinc-400">Suggested code</span>
                              <CopyButton text={exp.suggested_patch} />
                            </div>
                            <pre className="overflow-x-auto rounded-lg border border-white/10 bg-black p-3 font-mono text-xs text-zinc-200">
                              <code>{exp.suggested_patch}</code>
                            </pre>
                          </div>
                        )}

                        {!exp.used_llm && exp.llm_error && (
                          <div className="rounded-lg border border-amber-900/60 bg-amber-950/20 px-3 py-2 text-xs text-amber-300">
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

      {/* Tab 2: Ask AI */}
      {tab === "qa" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-5">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-medium text-white">Ask about this repository</h3>
                <p className="text-xs text-zinc-400">
                  Grounded in scanned file excerpts, architecture map, and findings.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowQaSettings((v) => !v)}
                className="inline-flex h-8 items-center gap-2 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-300 transition-colors hover:border-white/20"
              >
                <KeyRound className="h-3.5 w-3.5 text-zinc-500" strokeWidth={1.5} />
                <span className="font-mono">{qaReadyText}</span>
                <ChevronDown
                  className={`h-3.5 w-3.5 text-zinc-500 transition-transform ${showQaSettings ? "rotate-180" : ""}`}
                  strokeWidth={1.5}
                />
              </button>
            </div>

            {showQaSettings && (
              <div className="grid gap-2 rounded-xl border border-white/10 bg-[#0a0a0c] p-3 sm:grid-cols-3">
                <select
                  value={activeLlm.provider}
                  onChange={(e) => updateLlm({ provider: e.target.value })}
                  className="h-9 rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-100 focus:border-white/25 focus:outline-none"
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
                  placeholder="Model override"
                  className="h-9 rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                />
                <input
                  type="password"
                  value={activeLlm.apiKey}
                  onChange={(e) => updateLlm({ apiKey: e.target.value })}
                  placeholder="API key (in-memory only)"
                  className="h-9 rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                />
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              {[
                "What does this project do?",
                "How does authentication work?",
                "Highest-risk issues before deploy?",
                "Which files handle database or external APIs?",
              ].map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  onClick={(e) => void handleAsk(e, prompt)}
                  className="h-8 rounded-lg border border-white/10 bg-[#0a0a0c] px-3 text-xs text-zinc-400 transition-colors hover:border-white/20 hover:text-zinc-200"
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
                placeholder="Ask a question"
                className="h-10 flex-1 rounded-lg border border-white/10 bg-[#0a0a0c] px-3.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
              />
              <button
                type="submit"
                disabled={qaLoading}
                className="inline-flex h-10 items-center gap-1.5 rounded-full bg-white px-5 text-xs font-medium text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>{qaLoading ? "Thinking..." : "Ask"}</span>
              </button>
            </form>

            {qaError && <div className="text-xs text-red-400">{qaError}</div>}

            {qaHistory.length > 0 && (
              <div className="divide-y divide-white/10 border-t border-white/10">
                {qaHistory.map((item, idx) => (
                  <FadeContent key={idx} trigger="mount" duration={0.22} className="space-y-3 py-5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="text-sm font-medium text-white">{item.q}</div>
                      <CopyButton text={item.a.answer} />
                    </div>
                    <pre className="whitespace-pre-wrap font-sans text-sm leading-6 text-zinc-300">
                      {item.a.answer}
                    </pre>
                    {!item.a.used_llm && item.a.llm_error && (
                      <div className="rounded-lg border border-amber-900/60 bg-amber-950/20 px-3 py-2 text-xs text-amber-300">
                        Fallback reason: {item.a.llm_error}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-xs text-zinc-500">
                      <span className="text-zinc-400">
                        {item.a.used_llm ? `LangChain · ${item.a.llm_model || "LLM"}` : "Deterministic index"}
                      </span>
                      {item.a.referenced_files.map((rf) => (
                        <code key={rf} className="rounded border border-white/10 bg-[#0a0a0c] px-2 py-0.5 text-zinc-400">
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
        <FadeContent trigger="mount" duration={0.22} className="space-y-6">
          <div className="flex flex-wrap items-center gap-2 border-b border-white/10 pb-4 text-xs">
            <span className="mr-2 font-medium text-zinc-300">
              Stack: {report.repo_map.frameworks.join(", ") || "None detected"}
            </span>
            {(
              [
                ["Dockerfile", sig.has_dockerfile],
                [".env.example", sig.has_env_example],
                [".gitignore", sig.has_gitignore],
                ["CI pipeline", sig.has_ci],
                ["Tests", sig.has_tests],
                ["/health", sig.has_health_endpoint],
              ] as const
            ).map(([label, ok]) => (
              <span
                key={label}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 ${
                  ok
                    ? "border-emerald-900/60 bg-emerald-950/20 text-[#4cc38a]"
                    : "border-white/10 bg-[#0a0a0c] text-zinc-500"
                }`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${ok ? "bg-[#4cc38a]" : "bg-zinc-600"}`} />
                {label}
              </span>
            ))}
          </div>

          <ArchitectureGraph
            groups={report.repo_map.groups}
            routes={report.repo_map.discovered_routes}
            findings={report.findings}
            liveProbe={report.live_probe}
          />

          <div className="grid gap-6 md:grid-cols-2">
            {Object.entries(report.repo_map.groups).map(([groupName, files]) => (
              <div key={groupName} className="rounded-xl border border-white/10 bg-[#0a0a0c] p-4">
                <h4 className="flex items-center justify-between text-xs font-medium capitalize text-zinc-200">
                  <span>{groupName.replace(/_/g, " ")}</span>
                  <span className="font-mono text-zinc-500 tabular-nums">{files.length}</span>
                </h4>
                <ul className="mt-3 max-h-64 divide-y divide-white/10 overflow-y-auto text-xs">
                  {files.slice(0, 30).map((fs) => (
                    <li key={fs.path} className="py-2 first:pt-0 last:pb-0">
                      <code className="text-zinc-200">{fs.path}</code>
                      <div className="mt-0.5 text-zinc-500">{fs.summary}</div>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          {report.repo_map.discovered_routes.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-white/10 bg-[#0a0a0c] p-4">
              <h4 className="mb-3 text-xs font-medium text-zinc-200">
                Discovered HTTP routes{" "}
                <span className="ml-1 font-mono text-zinc-500 tabular-nums">
                  {report.repo_map.discovered_routes.length}
                </span>
              </h4>
              <table className="w-full text-left text-xs text-zinc-300">
                <thead className="border-b border-white/10 text-zinc-500">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Method</th>
                    <th className="py-2 pr-4 font-medium">Path</th>
                    <th className="py-2 pr-4 font-medium">Handler</th>
                    <th className="py-2 pr-4 font-medium">Auth hint</th>
                    <th className="py-2 font-medium">Location</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10">
                  {report.repo_map.discovered_routes.slice(0, 50).map((r, i) => (
                    <tr key={`${r.file}-${r.line}-${i}`}>
                      <td className="py-2 pr-4 font-mono text-zinc-200">{r.method}</td>
                      <td className="py-2 pr-4">
                        <code>{r.path}</code>
                      </td>
                      <td className="py-2 pr-4 text-zinc-400">{r.handler || "—"}</td>
                      <td className="py-2 pr-4 text-zinc-400">{r.auth_hint ? "Yes" : "Unverified"}</td>
                      <td className="py-2 font-mono text-zinc-500">
                        {r.file}:{r.line}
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
          <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-5">
            {!report.live_probe ? (
              <p className="text-xs leading-5 text-zinc-400">
                No live deployment URL was provided for this scan. Expand Live deployment check when launching an audit to run ownership-verified HTTP probes.
              </p>
            ) : (
              <div className="space-y-3 text-xs text-zinc-300">
                <div>
                  <span className="text-zinc-500">Target URL:</span>{" "}
                  <code className="text-zinc-100">{report.live_probe.target_url}</code>
                </div>
                <div>
                  <span className="text-zinc-500">Ownership verified:</span>{" "}
                  <span className={report.live_probe.verified ? "text-[#4cc38a]" : "text-[#e5484d]"}>
                    {report.live_probe.verified
                      ? `Yes (${report.live_probe.verification_method})`
                      : `Blocked (${report.live_probe.verification_method})`}
                  </span>
                </div>
                <div className="tabular-nums">
                  <span className="text-zinc-500">Probes run:</span> {report.live_probe.probes_run} ·{" "}
                  <span className="text-zinc-500">Routes checked:</span> {report.live_probe.routes_checked}
                </div>
                <p className="rounded-lg border border-white/10 bg-black p-3 text-zinc-300">
                  {report.live_probe.status_note}
                </p>
              </div>
            )}
          </div>
        </FadeContent>
      )}

      {/* Tab 5: Compare & CI */}
      {tab === "diff" && (
        <FadeContent trigger="mount" duration={0.22} className="space-y-6">
          <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-5 space-y-4">
            <h3 className="text-sm font-medium text-zinc-200">Compare against an earlier scan</h3>
            <select
              value={prevJobId}
              onChange={(e) => void handleCompare(e.target.value)}
              className="h-9 w-full max-w-md rounded-lg border border-white/10 bg-black px-3 text-xs text-zinc-200 focus:border-white/25 focus:outline-none"
            >
              <option value="">Select an earlier completed scan</option>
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
                <div className="flex flex-wrap gap-4 font-mono tabular-nums">
                  <span className="text-zinc-300">
                    Delta:{" "}
                    <strong className={diffResult.score_delta >= 0 ? "text-[#4cc38a]" : "text-[#e5484d]"}>
                      {diffResult.score_delta >= 0 ? `+${diffResult.score_delta}` : diffResult.score_delta}
                    </strong>{" "}
                    ({diffResult.previous_score} → {diffResult.current_score})
                  </span>
                  <span className="text-[#4cc38a]">Fixed: {diffResult.fixed_findings.length}</span>
                  <span className="text-[#e5484d]">New: {diffResult.new_findings.length}</span>
                </div>
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <span className="font-medium text-zinc-300">PR review comment</span>
                    <CopyButton text={diffResult.pr_comment_markdown} />
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-white/10 bg-black p-3 font-mono text-xs text-zinc-300">
                    {diffResult.pr_comment_markdown}
                  </pre>
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-medium text-zinc-200">
                GitHub Actions CI gate (<code className="font-mono text-xs">.github/workflows/preflight.yml</code>)
              </h3>
              {ciYaml && <CopyButton text={ciYaml} />}
            </div>
            <pre className="overflow-x-auto rounded-lg border border-white/10 bg-black p-3 font-mono text-xs text-zinc-300">
              {ciYaml || "Loading workflow template"}
            </pre>
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-5 space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-medium text-zinc-200">GitHub pull request webhook bot</h3>
              <CopyButton text={`${getApiBase()}/api/webhooks/github`} label="Copy URL" />
            </div>
            <p className="text-xs leading-5 text-zinc-400">
              Point a GitHub repository webhook (<code>pull_request</code> events,{" "}
              <code>application/json</code>) to{" "}
              <code className="text-zinc-200">{getApiBase()}/api/webhooks/github</code> with{" "}
              <code>GITHUB_WEBHOOK_SECRET</code> and <code>GITHUB_TOKEN</code> configured on the server.
            </p>
          </div>
        </FadeContent>
      )}
    </FadeContent>
  );
}
