"use client";

import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Search, Shield, Trash2 } from "lucide-react";
import { AuthBar } from "@/components/AuthBar";
import { ReportView } from "@/components/ReportView";
import { ScanForm } from "@/components/ScanForm";
import { deleteScan, getAuthMe, getLlmStatus, getScanDetail, listScans } from "@/lib/api";
import type { AuthMeResponse, LlmConfigInput, LlmStatusResponse, ScanDetailResponse, ScanJob } from "@/lib/types";

export default function HomePage() {
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [llmStatus, setLlmStatus] = useState<LlmStatusResponse | null>(null);
  const [llmConfig, setLlmConfig] = useState<LlmConfigInput>({
    provider: "auto",
    model: "",
    apiKey: "",
  });
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [jobQuery, setJobQuery] = useState("");
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ScanDetailResponse | null>(null);
  const [apiError, setApiError] = useState("");

  const refreshJobs = useCallback(async () => {
    try {
      const [me, items, llm] = await Promise.all([getAuthMe(), listScans(), getLlmStatus().catch(() => null)]);
      setAuth(me);
      setJobs(items);
      if (llm) setLlmStatus(llm);
      setApiError("");
    } catch (err) {
      setApiError(
        err instanceof Error
          ? `Cannot reach Preflight API (${err.message}). Start it with: uv run preflight serve`
          : "Cannot reach Preflight API."
      );
    }
  }, []);

  useEffect(() => {
    void refreshJobs();
  }, [refreshJobs]);

  useEffect(() => {
    if (!selectedJobId) {
      setSelectedDetail(null);
      return;
    }
    let cancelled = false;
    async function loadDetail() {
      try {
        const detail = await getScanDetail(selectedJobId!);
        if (!cancelled) {
          setSelectedDetail(detail);
        }
      } catch {
        // Ignore transient poll errors
      }
    }
    void loadDetail();

    const active = jobs.find((j) => j.job_id === selectedJobId);
    const shouldPoll = !active || active.status === "queued" || active.status === "running";
    if (!shouldPoll) return;

    const timer = setInterval(() => {
      void refreshJobs();
      void loadDetail();
    }, 2000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [selectedJobId, jobs, refreshJobs]);

  function handleJobCreated(job: ScanJob) {
    setJobs((prev) => [job, ...prev]);
    setSelectedJobId(job.job_id);
    void refreshJobs();
  }

  async function handleDelete(jobId: string) {
    try {
      await deleteScan(jobId);
      setJobs((prev) => prev.filter((j) => j.job_id !== jobId));
      if (selectedJobId === jobId) {
        setSelectedJobId(null);
      }
    } catch {
      // Ignore delete error
    }
  }

  const filteredJobs = jobs.filter((j) =>
    !jobQuery.trim() ? true : j.repo_name.toLowerCase().includes(jobQuery.trim().toLowerCase())
  );

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <header className="border-b border-zinc-800/80 bg-zinc-950">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between px-4 sm:px-6">
          <button
            type="button"
            onClick={() => setSelectedJobId(null)}
            className="inline-flex items-center gap-2.5 text-left"
          >
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-zinc-800 bg-zinc-900 text-zinc-100">
              <Shield className="h-3.5 w-3.5" />
            </span>
            <span className="text-sm font-semibold tracking-tight text-zinc-100">Preflight</span>
            {llmStatus?.configured && (
              <span className="hidden md:inline-flex items-center gap-1.5 rounded-full border border-zinc-800 bg-zinc-900/70 px-2 py-0.5 text-[11px] text-zinc-400">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                {llmStatus.provider}
              </span>
            )}
          </button>

          <div className="flex items-center gap-2.5">
            <AuthBar auth={auth} onAuthChange={() => void refreshJobs()} />
            <button
              type="button"
              onClick={() => setSelectedJobId(null)}
              className="inline-flex items-center gap-1.5 rounded-md bg-zinc-100 px-3 py-1.5 text-xs font-medium text-zinc-950 transition hover:bg-white"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>New audit</span>
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[260px_1fr]">
        {/* Sidebar: Scan History */}
        <aside className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              History ({jobs.length})
            </h2>
            <button
              type="button"
              onClick={() => void refreshJobs()}
              title="Refresh history"
              className="inline-flex items-center gap-1 text-[11px] text-zinc-400 transition hover:text-zinc-200"
            >
              <RefreshCw className="h-3 w-3" />
              <span>Refresh</span>
            </button>
          </div>

          {jobs.length > 3 && (
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={jobQuery}
                onChange={(e) => setJobQuery(e.target.value)}
                placeholder="Search scans..."
                className="w-full rounded-md border border-zinc-800 bg-zinc-900/40 py-1.5 pl-8 pr-2.5 text-xs text-zinc-200 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
              />
            </div>
          )}

          {apiError && (
            <div className="rounded-lg border border-amber-900/70 bg-amber-950/20 p-3 text-xs text-amber-300">
              {apiError}
            </div>
          )}

          <div className="space-y-1.5">
            {filteredJobs.length === 0 ? (
              <div className="rounded-lg border border-zinc-800/80 bg-zinc-900/20 p-4 text-xs text-zinc-500">
                {jobs.length === 0 ? "No audits yet. Run your first scan." : "No matching audits."}
              </div>
            ) : (
              filteredJobs.map((job) => {
                const isSelected = selectedJobId === job.job_id;
                const dotColor =
                  job.status !== "done"
                    ? "bg-zinc-500"
                    : job.verdict === "READY"
                    ? "bg-emerald-400"
                    : job.verdict === "NEEDS_FIXES"
                    ? "bg-amber-400"
                    : "bg-red-400";
                const scoreText =
                  job.status === "done"
                    ? `${job.overall_score}/100`
                    : job.status.toUpperCase();

                return (
                  <div
                    key={job.job_id}
                    className={`group rounded-lg border px-3 py-2.5 transition ${
                      isSelected
                        ? "border-zinc-700 bg-zinc-900"
                        : "border-zinc-800/80 bg-zinc-900/30 hover:border-zinc-700/80 hover:bg-zinc-900/60"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => setSelectedJobId(job.job_id)}
                        className="min-w-0 flex-1 text-left"
                      >
                        <div className="flex items-center gap-2">
                          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotColor}`} />
                          <span className="truncate text-xs font-medium text-zinc-100">{job.repo_name}</span>
                        </div>
                        <div className="mt-1 flex items-center gap-2 pl-3.5 text-[11px] text-zinc-500">
                          <span className="tabular-nums text-zinc-400">{scoreText}</span>
                          <span>·</span>
                          <span>{job.source_type}</span>
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(job.job_id)}
                        title="Delete scan"
                        className="rounded p-1 text-zinc-600 opacity-0 transition hover:text-red-400 group-hover:opacity-100"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </aside>

        {/* Main Content */}
        <section className="min-w-0">
          {selectedJobId && selectedDetail ? (
            <ReportView
              detail={selectedDetail}
              allJobs={jobs}
              llmConfig={llmConfig}
              onLlmConfigChange={setLlmConfig}
              llmStatus={llmStatus}
            />
          ) : (
            <ScanForm
              onJobCreated={handleJobCreated}
              llmConfig={llmConfig}
              onLlmConfigChange={setLlmConfig}
              llmStatus={llmStatus}
              githubConnected={!!auth?.user?.has_github_token}
            />
          )}
        </section>
      </main>
    </div>
  );
}
