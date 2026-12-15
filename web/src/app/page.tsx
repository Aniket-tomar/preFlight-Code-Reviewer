"use client";

import { useCallback, useEffect, useState } from "react";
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

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <div>
            <h1 className="text-lg font-bold tracking-tight text-white">Preflight</h1>
            <p className="text-xs text-slate-400">
              Code-to-Live Pre-Ship Auditor · Functional Map · LangChain Triage · Authorized Live Verification
            </p>
          </div>
          <div className="flex items-center gap-3">
            <AuthBar auth={auth} onAuthChange={() => void refreshJobs()} />
            <button
              type="button"
              onClick={() => setSelectedJobId(null)}
              className="rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500"
            >
              + New Scan
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl gap-6 px-6 py-6 lg:grid-cols-[290px_1fr]">
        {/* Sidebar: Scan History */}
        <aside className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Recent Scans ({jobs.length})
            </h2>
            <button
              type="button"
              onClick={() => void refreshJobs()}
              className="text-xs text-blue-400 hover:underline"
            >
              Refresh
            </button>
          </div>

          {apiError && (
            <div className="rounded-lg border border-amber-800 bg-amber-950/40 p-3 text-xs text-amber-200">
              {apiError}
            </div>
          )}

          <div className="space-y-2">
            {jobs.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4 text-xs text-slate-500">
                No scans yet. Launch your first repo or zip scan on the right.
              </div>
            ) : (
              jobs.map((job) => {
                const isSelected = selectedJobId === job.job_id;
                const badgeColor =
                  job.verdict === "READY"
                    ? "text-emerald-400"
                    : job.verdict === "NEEDS_FIXES"
                    ? "text-amber-300"
                    : job.verdict === "NOT_READY"
                    ? "text-red-400"
                    : "text-blue-400";
                return (
                  <div
                    key={job.job_id}
                    className={`group rounded-lg border p-3 transition ${
                      isSelected
                        ? "border-blue-600 bg-slate-900"
                        : "border-slate-800 bg-slate-900/50 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => setSelectedJobId(job.job_id)}
                        className="flex-1 text-left"
                      >
                        <div className="truncate text-sm font-semibold text-slate-100">{job.repo_name}</div>
                        <div className="mt-0.5 flex items-center gap-2 text-xs">
                          <span className={badgeColor}>
                            {job.status === "done"
                              ? `${job.overall_score}/100 · ${job.verdict}`
                              : job.status.toUpperCase()}
                          </span>
                          <span className="text-slate-500">{job.source_type}</span>
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(job.job_id)}
                        title="Delete scan record"
                        className="text-xs text-slate-600 opacity-0 hover:text-red-400 group-hover:opacity-100"
                      >
                        ✕
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </aside>

        {/* Main Content */}
        <section>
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
            />
          )}
        </section>
      </main>
    </div>
  );
}
