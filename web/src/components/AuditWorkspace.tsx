"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Menu, Plus, RefreshCw, Search, Trash2, X } from "lucide-react";
import { AuthBar } from "@/components/AuthBar";
import { BillingModal } from "@/components/BillingModal";
import { FlowingField } from "@/components/FlowingField";
import { LoginModal } from "@/components/LoginModal";
import { PreflightLogo } from "@/components/PreflightLogo";
import { ReportView } from "@/components/ReportView";
import { ScanForm } from "@/components/ScanForm";
import {
  consumeAuthTokenFromHash,
  createDemoScan,
  deleteScan,
  getApiBase,
  getAuthMe,
  getLlmStatus,
  getScanDetail,
  listScans,
  loginAsGuest,
} from "@/lib/api";
import type { AuthMeResponse, LlmConfigInput, LlmStatusResponse, ScanDetailResponse, ScanJob, UpiConfirmResponse, UsageInfo, UserAccount } from "@/lib/types";

function formatApiReachError(err: unknown): string {
  const detail = err instanceof Error ? err.message : "";
  const apiBase = getApiBase();
  const isLocal = apiBase.includes("127.0.0.1") || apiBase.includes("localhost");
  if (!detail) return "Cannot reach Preflight API";
  return isLocal
    ? `Cannot reach Preflight API (${detail}). Start it with: uv run preflight serve`
    : `Cannot reach Preflight API (${detail}). Please check your connection or try refreshing.`;
}

export function AuditWorkspace() {
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [llmStatus, setLlmStatus] = useState<LlmStatusResponse | null>(null);
  const [llmConfig, setLlmConfig] = useState<LlmConfigInput>({
    provider: "auto",
    model: "",
    apiKey: "",
  });
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [jobQuery, setJobQuery] = useState("");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ScanDetailResponse | null>(null);
  const [apiError, setApiError] = useState("");
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const [oauthError, setOauthError] = useState("");
  const [billingModalOpen, setBillingModalOpen] = useState(false);

  const refreshJobs = useCallback(async () => {
    try {
      const [me, llm] = await Promise.all([getAuthMe(), getLlmStatus().catch(() => null)]);
      setAuth(me);
      if (llm) setLlmStatus(llm);
      if (me.user || !me.auth_required) {
        const items = await listScans();
        setJobs(items);
      } else {
        setJobs([]);
      }
      setApiError("");
    } catch (err) {
      if (err instanceof Error && /authentication required/i.test(err.message)) {
        setJobs([]);
        setApiError("");
        setLoginModalOpen(true);
        return;
      }
      setApiError(formatApiReachError(err));
    }
  }, []);

  useEffect(() => {
    consumeAuthTokenFromHash();
    let requestedDemo: "vulnerable-vibe-saas" | "production-ready-api" | null = null;
    let cancelled = false;
    let ghErrMessage = "";
    if (typeof window !== "undefined") {
      const sp = new URLSearchParams(window.location.search);
      const ghErr = sp.get("oauth_error");
      const demoParam = sp.get("demo");
      if (demoParam === "vulnerable-vibe-saas" || demoParam === "production-ready-api") {
        requestedDemo = demoParam;
        sp.delete("demo");
      }
      if (ghErr) {
        ghErrMessage = `GitHub login error: ${ghErr}`;
        sp.delete("oauth_error");
      }
      if (ghErr || requestedDemo) {
        const qs = sp.toString();
        window.history.replaceState(null, "", window.location.pathname + (qs ? `?${qs}` : ""));
      }
    }
    async function init() {
      if (ghErrMessage) {
        setOauthError(ghErrMessage);
        setLoginModalOpen(true);
      }
      try {
        const [me, llm] = await Promise.all([getAuthMe(), getLlmStatus().catch(() => null)]);
        if (cancelled) return;
        let currentMe = me;
        setAuth(me);
        if (llm) setLlmStatus(llm);
        if (me.user || !me.auth_required) {
          const items = await listScans();
          if (cancelled) return;
          setJobs(items);
        } else {
          setJobs([]);
        }
        setApiError("");

        if (requestedDemo) {
          if (!currentMe.user) {
            const guest = await loginAsGuest();
            if (cancelled) return;
            currentMe = { ...currentMe, user: guest.user, usage: guest.usage };
            setAuth(currentMe);
          }
          const demoJob = await createDemoScan({ preset: requestedDemo, llm_provider: "auto" });
          if (cancelled) return;
          setJobs((prev) => [demoJob, ...prev]);
          setSelectedJobId(demoJob.job_id);
          return;
        }

        if (!me.user) {
          setLoginModalOpen(true);
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof Error && /authentication required/i.test(err.message)) {
          setJobs([]);
          setApiError("");
          setLoginModalOpen(true);
          return;
        }
        setApiError(formatApiReachError(err));
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!drawerOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setDrawerOpen(false);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawerOpen]);

  useEffect(() => {
    if (!selectedJobId) {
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
    setDrawerOpen(false);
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

  function handleAuthenticated(payload: { user: UserAccount; usage: UsageInfo }) {
    setApiError("");
    setAuth((prev) =>
      prev
        ? { ...prev, user: payload.user, usage: payload.usage }
        : {
            user: payload.user,
            usage: payload.usage,
            auth_required: false,
            github_oauth_enabled: false,
          }
    );
    void refreshJobs();
  }

  function handleBillingSuccess(confirmed: UpiConfirmResponse) {
    setAuth((prev) =>
      prev
        ? { ...prev, user: confirmed.user, usage: confirmed.usage }
        : prev
    );
    void refreshJobs();
  }

  async function handleEnsureSession(): Promise<boolean> {
    if (auth?.user) return true;
    try {
      const guest = await loginAsGuest();
      handleAuthenticated({ user: guest.user, usage: guest.usage });
      return true;
    } catch {
      return false;
    }
  }

  const filteredJobs = jobs.filter((j) =>
    !jobQuery.trim() ? true : j.repo_name.toLowerCase().includes(jobQuery.trim().toLowerCase())
  );

  return (
    <div className="relative min-h-screen overflow-x-hidden bg-black text-zinc-100">
      {/* Subtle monochrome specular light & horizon dot field */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-[440px] bg-[radial-gradient(ellipse_75%_55%_at_50%_0%,rgba(255,255,255,0.045),transparent_75%)]"
      />
      <div aria-hidden="true" className="pointer-events-none fixed inset-x-0 top-0 h-[360px] opacity-35">
        <FlowingField />
        <div className="absolute inset-0 bg-gradient-to-b from-transparent via-black/50 to-black" />
      </div>

      <header className="relative z-20 border-b border-white/[0.08] bg-black/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-6 px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setDrawerOpen((v) => !v)}
              aria-label="Toggle audit history menu"
              aria-expanded={drawerOpen}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-white/12 bg-white/[0.04] text-zinc-300 transition-colors hover:border-white/25 hover:text-white"
            >
              <Menu className="h-4 w-4" strokeWidth={1.5} />
            </button>

            <Link href="/" className="inline-flex items-center gap-2.5 text-left">
              <PreflightLogo size={24} withWordmark />
            </Link>
            {llmStatus?.configured && (
              <span className="hidden md:inline-flex items-center gap-1.5 text-xs text-zinc-400">
                <span>·</span>
                <span>{llmStatus.provider}</span>
              </span>
            )}
          </div>

          <div className="flex items-center gap-3">
            <AuthBar
              auth={auth}
              onAuthChange={() => void refreshJobs()}
              onOpenLogin={() => setLoginModalOpen(true)}
              onOpenBilling={() => setBillingModalOpen(true)}
            />
            <button
              type="button"
              onClick={() => setSelectedJobId(null)}
              data-cursor="New audit"
              className="obsidian-pill inline-flex h-8 items-center gap-1.5 rounded-full px-3.5 text-xs font-medium text-white transition-colors"
            >
              <Plus className="h-3.5 w-3.5" strokeWidth={1.8} />
              <span>New audit</span>
            </button>
          </div>
        </div>
      </header>

      {/* Left-to-right slide-over drawer for Recent audits */}
      <div
        className={`fixed inset-0 z-40 transition-opacity duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] ${
          drawerOpen ? "pointer-events-auto opacity-100" : "pointer-events-none opacity-0"
        }`}
        aria-hidden={!drawerOpen}
      >
        <div
          onClick={() => setDrawerOpen(false)}
          className="absolute inset-0 bg-black/70"
        />

        <aside
          className={`relative flex h-full w-72 max-w-[85vw] flex-col border-r border-white/10 bg-[#09090b]/95 p-5 backdrop-blur-xl transition-transform duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] ${
            drawerOpen ? "translate-x-0" : "-translate-x-full"
          }`}
        >
          <div className="flex items-center justify-between border-b border-white/10 pb-4">
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-white">Recent audits</span>
              <span className="font-mono text-xs text-zinc-500 tabular-nums">{jobs.length}</span>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => void refreshJobs()}
                title="Refresh"
                className="inline-flex h-7 w-7 items-center justify-center rounded-md text-zinc-400 transition-colors hover:bg-[#141417] hover:text-white"
              >
                <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
              </button>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close menu"
                className="inline-flex h-7 w-7 items-center justify-center rounded-md text-zinc-400 transition-colors hover:bg-[#141417] hover:text-white"
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </div>
          </div>

          {jobs.length > 3 && (
            <div className="relative mt-4">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500"
                strokeWidth={1.5}
              />
              <input
                type="text"
                value={jobQuery}
                onChange={(e) => setJobQuery(e.target.value)}
                placeholder="Search"
                className="h-8 w-full rounded-lg border border-white/10 bg-black pl-8 pr-3 text-xs text-zinc-200 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
              />
            </div>
          )}

          {apiError && (
            <div className="mt-4 rounded-lg border border-amber-900/60 bg-amber-950/20 p-3 text-xs text-amber-300">
              {apiError}
            </div>
          )}

          <div className="mt-4 flex-1 space-y-1 overflow-y-auto">
            {filteredJobs.length === 0 ? (
              <div className="py-4 text-xs text-zinc-500">
                {jobs.length === 0 ? "No audits yet" : "No matching audits"}
              </div>
            ) : (
              filteredJobs.map((job) => {
                const isSelected = selectedJobId === job.job_id;
                const dotColor =
                  job.status !== "done"
                    ? "bg-zinc-600"
                    : job.verdict === "READY"
                    ? "bg-[#4cc38a]"
                    : job.verdict === "NEEDS_FIXES"
                    ? "bg-[#d99a38]"
                    : "bg-[#e5484d]";
                const scoreText =
                  job.status === "done"
                    ? `${job.overall_score}`
                    : job.status === "failed"
                    ? "Failed"
                    : job.status;

                return (
                  <div
                    key={job.job_id}
                    className={`group flex h-9 items-center justify-between gap-2 rounded-lg px-2.5 transition-colors ${
                      isSelected
                        ? "border border-white/10 bg-[#141417] text-white"
                        : "border border-transparent text-zinc-400 hover:bg-black/60 hover:text-zinc-200"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedJobId(job.job_id);
                        setDrawerOpen(false);
                      }}
                      className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    >
                      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotColor}`} />
                      <span className="truncate text-sm">{job.repo_name}</span>
                    </button>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className="font-mono text-xs text-zinc-500 tabular-nums">{scoreText}</span>
                      <button
                        type="button"
                        onClick={() => void handleDelete(job.job_id)}
                        title="Delete audit"
                        className="rounded p-1 text-zinc-600 opacity-0 transition-opacity hover:text-red-400 group-hover:opacity-100"
                      >
                        <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="border-t border-white/10 pt-4">
            <button
              type="button"
              onClick={() => {
                setSelectedJobId(null);
                setDrawerOpen(false);
              }}
              className="flex h-9 w-full items-center justify-center gap-1.5 rounded-full bg-white text-xs font-medium text-black transition-colors hover:bg-zinc-200"
            >
              <Plus className="h-4 w-4" strokeWidth={1.5} />
              <span>New audit</span>
            </button>
          </div>
        </aside>
      </div>

      {/* Main Workspace (full width without permanent sidebar column) */}
      <main className="relative z-10 mx-auto max-w-[1280px] px-6 py-8">
        {apiError && !drawerOpen && (
          <div className="mb-6 rounded-lg border border-amber-900/60 bg-amber-950/20 p-3 text-xs text-amber-300">
            {apiError}
          </div>
        )}
        {selectedJobId && selectedDetail && selectedDetail.job.job_id === selectedJobId ? (
          <ReportView
            detail={selectedDetail}
            allJobs={jobs}
            llmConfig={llmConfig}
            onLlmConfigChange={setLlmConfig}
            llmStatus={llmStatus}
            exportEnabled={auth?.usage ? !!auth.usage.export_enabled : true}
          />
        ) : (
          <ScanForm
            onJobCreated={handleJobCreated}
            llmConfig={llmConfig}
            onLlmConfigChange={setLlmConfig}
            llmStatus={llmStatus}
            githubConnected={!!auth?.user?.has_github_token}
            githubPrivateAccess={!!auth?.user?.github_private_access}
            githubOAuthEnabled={!!auth?.github_oauth_enabled}
            onOpenBilling={() => setBillingModalOpen(true)}
            onOpenLogin={() => setLoginModalOpen(true)}
            onEnsureSession={handleEnsureSession}
          />
        )}
      </main>

      <LoginModal
        open={loginModalOpen}
        onClose={() => setLoginModalOpen(false)}
        onAuthenticated={handleAuthenticated}
        githubOAuthEnabled={!!auth?.github_oauth_enabled}
        initialError={oauthError}
      />

      <BillingModal
        open={billingModalOpen}
        onClose={() => setBillingModalOpen(false)}
        usage={auth?.usage ?? null}
        packs={auth?.scan_packs}
        onEnsureSession={handleEnsureSession}
        onSuccess={handleBillingSuccess}
      />
    </div>
  );
}
