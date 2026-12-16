"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Bell, Pause, Play, Plus, Trash2 } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { Badge } from "@/components/ui/badge";
import { createMonitor, deleteMonitor, listMonitors, runMonitorNow, toggleMonitor } from "@/lib/api";
import type { MonitorAlert, MonitorRule } from "@/lib/types";

interface MonitorsViewProps {
  onOpenJob: (jobId: string) => void;
}

export function MonitorsView({ onOpenJob }: MonitorsViewProps) {
  const [monitors, setMonitors] = useState<MonitorRule[]>([]);
  const [alerts, setAlerts] = useState<MonitorAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [target, setTarget] = useState("");
  const [intervalMinutes, setIntervalMinutes] = useState(1440);
  const [threshold, setThreshold] = useState(75);
  const [webhookUrl, setWebhookUrl] = useState("");
  const [creating, setCreating] = useState(false);
  const [runningId, setRunningId] = useState("");

  const refresh = useCallback(async () => {
    try {
      const data = await listMonitors();
      setMonitors(data.monitors);
      setAlerts(data.alerts);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load monitors.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    listMonitors()
      .then((data) => {
        if (!cancelled) {
          setMonitors(data.monitors);
          setAlerts(data.alerts);
          setError("");
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load monitors.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!target.trim()) return;
    setError("");
    setCreating(true);
    try {
      await createMonitor({
        target: target.trim(),
        interval_minutes: intervalMinutes,
        alert_threshold: threshold,
        webhook_url: webhookUrl.trim(),
      });
      setTarget("");
      setWebhookUrl("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create monitor.");
    } finally {
      setCreating(false);
    }
  }

  async function handleRunNow(monitorId: string) {
    setRunningId(monitorId);
    setError("");
    try {
      await runMonitorNow(monitorId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Monitor run failed.");
    } finally {
      setRunningId("");
    }
  }

  async function handleToggle(mon: MonitorRule) {
    try {
      await toggleMonitor(mon.monitor_id, !mon.enabled);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update monitor.");
    }
  }

  async function handleDelete(monitorId: string) {
    try {
      await deleteMonitor(monitorId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete monitor.");
    }
  }

  return (
    <FadeContent trigger="mount" duration={0.25} className="mx-auto max-w-4xl space-y-6">
      <div className="space-y-1">
        <h2 className="text-xl font-semibold tracking-tight text-zinc-100">Scheduled Monitors</h2>
        <p className="text-xs text-zinc-400">
          Track repositories or live URLs on a cadence and trigger alerts when readiness scores drop.
        </p>
      </div>

      {/* Create Monitor */}
      <form onSubmit={handleCreate} className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 space-y-3">
        <div className="grid gap-2.5 sm:grid-cols-[1fr_140px_110px]">
          <input
            type="text"
            required
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://github.com/owner/repo  or  https://app.example.com"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
          />
          <select
            value={intervalMinutes}
            onChange={(e) => setIntervalMinutes(Number(e.target.value))}
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-xs text-zinc-200 focus:border-zinc-600 focus:outline-none"
          >
            <option value={60}>Every hour</option>
            <option value={1440}>Daily</option>
            <option value={10080}>Weekly</option>
          </select>
          <input
            type="number"
            min={0}
            max={100}
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            title="Alert score threshold"
            placeholder="Min score"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-xs text-zinc-100 focus:border-zinc-600 focus:outline-none"
          />
        </div>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            type="url"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder="Optional Slack / Discord / JSON alert webhook URL"
            className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
          />
          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-zinc-100 px-4 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{creating ? "Saving..." : "Add monitor"}</span>
          </button>
        </div>
        {error && <div className="text-xs text-red-400">{error}</div>}
      </form>

      {/* Monitors List */}
      <div className="space-y-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-500">
          Configured Monitors ({monitors.length})
        </h3>
        {loading ? (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/20 p-6 text-xs text-zinc-500">
            Loading monitors...
          </div>
        ) : monitors.length === 0 ? (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/20 p-6 text-xs text-zinc-500">
            No scheduled monitors yet. Add one above or run <code>preflight monitor-run</code> via cron.
          </div>
        ) : (
          monitors.map((m) => (
            <div
              key={m.monitor_id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex items-center gap-2">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${m.enabled ? "bg-emerald-400" : "bg-zinc-600"}`}
                  />
                  <span className="text-sm font-medium text-zinc-100">{m.name}</span>
                  <Badge variant="outline" className="border-zinc-800 bg-zinc-950 text-[10px] text-zinc-400">
                    {m.interval_minutes === 60
                      ? "Hourly"
                      : m.interval_minutes === 1440
                      ? "Daily"
                      : m.interval_minutes === 10080
                      ? "Weekly"
                      : `${m.interval_minutes}m`}
                  </Badge>
                  <span className="text-[11px] text-zinc-500">Alert &lt; {m.alert_threshold}</span>
                </div>
                <div className="truncate text-xs text-zinc-400">{m.target}</div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-500">
                  <span>
                    Last:{" "}
                    {m.last_score !== null ? (
                      <button
                        type="button"
                        onClick={() => m.last_job_id && onOpenJob(m.last_job_id)}
                        className="text-zinc-200 underline-offset-2 hover:underline"
                      >
                        {m.last_score}/100 ({m.last_verdict})
                      </button>
                    ) : (
                      "Never run"
                    )}
                  </span>
                  {m.next_run_at && <span>· Next: {m.next_run_at.slice(0, 16).replace("T", " ")} UTC</span>}
                </div>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={runningId === m.monitor_id}
                  onClick={() => void handleRunNow(m.monitor_id)}
                  className="inline-flex items-center gap-1 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 transition hover:border-zinc-700 disabled:opacity-50"
                >
                  <Play className="h-3 w-3" />
                  <span>{runningId === m.monitor_id ? "Running..." : "Run now"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleToggle(m)}
                  title={m.enabled ? "Pause monitor" : "Resume monitor"}
                  className="rounded-md border border-zinc-800 bg-zinc-950 p-1.5 text-zinc-400 transition hover:border-zinc-700 hover:text-zinc-200"
                >
                  {m.enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                </button>
                <button
                  type="button"
                  onClick={() => void handleDelete(m.monitor_id)}
                  title="Delete monitor"
                  className="rounded-md border border-zinc-800 bg-zinc-950 p-1.5 text-zinc-500 transition hover:border-red-900/60 hover:text-red-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Drift Alerts */}
      {alerts.length > 0 && (
        <div className="space-y-2.5">
          <h3 className="inline-flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-zinc-500">
            <Bell className="h-3.5 w-3.5" />
            <span>Recent Drift Alerts ({alerts.length})</span>
          </h3>
          <div className="space-y-2">
            {alerts.map((al) => (
              <div
                key={al.alert_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-900/50 bg-amber-950/15 px-4 py-3 text-xs"
              >
                <div className="space-y-0.5">
                  <div className="font-medium text-amber-200">
                    {al.monitor_name} · {al.current_score}/100 ({al.verdict})
                  </div>
                  <div className="text-amber-300/80">{al.message}</div>
                </div>
                <button
                  type="button"
                  onClick={() => onOpenJob(al.job_id)}
                  className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-[11px] text-zinc-200 hover:border-zinc-700"
                >
                  View report
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </FadeContent>
  );
}
