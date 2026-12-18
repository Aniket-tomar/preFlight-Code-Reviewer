import type {
  AuthMeResponse,
  CheckoutSessionResponse,
  FindingExplanation,
  GitHubRepoItem,
  LlmStatusResponse,
  MonitorRule,
  MonitorsListResponse,
  QAAnswer,
  ScanDetailResponse,
  ScanDiff,
  ScanJob,
  UsageInfo,
  UserAccount,
  VerifyTokenResponse,
} from "./types";

const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const TOKEN_STORAGE_KEY = "preflight_auth_token";

let authTokenMemory = "";

export function setAuthToken(token: string): void {
  authTokenMemory = token;
  if (typeof window !== "undefined") {
    try {
      if (token) {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
      } else {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage access errors
    }
  }
}

export function getAuthToken(): string {
  if (authTokenMemory) return authTokenMemory;
  if (typeof window !== "undefined") {
    try {
      const saved = window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
      if (saved) {
        authTokenMemory = saved;
        return saved;
      }
    } catch {
      // Ignore storage access errors
    }
  }
  return "";
}

export function consumeAuthTokenFromHash(): string {
  if (typeof window === "undefined") return "";
  const hash = window.location.hash || "";
  if (!hash.includes("token=")) return "";
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  const token = params.get("token")?.trim() || "";
  if (token) {
    setAuthToken(token);
    params.delete("token");
    const nextHash = params.toString();
    const cleanUrl = window.location.pathname + window.location.search + (nextHash ? `#${nextHash}` : "");
    window.history.replaceState(null, "", cleanUrl);
  }
  return token;
}

export function getApiBase(): string {
  return (process.env.NEXT_PUBLIC_API_URL || DEFAULT_API_BASE).replace(/\/+$/, "");
}

function authHeaders(extra?: HeadersInit): HeadersInit {
  const base: Record<string, string> = {};
  const token = getAuthToken();
  if (token) {
    base.Authorization = `Bearer ${token}`;
  }
  if (extra && !(extra instanceof Headers) && !Array.isArray(extra)) {
    return { ...base, ...extra };
  }
  return base;
}

async function requestJson<T>(path: string, init?: RequestInit, timeoutMs = 20000): Promise<T> {
  const res = await fetch(`${getApiBase()}${path}`, {
    ...init,
    credentials: "include",
    headers: authHeaders(init?.headers),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (errBody?.detail) detail = errBody.detail;
    } catch {
      // Fallback to HTTP status message when error body is non-JSON
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export async function getAuthMe(): Promise<AuthMeResponse> {
  return requestJson<AuthMeResponse>("/api/auth/me");
}

export async function getLlmStatus(): Promise<LlmStatusResponse> {
  return requestJson<LlmStatusResponse>("/api/llm/status");
}

export async function loginAsGuest(): Promise<{ user: UserAccount; usage: UsageInfo; token: string }> {
  const res = await requestJson<{ user: UserAccount; usage: UsageInfo; token: string }>("/api/auth/guest", {
    method: "POST",
  });
  setAuthToken(res.token);
  return res;
}

export async function createUpiOrder(
  packId: import("./types").PackId
): Promise<import("./types").UpiOrderResponse> {
  return requestJson<import("./types").UpiOrderResponse>("/api/billing/upi/create", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pack_id: packId }),
  });
}

export async function confirmUpiOrder(
  orderId: string,
  utr: string
): Promise<import("./types").UpiConfirmResponse> {
  return requestJson<import("./types").UpiConfirmResponse>("/api/billing/upi/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ order_id: orderId, utr }),
  });
}

export async function getUpiOrderStatus(
  orderId: string
): Promise<import("./types").UpiOrderStatusResponse> {
  return requestJson<import("./types").UpiOrderStatusResponse>(
    `/api/billing/upi/orders/${encodeURIComponent(orderId)}`
  );
}

export async function listAdminUpiOrders(
  adminKey = ""
): Promise<{ orders: import("./types").AdminUpiOrderItem[] }> {
  return requestJson<{ orders: import("./types").AdminUpiOrderItem[] }>(
    "/api/billing/upi/admin/orders",
    adminKey ? { headers: { "X-Admin-Key": adminKey } } : undefined
  );
}

export async function approveAdminUpiOrder(
  orderId: string,
  adminKey = ""
): Promise<{ status: string; order_id: string; scans_added: number }> {
  return requestJson<{ status: string; order_id: string; scans_added: number }>(
    "/api/billing/upi/admin/approve",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(adminKey ? { "X-Admin-Key": adminKey } : {}),
      },
      body: JSON.stringify({ order_id: orderId }),
    }
  );
}

export async function rejectAdminUpiOrder(
  orderId: string,
  reason: string,
  adminKey = ""
): Promise<{ status: string; order_id: string; reject_reason: string }> {
  return requestJson<{ status: string; order_id: string; reject_reason: string }>(
    "/api/billing/upi/admin/reject",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(adminKey ? { "X-Admin-Key": adminKey } : {}),
      },
      body: JSON.stringify({ order_id: orderId, reason }),
    }
  );
}

export async function loginEmail(email: string, password: string): Promise<{ user: UserAccount; usage: UsageInfo; token: string }> {
  const res = await requestJson<{ user: UserAccount; usage: UsageInfo; token: string }>("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  setAuthToken(res.token);
  return res;
}

export async function registerEmail(email: string, password: string): Promise<{ user: UserAccount; usage: UsageInfo; token: string }> {
  const res = await requestJson<{ user: UserAccount; usage: UsageInfo; token: string }>("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  setAuthToken(res.token);
  return res;
}

export async function logoutUser(): Promise<void> {
  await requestJson<{ ok: boolean }>("/api/auth/logout", { method: "POST" });
  setAuthToken("");
}

export async function listScans(): Promise<ScanJob[]> {
  return requestJson<ScanJob[]>("/api/scans");
}

export async function getScanDetail(jobId: string): Promise<ScanDetailResponse> {
  return requestJson<ScanDetailResponse>(`/api/scans/${encodeURIComponent(jobId)}`);
}

export async function createScan(payload: {
  target: string;
  context_text: string;
  live_url: string;
  verify_token: string;
  allow_localhost: boolean;
  llm_provider: string;
  llm_model: string;
  llm_api_key: string;
  run_external_tools: boolean;
}): Promise<ScanJob> {
  return requestJson<ScanJob>("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function createDemoScan(payload: {
  preset: "vulnerable-vibe-saas" | "production-ready-api";
  llm_provider?: string;
  llm_model?: string;
  llm_api_key?: string;
}): Promise<ScanJob> {
  return requestJson<ScanJob>("/api/scans/demo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function uploadZipScan(formData: FormData): Promise<ScanJob> {
  const res = await fetch(`${getApiBase()}/api/scans/upload`, {
    method: "POST",
    credentials: "include",
    headers: authHeaders(),
    body: formData,
    signal: AbortSignal.timeout(30000),
  });
  if (!res.ok) {
    let detail = `Upload failed (HTTP ${res.status})`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (errBody?.detail) detail = errBody.detail;
    } catch {
      // Keep status message
    }
    throw new Error(detail);
  }
  return (await res.json()) as ScanJob;
}

export async function askScanQuestion(
  jobId: string,
  payload: { question: string; llm_provider?: string; llm_model?: string; llm_api_key?: string }
): Promise<QAAnswer> {
  return requestJson<QAAnswer>(
    `/api/scans/${encodeURIComponent(jobId)}/ask`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
    60000
  );
}

export async function explainFinding(
  jobId: string,
  findingId: string,
  payload: { llm_provider?: string; llm_model?: string; llm_api_key?: string }
): Promise<FindingExplanation> {
  return requestJson<FindingExplanation>(
    `/api/scans/${encodeURIComponent(jobId)}/findings/${encodeURIComponent(findingId)}/explain`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
    60000
  );
}

export async function getScanDiff(jobId: string, prevJobId: string): Promise<ScanDiff> {
  return requestJson<ScanDiff>(`/api/scans/${encodeURIComponent(jobId)}/diff/${encodeURIComponent(prevJobId)}`);
}

export async function getCiWorkflow(failUnder = 75): Promise<{ filename: string; yaml: string }> {
  return requestJson<{ filename: string; yaml: string }>(`/api/ci-workflow?fail_under=${failUnder}`);
}

export async function generateVerifyToken(url: string): Promise<VerifyTokenResponse> {
  return requestJson<VerifyTokenResponse>("/api/verify-token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
}

export async function deleteScan(jobId: string): Promise<void> {
  await requestJson<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(jobId)}`, {
    method: "DELETE",
  });
}

export async function createCheckout(provider: "stripe" | "razorpay" | "sandbox"): Promise<CheckoutSessionResponse> {
  return requestJson<CheckoutSessionResponse>("/api/billing/checkout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ provider }),
  });
}

export async function getGitHubRepos(limit = 30): Promise<GitHubRepoItem[]> {
  return requestJson<GitHubRepoItem[]>(`/api/github/repos?limit=${limit}`);
}

export async function listMonitors(): Promise<MonitorsListResponse> {
  return requestJson<MonitorsListResponse>("/api/monitors");
}

export async function createMonitor(payload: {
  target: string;
  name?: string;
  live_url?: string;
  interval_minutes: number;
  alert_threshold: number;
  webhook_url?: string;
}): Promise<MonitorRule> {
  return requestJson<MonitorRule>("/api/monitors", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function runMonitorNow(monitorId: string): Promise<{ monitor: MonitorRule; job: ScanJob }> {
  return requestJson<{ monitor: MonitorRule; job: ScanJob }>(
    `/api/monitors/${encodeURIComponent(monitorId)}/run`,
    { method: "POST" },
    60000
  );
}

export async function toggleMonitor(monitorId: string, enabled: boolean): Promise<MonitorRule> {
  return requestJson<MonitorRule>(`/api/monitors/${encodeURIComponent(monitorId)}/toggle`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
}

export async function deleteMonitor(monitorId: string): Promise<void> {
  await requestJson<{ deleted: boolean }>(`/api/monitors/${encodeURIComponent(monitorId)}`, {
    method: "DELETE",
  });
}

export function artifactUrl(
  jobId: string,
  artifact: "REPORT.md" | "ARCHITECTURE.md" | "report.json" | "report.html" | "REPORT.pdf"
): string {
  return `${getApiBase()}/api/scans/${encodeURIComponent(jobId)}/files/${artifact}`;
}
