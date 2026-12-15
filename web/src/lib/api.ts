import type {
  AuthMeResponse,
  CheckoutSessionResponse,
  FindingExplanation,
  GitHubRepoItem,
  LlmStatusResponse,
  QAAnswer,
  ScanDetailResponse,
  ScanDiff,
  ScanJob,
  UsageInfo,
  UserAccount,
  VerifyTokenResponse,
} from "./types";

const DEFAULT_API_BASE = "http://127.0.0.1:8000";

let authTokenMemory = "";

export function setAuthToken(token: string): void {
  authTokenMemory = token;
}

export function getApiBase(): string {
  return (process.env.NEXT_PUBLIC_API_URL || DEFAULT_API_BASE).replace(/\/+$/, "");
}

function authHeaders(extra?: HeadersInit): HeadersInit {
  const base: Record<string, string> = {};
  if (authTokenMemory) {
    base.Authorization = `Bearer ${authTokenMemory}`;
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

export function artifactUrl(
  jobId: string,
  artifact: "REPORT.md" | "ARCHITECTURE.md" | "report.json" | "report.html" | "REPORT.pdf"
): string {
  return `${getApiBase()}/api/scans/${encodeURIComponent(jobId)}/files/${artifact}`;
}
