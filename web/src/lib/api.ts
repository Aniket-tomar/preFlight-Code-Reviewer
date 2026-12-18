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

export const GITHUB_AUTH_CHANNEL = "preflight-github-auth";

export function githubLoginUrl(privateRepos = false): string {
  return `${getApiBase()}/api/auth/github/login${privateRepos ? "?private=true" : ""}`;
}

interface GitHubAuthPayload {
  type: "preflight:github-auth";
  token?: string;
  error?: string;
}

/** Opens GitHub sign-in in a popup. Resolves when signed in, rejects with the GitHub error. */
export function openGitHubLogin(privateRepos = false): Promise<void> {
  const url = githubLoginUrl(privateRepos);
  const width = 600;
  const height = 720;
  const left = Math.round(window.screenX + Math.max(0, window.outerWidth - width) / 2);
  const top = Math.round(window.screenY + Math.max(0, window.outerHeight - height) / 2);
  const popup = window.open(
    url,
    "preflight-github-login",
    `popup=yes,width=${width},height=${height},left=${left},top=${top}`
  );
  if (!popup) {
    window.location.href = url;
    return new Promise<void>(() => {});
  }

  return new Promise<void>((resolve, reject) => {
    let settled = false;
    let channel: BroadcastChannel | null = null;
    try {
      if (typeof BroadcastChannel !== "undefined") {
        channel = new BroadcastChannel(GITHUB_AUTH_CHANNEL);
      }
    } catch {
      channel = null;
    }

    const cleanup = () => {
      window.clearTimeout(timer);
      window.removeEventListener("message", onWindowMessage);
      if (channel) {
        channel.removeEventListener("message", onChannelMessage);
        channel.close();
      }
    };

    const handlePayload = (data: unknown) => {
      if (settled || !data || typeof data !== "object") return;
      const msg = data as GitHubAuthPayload;
      if (msg.type !== "preflight:github-auth") return;
      if (msg.token) {
        settled = true;
        setAuthToken(msg.token);
        cleanup();
        resolve();
      } else if (msg.error) {
        settled = true;
        cleanup();
        reject(new Error(msg.error));
      }
    };

    const onWindowMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      handlePayload(event.data);
    };

    const onChannelMessage = (event: MessageEvent) => {
      handlePayload(event.data);
    };

    const timer = window.setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("GitHub sign-in timed out. Please try again."));
    }, 5 * 60 * 1000);

    window.addEventListener("message", onWindowMessage);
    channel?.addEventListener("message", onChannelMessage);
  });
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
