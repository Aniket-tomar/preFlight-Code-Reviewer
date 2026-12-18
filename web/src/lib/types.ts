export type JobStatus = "queued" | "running" | "done" | "failed";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Category = "security" | "reliability" | "config" | "dependencies" | "live_security";
export type ReadinessVerdict = "READY" | "NEEDS_FIXES" | "NOT_READY";

export interface ScanJob {
  job_id: string;
  repo_name: string;
  target: string;
  source_type: string;
  status: JobStatus;
  overall_score: number | null;
  verdict: ReadinessVerdict | null;
  report_dir: string;
  error: string;
  created_at: string;
  completed_at: string;
}

export interface RouteInfo {
  method: string;
  path: string;
  file: string;
  line: number;
  handler: string;
  auth_hint: boolean;
}

export interface FileSummary {
  path: string;
  language: string;
  group: string;
  lines: number;
  imports: string[];
  symbols: string[];
  routes: RouteInfo[];
  env_vars: string[];
  summary: string;
}

export interface ProductionSignals {
  has_dockerfile: boolean;
  has_env_example: boolean;
  has_gitignore: boolean;
  has_ci: boolean;
  has_tests: boolean;
  has_health_endpoint: boolean;
  has_readme: boolean;
  committed_env_files: string[];
}

export interface RepoMap {
  total_files: number;
  total_lines: number;
  skipped_files: number;
  languages: Record<string, number>;
  frameworks: string[];
  entry_points: string[];
  production_signals: ProductionSignals;
  groups: Record<string, FileSummary[]>;
  discovered_routes: RouteInfo[];
  architecture_overview: string;
}

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  file: string;
  line_start: number;
  line_end: number;
  rule: string;
  title: string;
  message: string;
  fix_suggestion: string;
  source: string;
  evidence: string;
  false_positive: boolean;
  false_positive_reason: string;
  ai_explanation?: string;
  confidence: string;
}

export interface LiveProbeSummary {
  target_url: string;
  verified: boolean;
  verification_method: string;
  probes_run: number;
  routes_checked: number;
  status_note: string;
}

export interface CategoryScore {
  category: Category;
  score: number;
  max_score: number;
  deductions: number;
  finding_counts: Record<string, number>;
}

export interface ScanReport {
  scan_id: string;
  created_at: string;
  target: string;
  source_type: string;
  context_text: string;
  overall_score: number;
  verdict: ReadinessVerdict;
  category_scores: CategoryScore[];
  repo_map: RepoMap;
  findings: Finding[];
  live_probe: LiveProbeSummary | null;
  quick_wins: string[];
  tools_used: string[];
  llm_used: string;
  duration_seconds: number;
}

export interface ScanDetailResponse {
  job: ScanJob;
  report: ScanReport | null;
}

export type PlanName = "guest" | "free" | "pro";

export interface UserAccount {
  user_id: string;
  email: string;
  github_login: string;
  github_scope?: string;
  github_private_access?: boolean;
  plan: PlanName;
  bonus_scans?: number;
  is_guest?: boolean;
  has_github_token: boolean;
  created_at: string;
}

export interface UsageInfo {
  month: string;
  scans_used: number;
  scans_limit: number;
  bonus_scans?: number;
  ai_used?: number;
  ai_limit?: number;
  max_files: number;
  plan: PlanName;
  deep_review?: boolean;
  history_enabled?: boolean;
  export_enabled?: boolean;
}

export interface AuthMeResponse {
  user: UserAccount | null;
  usage: UsageInfo | null;
  auth_required: boolean;
  github_oauth_enabled: boolean;
  billing_mode?: string;
  stripe_enabled?: boolean;
  razorpay_enabled?: boolean;
}

export interface CheckoutSessionResponse {
  provider: string;
  mode: "live" | "sandbox";
  checkout_url: string;
  upgraded_plan: PlanName | null;
  message: string;
}

export interface LlmStatusResponse {
  configured: boolean;
  provider: string;
  model: string;
}

export interface LlmConfigInput {
  provider: string;
  model: string;
  apiKey: string;
}

export interface QAAnswer {
  answer: string;
  referenced_files: string[];
  related_rules: string[];
  used_llm: boolean;
  llm_model?: string;
  llm_error?: string;
}

export interface FindingExplanation {
  finding_id: string;
  summary: string;
  risk_impact: string;
  remediation_steps: string[];
  suggested_patch: string;
  used_llm: boolean;
  llm_model?: string;
  llm_error?: string;
}

export interface GitHubRepoItem {
  full_name: string;
  html_url: string;
  private: boolean;
  default_branch: string;
  language: string;
  updated_at: string;
}

export interface ScanDiff {
  previous_scan_id: string;
  current_scan_id: string;
  previous_score: number;
  current_score: int_or_number;
  score_delta: number;
  previous_verdict: string;
  current_verdict: string;
  fixed_findings: Finding[];
  new_findings: Finding[];
  unchanged_count: number;
  pr_comment_markdown: string;
}

type int_or_number = number;
