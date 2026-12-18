"""Fixed data models for the Preflight audit pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class SourceType(str, Enum):
    LOCAL = "local"
    ZIP = "zip"
    GITHUB = "github"
    LIVE_ONLY = "live_only"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(str, Enum):
    SECURITY = "security"
    RELIABILITY = "reliability"
    CONFIG = "config"
    DEPENDENCIES = "dependencies"
    LIVE_SECURITY = "live_security"


class FileGroup(str, Enum):
    AUTH = "auth"
    API_ROUTES = "api_routes"
    DATABASE = "database"
    CONFIG_INFRA = "config_infra"
    FRONTEND_UI = "frontend_ui"
    BACKGROUND_JOBS = "background_jobs"
    CORE_LOGIC = "core_logic"
    TESTS = "tests"
    DOCS = "docs"
    OTHER = "other"


class ReadinessVerdict(str, Enum):
    READY = "READY"
    NEEDS_FIXES = "NEEDS_FIXES"
    NOT_READY = "NOT_READY"


class RouteInfo(BaseModel):
    method: str
    path: str
    file: str
    line: int
    handler: str = ""
    auth_hint: bool = False


class DependencyInfo(BaseModel):
    name: str
    spec: str = ""
    pinned: bool = False
    ecosystem: Literal["python", "node", "other"] = "other"
    source_file: str = ""


class FileSummary(BaseModel):
    path: str
    language: str
    group: FileGroup
    lines: int
    imports: list[str] = Field(default_factory=list)
    symbols: list[str] = Field(default_factory=list)
    routes: list[RouteInfo] = Field(default_factory=list)
    env_vars: list[str] = Field(default_factory=list)
    summary: str = ""


class ProductionSignals(BaseModel):
    has_dockerfile: bool = False
    has_env_example: bool = False
    has_gitignore: bool = False
    has_ci: bool = False
    has_tests: bool = False
    has_health_endpoint: bool = False
    has_readme: bool = False
    committed_env_files: list[str] = Field(default_factory=list)


class RepoMap(BaseModel):
    total_files: int = 0
    total_lines: int = 0
    skipped_files: int = 0
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    dependencies: list[DependencyInfo] = Field(default_factory=list)
    production_signals: ProductionSignals = Field(default_factory=ProductionSignals)
    groups: dict[str, list[FileSummary]] = Field(default_factory=dict)
    discovered_routes: list[RouteInfo] = Field(default_factory=list)
    architecture_overview: str = ""


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    file: str
    line_start: int = 1
    line_end: int = 1
    rule: str
    title: str
    message: str
    fix_suggestion: str = ""
    source: str = "static"
    evidence: str = ""
    false_positive: bool = False
    false_positive_reason: str = ""
    ai_explanation: str = ""
    confidence: Literal["high", "medium", "low"] = "high"


class LiveProbeSummary(BaseModel):
    target_url: str
    verified: bool = False
    verification_method: str = ""
    probes_run: int = 0
    routes_checked: int = 0
    status_note: str = ""


class CategoryScore(BaseModel):
    category: Category
    score: int
    max_score: int = 100
    deductions: int = 0
    finding_counts: dict[str, int] = Field(default_factory=dict)


class ScanConfig(BaseModel):
    target: str
    context_text: str = ""
    live_url: str = ""
    verify_token: str = ""
    allow_localhost: bool = False
    llm_provider: Literal["auto", "gemini", "openrouter", "openai", "ollama", "none"] = "auto"
    llm_model: str = ""
    llm_api_key: str = Field(default="", exclude=True)
    github_token: str = Field(default="", exclude=True)
    run_external_tools: bool = True
    deep_review: bool = True
    max_files: int = 500
    max_file_bytes: int = 512_000
    timeout_seconds: float | None = None


class ScanReport(BaseModel):
    scan_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    target: str
    source_type: SourceType
    context_text: str = ""
    overall_score: int = 100
    verdict: ReadinessVerdict = ReadinessVerdict.READY
    category_scores: list[CategoryScore] = Field(default_factory=list)
    repo_map: RepoMap = Field(default_factory=RepoMap)
    findings: list[Finding] = Field(default_factory=list)
    live_probe: LiveProbeSummary | None = None
    quick_wins: list[str] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
    llm_used: str = "none"
    tokens_used: int = 0
    duration_seconds: float = 0.0
    context_index: dict[str, dict] = Field(default_factory=dict, exclude=True)
