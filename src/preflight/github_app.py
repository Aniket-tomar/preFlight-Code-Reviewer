"""Phase 4 GitHub integration: authenticated repo picker and PR webhook audit bot."""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

from preflight.diff import compare_scans
from preflight.job_store import JobStore
from preflight.models import ScanConfig, ScanReport, Severity
from preflight.pipeline import run_scan
from preflight.report import extract_repo_name, write_report_bundle

GITHUB_API_BASE = "https://api.github.com"
PR_ACTIONS_TO_SCAN = {"opened", "synchronize", "reopened"}


class GitHubRepoItem(BaseModel):
    full_name: str
    html_url: str
    private: bool = False
    default_branch: str = "main"
    language: str = ""
    updated_at: str = ""


class PullRequestWebhookResult(BaseModel):
    status: str
    repo: str = ""
    pr_number: int = 0
    job_id: str = ""
    score: int | None = None
    verdict: str = ""
    comment_posted: bool = False
    comment_markdown: str = ""


def verify_github_webhook_signature(payload: bytes, sig_header: str, secret: str) -> bool:
    """Verify GitHub's `X-Hub-Signature-256: sha256=<hex>` HMAC header."""
    if not secret or not sig_header or not sig_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header.strip())


def list_user_repos(
    token: str,
    limit: int = 30,
    http_client: httpx.Client | None = None,
) -> list[GitHubRepoItem]:
    """List repositories accessible to a GitHub OAuth-authenticated user."""
    clean_token = token.strip()
    if not clean_token:
        raise ValueError("GitHub access token is required.")

    per_page = max(1, min(limit, 100))
    owns = http_client is None
    client = http_client or httpx.Client(timeout=10.0)
    try:
        resp = client.get(
            f"{GITHUB_API_BASE}/user/repos",
            params={
                "sort": "updated",
                "per_page": per_page,
                "affiliation": "owner,collaborator,organization_member",
            },
            headers={
                "Authorization": f"Bearer {clean_token}",
                "Accept": "application/vnd.github+json",
            },
        )
        resp.raise_for_status()
        items = resp.json()
    finally:
        if owns:
            client.close()

    repos: list[GitHubRepoItem] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        repos.append(
            GitHubRepoItem(
                full_name=str(item.get("full_name", "")),
                html_url=str(item.get("html_url", "")),
                private=bool(item.get("private", False)),
                default_branch=str(item.get("default_branch") or "main"),
                language=str(item.get("language") or ""),
                updated_at=str(item.get("updated_at") or ""),
            )
        )
    return repos


def render_pr_comment(
    report: ScanReport,
    prev_report: ScanReport | None = None,
    pr_number: int = 0,
    head_ref: str = "",
    head_sha: str = "",
) -> str:
    """Format a concise GitHub PR review comment from a scan (and optional baseline diff)."""
    ref_bits: list[str] = []
    if pr_number:
        ref_bits.append(f"PR #{pr_number}")
    if head_ref:
        ref_bits.append(f"`{head_ref}`")
    if head_sha:
        ref_bits.append(f"(`{head_sha[:7]}`)")
    header = f"<!-- preflight-pr-audit -->\n"
    if ref_bits:
        header += f"**Context:** {' · '.join(ref_bits)}\n\n"

    if prev_report is not None:
        return header + compare_scans(prev_report, report).pr_comment_markdown

    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    active = sorted([f for f in report.findings if not f.false_positive], key=lambda f: sev_rank[f.severity])
    lines = [
        "### Preflight Pre-Ship Audit",
        "",
        f"- **Score:** **{report.overall_score}/100** (`{report.verdict.value}`)",
        f"- **Active Findings:** {len(active)}",
    ]
    if active:
        lines.append("")
        lines.append("**Top Findings:**")
        for f in active[:8]:
            lines.append(f"- `[{f.severity.value.upper()}]` {f.title} (`{f.file}:{f.line_start}`)")
    return header + "\n".join(lines)


def post_pr_comment(
    full_name: str,
    pr_number: int,
    body: str,
    token: str,
    http_client: httpx.Client | None = None,
) -> bool:
    """Post an audit comment onto a GitHub pull request."""
    clean_token = token.strip()
    if not clean_token or not full_name or pr_number <= 0:
        return False

    owns = http_client is None
    client = http_client or httpx.Client(timeout=10.0)
    try:
        resp = client.post(
            f"{GITHUB_API_BASE}/repos/{full_name}/issues/{pr_number}/comments",
            headers={
                "Authorization": f"Bearer {clean_token}",
                "Accept": "application/vnd.github+json",
            },
            json={"body": body},
        )
        resp.raise_for_status()
        return True
    finally:
        if owns:
            client.close()


def _find_previous_repo_report(store: JobStore, repo_name: str, exclude_job_id: str) -> ScanReport | None:
    for job in store.list_jobs(limit=50):
        if job.job_id == exclude_job_id or job.status != "done" or job.repo_name != repo_name or not job.report_dir:
            continue
        rpath = Path(job.report_dir) / "report.json"
        if rpath.is_file():
            try:
                return ScanReport.model_validate_json(rpath.read_text(encoding="utf-8"))
            except Exception:
                continue
    return None


def handle_pull_request_webhook(
    event_payload: dict[str, Any],
    store: JobStore,
    reports_root: Path,
    github_token: str = "",
    http_client: httpx.Client | None = None,
    scan_target_override: str = "",
) -> PullRequestWebhookResult:
    """Audit a GitHub pull_request webhook payload and optionally post a PR review comment."""
    action = str(event_payload.get("action", "")).lower()
    pr = event_payload.get("pull_request") or {}
    repo = event_payload.get("repository") or {}
    full_name = str(repo.get("full_name", ""))
    pr_number = int(event_payload.get("number") or pr.get("number") or 0)

    if action not in PR_ACTIONS_TO_SCAN or not full_name or pr_number <= 0:
        return PullRequestWebhookResult(status="ignored", repo=full_name, pr_number=pr_number)

    clone_url = str(repo.get("clone_url") or repo.get("html_url") or f"https://github.com/{full_name}.git")
    head = pr.get("head") or {}
    head_ref = str(head.get("ref", ""))
    head_sha = str(head.get("sha", ""))

    token = (github_token or os.environ.get("GITHUB_TOKEN", "")).strip()
    target = scan_target_override or clone_url
    repo_name = extract_repo_name(clone_url)
    job_id = f"job-{uuid.uuid4().hex[:10]}"
    report_dir = reports_root / f"{repo_name}-pr{pr_number}-{job_id.replace('job-', '')[:6]}-report"

    store.create_job(
        job_id=job_id,
        repo_name=repo_name,
        target=target,
        source_type="github_pr",
        report_dir=str(report_dir),
    )
    store.mark_running(job_id)

    try:
        prev_report = _find_previous_repo_report(store, repo_name, exclude_job_id=job_id)
        report = run_scan(
            ScanConfig(
                target=target,
                github_token=token,
                run_external_tools=False,
            )
        )
        write_report_bundle(report, report_dir)
        store.mark_done(
            job_id,
            overall_score=report.overall_score,
            verdict=report.verdict.value,
            report_dir=str(report_dir),
        )
    except Exception as exc:
        store.mark_failed(job_id, str(exc))
        raise

    comment_md = render_pr_comment(
        report,
        prev_report=prev_report,
        pr_number=pr_number,
        head_ref=head_ref,
        head_sha=head_sha,
    )
    comment_posted = False
    if token:
        comment_posted = post_pr_comment(full_name, pr_number, comment_md, token, http_client=http_client)

    return PullRequestWebhookResult(
        status="audited",
        repo=full_name,
        pr_number=pr_number,
        job_id=job_id,
        score=report.overall_score,
        verdict=report.verdict.value,
        comment_posted=comment_posted,
        comment_markdown=comment_md,
    )
