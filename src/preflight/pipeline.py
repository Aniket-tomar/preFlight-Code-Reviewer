"""Single linear scan pipeline orchestrator."""

from __future__ import annotations

import time
import uuid

from preflight.checks import dedupe_findings, run_all_checks
from preflight.ingest import ingest_target
from preflight.live_probe import run_live_probes
from preflight.models import (
    RepoMap,
    ScanConfig,
    ScanReport,
    SourceType,
)
from preflight.observability import METRICS, TokenUsageTracker, get_logger
from preflight.qa import build_context_index
from preflight.repo_map import build_repo_map
from preflight.sandbox import ScanTimeoutError, configured_scan_timeout
from preflight.scoring import compute_scores

logger = get_logger("preflight.pipeline")


def _check_deadline(deadline: float | None, stage: str) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise ScanTimeoutError(f"Global scan timeout exceeded during {stage}.")


def run_scan(config: ScanConfig) -> ScanReport:
    started = time.perf_counter()
    timeout_s = config.timeout_seconds if config.timeout_seconds is not None else configured_scan_timeout()
    deadline = time.monotonic() + timeout_s if timeout_s and timeout_s > 0 else None
    scan_id = f"scan-{uuid.uuid4().hex[:10]}"
    token_tracker = TokenUsageTracker()

    logger.info("Starting scan", extra={"scan_id": scan_id, "status": "running"})

    with ingest_target(
        config.target,
        max_files=config.max_files,
        max_file_bytes=config.max_file_bytes,
        github_token=config.github_token,
    ) as ws:
        _check_deadline(deadline, "ingest")
        repo_map = build_repo_map(
            ws.root,
            ws.files,
            ws.all_relative_paths,
            skipped_files=ws.skipped_files,
        )
        _check_deadline(deadline, "repo_map")
        findings, tools_used = run_all_checks(
            ws.root,
            ws.files,
            repo_map,
            run_external_tools=config.run_external_tools,
        )
        _check_deadline(deadline, "static_checks")

        llm_used = "none"
        resolved = None
        if config.llm_provider.lower().strip() != "none":
            from preflight.llm import (
                build_chat_model,
                review_architecture_and_intent,
                summarize_scan_short,
                triage_findings,
            )

            resolved = build_chat_model(
                config.llm_provider,
                config.llm_model,
                api_key=config.llm_api_key,
            )
        if resolved:
            llm_config, chat_model = resolved
            if config.deep_review:
                llm_used = f"langchain:{llm_config.provider}:{llm_config.model}"
                findings = triage_findings(chat_model, ws.root, findings, token_tracker=token_tracker)
                _check_deadline(deadline, "llm_triage")
                summary, arch_findings = review_architecture_and_intent(
                    chat_model,
                    llm_config,
                    ws.root,
                    repo_map,
                    context_text=config.context_text,
                    token_tracker=token_tracker,
                )
                _check_deadline(deadline, "llm_arch_review")
                if summary:
                    repo_map.architecture_overview = (
                        f"> **AI Executive Summary:** {summary}\n\n" + repo_map.architecture_overview
                    )
                if arch_findings:
                    findings.extend(arch_findings)
                    findings = dedupe_findings(findings)
            else:
                llm_used = f"langchain-summary:{llm_config.provider}:{llm_config.model}"
                short_summary = summarize_scan_short(
                    chat_model,
                    repo_map,
                    findings,
                    token_tracker=token_tracker,
                )
                if short_summary:
                    repo_map.architecture_overview = (
                        f"> **AI Summary (Free tier):** {short_summary}\n\n" + repo_map.architecture_overview
                    )

        live_summary = None
        if config.live_url:
            _check_deadline(deadline, "live_probe")
            live_findings, live_summary = run_live_probes(
                config.live_url,
                repo_map=repo_map,
                verify_token=config.verify_token,
                allow_localhost=config.allow_localhost,
            )
            findings.extend(live_findings)
            findings = dedupe_findings(findings)
            tools_used = sorted(set(tools_used + ["preflight-live-probe"]))

        overall, verdict, category_scores, quick_wins = compute_scores(
            findings,
            live_probe=live_summary,
        )
        context_index = build_context_index(ws.root, ws.files, repo_map, findings=findings)
        duration_s = round(time.perf_counter() - started, 3)
        if token_tracker.total_tokens:
            METRICS.record_tokens(
                token_tracker.prompt_tokens,
                token_tracker.completion_tokens,
                token_tracker.total_tokens,
            )

        logger.info(
            "Completed scan",
            extra={
                "scan_id": scan_id,
                "source_type": ws.source_type.value,
                "duration_seconds": duration_s,
                "tokens_used": token_tracker.total_tokens,
                "status": "done",
            },
        )

        return ScanReport(
            scan_id=scan_id,
            target=config.target,
            source_type=ws.source_type,
            context_text=config.context_text,
            overall_score=overall,
            verdict=verdict,
            category_scores=category_scores,
            repo_map=repo_map,
            findings=findings,
            live_probe=live_summary,
            quick_wins=quick_wins,
            tools_used=tools_used,
            llm_used=llm_used,
            tokens_used=token_tracker.total_tokens,
            duration_seconds=duration_s,
            context_index=context_index,
        )


def run_live_only(
    url: str,
    verify_token: str = "",
    allow_localhost: bool = False,
) -> ScanReport:
    started = time.perf_counter()
    scan_id = f"live-{uuid.uuid4().hex[:10]}"
    live_findings, live_summary = run_live_probes(
        url,
        repo_map=None,
        verify_token=verify_token,
        allow_localhost=allow_localhost,
    )
    overall, verdict, category_scores, quick_wins = compute_scores(
        live_findings,
        live_probe=live_summary,
    )
    return ScanReport(
        scan_id=scan_id,
        target=url,
        source_type=SourceType.LIVE_ONLY,
        overall_score=overall,
        verdict=verdict,
        category_scores=category_scores,
        repo_map=RepoMap(),
        findings=live_findings,
        live_probe=live_summary,
        quick_wins=quick_wins,
        tools_used=["preflight-live-probe"],
        llm_used="none",
        tokens_used=0,
        duration_seconds=round(time.perf_counter() - started, 3),
    )
