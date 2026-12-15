"""Single linear scan pipeline orchestrator."""

from __future__ import annotations

import time
import uuid

from preflight.checks import dedupe_findings, run_all_checks
from preflight.ingest import ingest_target
from preflight.live_probe import run_live_probes
from preflight.llm import (
    build_chat_model,
    review_architecture_and_intent,
    triage_findings,
)
from preflight.models import (
    RepoMap,
    ScanConfig,
    ScanReport,
    SourceType,
)
from preflight.qa import build_context_index
from preflight.repo_map import build_repo_map
from preflight.scoring import compute_scores


def run_scan(config: ScanConfig) -> ScanReport:
    started = time.perf_counter()
    scan_id = f"scan-{uuid.uuid4().hex[:10]}"

    with ingest_target(
        config.target,
        max_files=config.max_files,
        max_file_bytes=config.max_file_bytes,
        github_token=config.github_token,
    ) as ws:
        repo_map = build_repo_map(
            ws.root,
            ws.files,
            ws.all_relative_paths,
            skipped_files=ws.skipped_files,
        )
        findings, tools_used = run_all_checks(
            ws.root,
            ws.files,
            repo_map,
            run_external_tools=config.run_external_tools,
        )

        llm_used = "none"
        resolved = build_chat_model(
            config.llm_provider,
            config.llm_model,
            api_key=config.llm_api_key,
        )
        if resolved:
            llm_config, chat_model = resolved
            llm_used = f"langchain:{llm_config.provider}:{llm_config.model}"
            findings = triage_findings(chat_model, ws.root, findings)
            summary, arch_findings = review_architecture_and_intent(
                chat_model,
                llm_config,
                ws.root,
                repo_map,
                context_text=config.context_text,
            )
            if summary:
                repo_map.architecture_overview = (
                    f"> **AI Executive Summary:** {summary}\n\n" + repo_map.architecture_overview
                )
            if arch_findings:
                findings.extend(arch_findings)
                findings = dedupe_findings(findings)

        live_summary = None
        if config.live_url:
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
        context_index = build_context_index(ws.root, ws.files, repo_map)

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
            duration_seconds=round(time.perf_counter() - started, 3),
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
        duration_seconds=round(time.perf_counter() - started, 3),
    )
