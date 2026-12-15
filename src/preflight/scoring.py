"""Weighted readiness scoring engine and quick-win prioritization."""

from __future__ import annotations

from preflight.models import (
    Category,
    CategoryScore,
    Finding,
    LiveProbeSummary,
    ReadinessVerdict,
    Severity,
)

SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 28,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

CATEGORY_WEIGHTS: dict[Category, float] = {
    Category.SECURITY: 0.35,
    Category.RELIABILITY: 0.25,
    Category.CONFIG: 0.20,
    Category.DEPENDENCIES: 0.10,
    Category.LIVE_SECURITY: 0.10,
}


def compute_scores(
    findings: list[Finding],
    live_probe: LiveProbeSummary | None = None,
) -> tuple[int, ReadinessVerdict, list[CategoryScore], list[str]]:
    active = [f for f in findings if not f.false_positive]
    categories = [
        Category.SECURITY,
        Category.RELIABILITY,
        Category.CONFIG,
        Category.DEPENDENCIES,
    ]
    if live_probe and live_probe.verified:
        categories.append(Category.LIVE_SECURITY)

    category_scores: list[CategoryScore] = []
    weighted_sum = 0.0
    total_weight = 0.0

    for cat in categories:
        cat_findings = [f for f in active if f.category == cat]
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        raw_deduction = 0
        for f in cat_findings:
            counts[f.severity.value] += 1
            raw_deduction += SEVERITY_PENALTY[f.severity]

        deduction = min(100, raw_deduction)
        score = max(0, 100 - deduction)
        category_scores.append(
            CategoryScore(
                category=cat,
                score=score,
                deductions=deduction,
                finding_counts=counts,
            )
        )
        w = CATEGORY_WEIGHTS[cat]
        weighted_sum += score * w
        total_weight += w

    overall = round(weighted_sum / total_weight) if total_weight > 0 else 100

    has_critical = any(f.severity == Severity.CRITICAL for f in active)
    high_count = sum(1 for f in active if f.severity == Severity.HIGH)
    if has_critical and overall > 69:
        overall = 69
    elif high_count >= 1 and overall > 82:
        overall = 82

    if overall >= 85 and not has_critical and high_count == 0:
        verdict = ReadinessVerdict.READY
    elif overall >= 60 and not has_critical:
        verdict = ReadinessVerdict.NEEDS_FIXES
    else:
        verdict = ReadinessVerdict.NOT_READY

    # Build top 5 quick wins ordered by severity
    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    ordered = sorted(active, key=lambda f: (sev_rank[f.severity], f.file, f.line_start))
    quick_wins: list[str] = []
    seen_titles: set[str] = set()
    for f in ordered:
        if f.severity == Severity.INFO:
            continue
        label = f"[{f.severity.value.upper()}] {f.title} (`{f.file}:{f.line_start}`) — {f.fix_suggestion or f.message}"
        if f.title not in seen_titles:
            seen_titles.add(f.title)
            quick_wins.append(label)
        if len(quick_wins) >= 5:
            break

    return overall, verdict, category_scores, quick_wins
