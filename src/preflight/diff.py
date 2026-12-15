"""Re-scan diffing, regression tracking, and GitHub Actions CI / PR comment generator."""

from __future__ import annotations

from pydantic import BaseModel, Field

from preflight.models import Finding, ScanReport


class ScanDiff(BaseModel):
    previous_scan_id: str
    current_scan_id: str
    previous_score: int
    current_score: int
    score_delta: int
    previous_verdict: str
    current_verdict: str
    fixed_findings: list[Finding] = Field(default_factory=list)
    new_findings: list[Finding] = Field(default_factory=list)
    unchanged_count: int = 0
    pr_comment_markdown: str = ""


def _finding_key(f: Finding) -> tuple[str, str, int]:
    return (f.rule, f.file, f.line_start)


def compare_scans(previous: ScanReport, current: ScanReport) -> ScanDiff:
    prev_active = [f for f in previous.findings if not f.false_positive]
    curr_active = [f for f in current.findings if not f.false_positive]

    prev_map = {_finding_key(f): f for f in prev_active}
    curr_map = {_finding_key(f): f for f in curr_active}

    fixed = [f for k, f in prev_map.items() if k not in curr_map]
    new = [f for k, f in curr_map.items() if k not in prev_map]
    unchanged = sum(1 for k in curr_map if k in prev_map)

    diff = ScanDiff(
        previous_scan_id=previous.scan_id,
        current_scan_id=current.scan_id,
        previous_score=previous.overall_score,
        current_score=current.overall_score,
        score_delta=current.overall_score - previous.overall_score,
        previous_verdict=previous.verdict.value,
        current_verdict=current.verdict.value,
        fixed_findings=fixed,
        new_findings=new,
        unchanged_count=unchanged,
    )
    diff.pr_comment_markdown = render_pr_comment(current, diff)
    return diff


def render_pr_comment(report: ScanReport, diff: ScanDiff | None = None) -> str:
    lines = [
        f"## Preflight Pre-Ship Audit — **{report.overall_score}/100** (`{report.verdict.value}`)",
        "",
    ]
    if diff is not None:
        sign = "+" if diff.score_delta >= 0 else ""
        lines.extend(
            [
                f"- **Score Change:** {diff.previous_score} -> {diff.current_score} (**{sign}{diff.score_delta}**)",
                f"- **Fixed Findings:** {len(diff.fixed_findings)} | **New Findings:** {len(diff.new_findings)} | **Unchanged:** {diff.unchanged_count}",
                "",
            ]
        )
        if diff.new_findings:
            lines.append("### Newly Introduced Issues")
            for f in diff.new_findings[:10]:
                lines.append(f"- **[{f.severity.value.upper()}]** {f.title} (`{f.file}:{f.line_start}`)")
            lines.append("")
        if diff.fixed_findings:
            lines.append("### Fixed Since Previous Scan")
            for f in diff.fixed_findings[:10]:
                lines.append(f"- ~~{f.title} (`{f.file}:{f.line_start}`)~~")
            lines.append("")
    elif report.quick_wins:
        lines.append("### Top Priority Fixes")
        for qw in report.quick_wins:
            lines.append(f"- {qw}")
        lines.append("")

    return "\n".join(lines)


def generate_github_workflow(fail_under: int = 75) -> str:
    return f"""name: Preflight Pre-Ship Gate

on:
  pull_request:
  push:
    branches: [main, master]

jobs:
  preflight-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: astral-sh/setup-uv@v4

      - name: Run Preflight Audit
        env:
          GEMINI_API_KEY: ${{{{ secrets.GEMINI_API_KEY }}}}
        run: |
          uvx preflight-audit scan . --fail-under {fail_under}

      - name: Upload Preflight Report Artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: preflight-report
          path: "*-report/"
"""
