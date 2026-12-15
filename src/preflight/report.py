"""Report rendering (JSON, Markdown, Architecture Doc, and self-contained HTML dashboard)."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from preflight.models import ScanReport, Severity


def extract_repo_name(target: str) -> str:
    """Derive a filesystem-safe repository or site name from a path, zip, or URL."""
    raw = target.strip()
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        parts = [p for p in parsed.path.split("/") if p]
        if "github.com" in (parsed.hostname or "").lower() and len(parts) >= 2:
            name = parts[1]
            if name.endswith(".git"):
                name = name[:-4]
        elif parts:
            name = parts[-1]
        else:
            name = parsed.hostname or "site"
    else:
        p = Path(raw).resolve()
        name = p.stem if p.suffix.lower() == ".zip" else p.name

    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")
    return sanitized or "repo"


def default_report_dir(target: str, base_dir: Path | None = None) -> Path:
    """Return `<base_dir>/<repo-name>-report` for isolated per-repo reports."""
    folder = f"{extract_repo_name(target)}-report"
    return (base_dir / folder) if base_dir else Path(folder)

SEV_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def render_markdown_report(report: ScanReport) -> str:
    active = sorted(
        [f for f in report.findings if not f.false_positive],
        key=lambda f: (SEV_ORDER[f.severity], f.file, f.line_start),
    )
    suppressed = [f for f in report.findings if f.false_positive]

    lines = [
        "# Preflight Pre-Ship Audit Report",
        "",
        f"- **Scan ID:** `{report.scan_id}`",
        f"- **Target:** `{report.target}` ({report.source_type.value})",
        f"- **Overall Score:** **{report.overall_score}/100** (`{report.verdict.value}`)",
        f"- **Tools Used:** {', '.join(report.tools_used)}",
        f"- **LLM Layer:** `{report.llm_used}`",
        f"- **Duration:** {report.duration_seconds:.2f}s",
        "",
        "## Category Breakdown",
        "",
        "| Category | Score | Critical | High | Medium | Low |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for cs in report.category_scores:
        c = cs.finding_counts
        lines.append(
            f"| {cs.category.value} | **{cs.score}/100** | {c.get('critical', 0)} | "
            f"{c.get('high', 0)} | {c.get('medium', 0)} | {c.get('low', 0)} |"
        )
    lines.append("")

    if report.live_probe:
        lp = report.live_probe
        lines.extend(
            [
                "## Authorized Live-Site Verification",
                f"- **Target URL:** `{lp.target_url}`",
                f"- **Ownership Verified:** {'Yes (' + lp.verification_method + ')' if lp.verified else 'NO (Probing blocked)'}",
                f"- **Probes Run:** {lp.probes_run} | **Code Routes Checked:** {lp.routes_checked}",
                f"- **Status:** {lp.status_note}",
                "",
            ]
        )

    if report.quick_wins:
        lines.append("## Top Priority Fixes (Quick Wins)")
        lines.append("")
        for qw in report.quick_wins:
            lines.append(f"1. {qw}")
        lines.append("")

    lines.append(f"## Detailed Findings ({len(active)} active)")
    lines.append("")
    if not active:
        lines.append("No active issues detected.")
    else:
        for f in active:
            lines.extend(
                [
                    f"### [{f.severity.value.upper()}] {f.title}",
                    f"- **Location:** `{f.file}:{f.line_start}` | **Rule:** `{f.rule}` | **Source:** `{f.source}`",
                    f"- **Issue:** {f.message}",
                ]
            )
            if f.evidence:
                lines.append(f"- **Evidence:** `{f.evidence}`")
            if f.fix_suggestion:
                lines.append(f"- **Fix:** {f.fix_suggestion}")
            lines.append("")

    if suppressed:
        lines.append(f"## Triaged as False Positive ({len(suppressed)})")
        lines.append("")
        for f in suppressed:
            lines.append(f"- `{f.rule}` at `{f.file}:{f.line_start}` — {f.false_positive_reason or 'Marked benign by LLM triage'}")
        lines.append("")

    return "\n".join(lines)


def render_html_report(report: ScanReport) -> str:
    esc = html.escape
    active = sorted(
        [f for f in report.findings if not f.false_positive],
        key=lambda f: (SEV_ORDER[f.severity], f.file, f.line_start),
    )

    verdict_color = {
        "READY": "#16a34a",
        "NEEDS_FIXES": "#d97706",
        "NOT_READY": "#dc2626",
    }.get(report.verdict.value, "#64748b")

    cat_cards = "".join(
        f"""
        <div class="card">
          <div class="muted">{esc(cs.category.value.upper())}</div>
          <div class="big">{cs.score}<span class="muted">/100</span></div>
          <div class="chips">
            <span class="badge critical">C: {cs.finding_counts.get('critical', 0)}</span>
            <span class="badge high">H: {cs.finding_counts.get('high', 0)}</span>
            <span class="badge medium">M: {cs.finding_counts.get('medium', 0)}</span>
            <span class="badge low">L: {cs.finding_counts.get('low', 0)}</span>
          </div>
        </div>
        """
        for cs in report.category_scores
    )

    finding_rows = "".join(
        f"""
        <div class="finding" data-sev="{esc(f.severity.value)}" data-cat="{esc(f.category.value)}">
          <div class="finding-head">
            <span class="badge {esc(f.severity.value)}">{esc(f.severity.value.upper())}</span>
            <strong>{esc(f.title)}</strong>
            <span class="muted">{esc(f.rule)} · {esc(f.source)}</span>
          </div>
          <div class="loc"><code>{esc(f.file)}:{f.line_start}</code></div>
          <p>{esc(f.message)}</p>
          {f'<pre><code>{esc(f.evidence)}</code></pre>' if f.evidence else ''}
          {f'<div class="fix"><strong>Fix:</strong> {esc(f.fix_suggestion)}</div>' if f.fix_suggestion else ''}
        </div>
        """
        for f in active
    ) or "<p class='muted'>No active findings detected.</p>"

    group_sections = ""
    for group_name, files in report.repo_map.groups.items():
        items = "".join(
            f"<li><code>{esc(fs.path)}</code> — {esc(fs.summary)}</li>"
            for fs in files[:40]
        )
        group_sections += f"<div class='card'><h3>{esc(group_name.replace('_', ' ').title())} ({len(files)})</h3><ul>{items}</ul></div>"

    live_block = ""
    if report.live_probe:
        lp = report.live_probe
        live_block = f"""
        <div class="card" style="margin-bottom:16px">
          <h3>Authorized Live-Site Verification</h3>
          <p><strong>URL:</strong> <code>{esc(lp.target_url)}</code> |
             <strong>Verified:</strong> {'Yes (' + esc(lp.verification_method) + ')' if lp.verified else 'Blocked'} |
             <strong>Probes:</strong> {lp.probes_run} |
             <strong>Routes Checked:</strong> {lp.routes_checked}</p>
          <p class="muted">{esc(lp.status_note)}</p>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Preflight Report — {esc(report.target)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px; line-height:1.5; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }}
  .score-box {{ background:var(--card); border:2px solid {verdict_color}; border-radius:12px; padding:12px 20px; text-align:center; }}
  .score-num {{ font-size:2rem; font-weight:800; color:{verdict_color}; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
  .big {{ font-size:1.6rem; font-weight:700; margin:4px 0; }}
  .muted {{ color:var(--muted); font-size:0.9rem; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; }}
  .critical {{ background:#7f1d1d; color:#fecaca; }}
  .high {{ background:#7c2d12; color:#fed7aa; }}
  .medium {{ background:#78350f; color:#fde68a; }}
  .low {{ background:#1e3a8a; color:#bfdbfe; }}
  .info {{ background:#334155; color:#cbd5e1; }}
  .tabs {{ display:flex; gap:8px; margin-bottom:16px; }}
  .tab-btn {{ background:var(--card); color:var(--text); border:1px solid var(--border); padding:8px 14px; border-radius:8px; cursor:pointer; }}
  .tab-btn.active {{ background:#2563eb; border-color:#2563eb; }}
  .filters {{ display:flex; gap:8px; margin-bottom:14px; flex-wrap:wrap; }}
  .finding {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; margin-bottom:10px; }}
  .finding-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .loc {{ margin-top:6px; color:#93c5fd; }}
  pre {{ background:#020617; padding:10px; border-radius:6px; overflow-x:auto; }}
  .fix {{ background:#052e16; border-left:3px solid #22c55e; padding:8px 12px; border-radius:4px; }}
  .hidden {{ display:none; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1 style="margin:0">Preflight Pre-Ship Report</h1>
      <div class="muted">Target: <code>{esc(report.target)}</code> · {report.repo_map.total_files} files ({report.repo_map.total_lines:,} lines) · LLM: {esc(report.llm_used)}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{report.overall_score}/100</div>
      <div><strong>{esc(report.verdict.value)}</strong></div>
    </div>
  </div>

  <div class="grid">{cat_cards}</div>
  {live_block}

  <div class="tabs">
    <button class="tab-btn active" onclick="showTab('findings', this)">Findings ({len(active)})</button>
    <button class="tab-btn" onclick="showTab('arch', this)">Functional Architecture Map</button>
  </div>

  <div id="tab-findings">
    <div class="filters">
      <button class="tab-btn" onclick="filterSev('all')">All</button>
      <button class="tab-btn" onclick="filterSev('critical')">Critical</button>
      <button class="tab-btn" onclick="filterSev('high')">High</button>
      <button class="tab-btn" onclick="filterSev('medium')">Medium</button>
      <button class="tab-btn" onclick="filterSev('low')">Low</button>
    </div>
    {finding_rows}
  </div>

  <div id="tab-arch" class="hidden">
    <div class="grid">{group_sections}</div>
  </div>
</div>
<script>
function showTab(name, btn) {{
  document.getElementById('tab-findings').classList.toggle('hidden', name !== 'findings');
  document.getElementById('tab-arch').classList.toggle('hidden', name !== 'arch');
  document.querySelectorAll('.tabs .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}}
function filterSev(sev) {{
  document.querySelectorAll('.finding').forEach(el => {{
    el.style.display = (sev === 'all' || el.dataset.sev === sev) ? 'block' : 'none';
  }});
}}
</script>
</body>
</html>"""


def write_report_bundle(report: ScanReport, output_dir: Path | None = None) -> dict[str, Path]:
    resolved_dir = output_dir if output_dir is not None else default_report_dir(report.target)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    json_path = resolved_dir / "report.json"
    md_path = resolved_dir / "REPORT.md"
    arch_path = resolved_dir / "ARCHITECTURE.md"
    html_path = resolved_dir / "report.html"
    pdf_path = resolved_dir / "REPORT.pdf"

    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    arch_path.write_text(report.repo_map.architecture_overview, encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    from preflight.pdf_report import write_pdf_report
    write_pdf_report(report, pdf_path)

    paths = {
        "json": json_path,
        "markdown": md_path,
        "architecture": arch_path,
        "html": html_path,
        "pdf": pdf_path,
    }
    if report.context_index:
        ctx_path = resolved_dir / "context_index.json"
        ctx_path.write_text(json.dumps(report.context_index, indent=2), encoding="utf-8")
        paths["context_index"] = ctx_path

    return paths
