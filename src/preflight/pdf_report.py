"""Executive PDF audit report generator using fpdf2."""

from __future__ import annotations

from pathlib import Path

from fpdf import FPDF

from preflight.models import ScanReport, Severity

SEV_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _safe_text(text: str) -> str:
    """Normalize arbitrary repo strings to latin-1 safe characters for built-in PDF fonts."""
    cleaned = (
        text.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2192", "->")
        .replace("\u2713", "[x]")
        .replace("\u2715", "[ ]")
        .replace("\u00b7", "|")
    )
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


class _PreflightPDF(FPDF):
    def header(self) -> None:
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(100, 116, 139)
        self.cell(0, 6, "Preflight Pre-Ship Audit Report", align="R", new_x="LMARGIN", new_y="NEXT")

    def footer(self) -> None:
        self.set_y(-14)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(148, 163, 184)
        self.cell(0, 8, f"Page {self.page_no()}", align="C")


def render_pdf_bytes(report: ScanReport) -> bytes:
    pdf = _PreflightPDF()
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    # Title
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 10, "Preflight Pre-Ship Audit", new_x="LMARGIN", new_y="NEXT")

    verdict_rgb = {
        "READY": (22, 163, 74),
        "NEEDS_FIXES": (217, 119, 6),
        "NOT_READY": (220, 38, 38),
    }.get(report.verdict.value, (71, 85, 105))

    pdf.set_font("Helvetica", "B", 14)
    pdf.set_text_color(*verdict_rgb)
    pdf.cell(
        0,
        8,
        _safe_text(f"Overall Score: {report.overall_score}/100  ({report.verdict.value})"),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(51, 65, 85)
    meta_lines = [
        f"Scan ID: {report.scan_id}",
        f"Target: {report.target} ({report.source_type.value})",
        f"Files: {report.repo_map.total_files} ({report.repo_map.total_lines:,} lines) | Routes: {len(report.repo_map.discovered_routes)}",
        f"LLM Layer: {report.llm_used} | Duration: {report.duration_seconds:.2f}s",
    ]
    for line in meta_lines:
        pdf.cell(0, 5.5, _safe_text(line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Category Scores
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 7, "Category Breakdown", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(241, 245, 249)
    col_widths = [50, 25, 25, 25, 25, 25]
    headers = ["Category", "Score", "Critical", "High", "Medium", "Low"]
    for w, h in zip(col_widths, headers, strict=True):
        pdf.cell(w, 7, h, border=1, fill=True)
    pdf.ln()

    pdf.set_font("Helvetica", "", 9)
    for cs in report.category_scores:
        c = cs.finding_counts
        row = [
            cs.category.value,
            f"{cs.score}/100",
            str(c.get("critical", 0)),
            str(c.get("high", 0)),
            str(c.get("medium", 0)),
            str(c.get("low", 0)),
        ]
        for w, val in zip(col_widths, row, strict=True):
            pdf.cell(w, 6.5, _safe_text(val), border=1)
        pdf.ln()
    pdf.ln(4)

    # Live Verification Summary (if run)
    if report.live_probe:
        lp = report.live_probe
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(pdf.epw, 7, "Authorized Live-Site Verification", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(
            pdf.epw,
            5.5,
            _safe_text(
                f"Target: {lp.target_url} | Verified: {lp.verified} ({lp.verification_method}) | "
                f"Probes: {lp.probes_run} | Routes Checked: {lp.routes_checked}\n{lp.status_note}"
            ),
            wrapmode="CHAR",
        )
        pdf.ln(3)

    # Quick Wins
    if report.quick_wins:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(pdf.epw, 7, "Recommended Priority Fixes", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9.5)
        for idx, qw in enumerate(report.quick_wins, start=1):
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 5, _safe_text(f"{idx}. {qw}"), wrapmode="CHAR")
            pdf.ln(1)
        pdf.ln(2)

    # Functional Architecture Summary
    if report.repo_map.groups:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(pdf.epw, 7, "Functional File Groups", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9.5)
        group_line = ", ".join(f"{k} ({len(v)})" for k, v in report.repo_map.groups.items() if v)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 5, _safe_text(group_line), wrapmode="CHAR")
        pdf.ln(3)

    # Active Findings
    active = sorted(
        [f for f in report.findings if not f.false_positive],
        key=lambda f: (SEV_ORDER[f.severity], f.file, f.line_start),
    )
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(pdf.epw, 7, f"Findings & Recommended Fixes ({len(active)})", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    if not active:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(pdf.epw, 6, "No active issues detected.", new_x="LMARGIN", new_y="NEXT")
    else:
        for f in active[:60]:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(pdf.epw, 5.5, _safe_text(f"[{f.severity.value.upper()}] {f.title}"), wrapmode="CHAR")

            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(71, 85, 105)
            pdf.multi_cell(pdf.epw, 4.5, _safe_text(f"{f.file}:{f.line_start}  |  {f.rule}  |  {f.source}"), wrapmode="CHAR")

            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(pdf.epw, 4.8, _safe_text(f.message), wrapmode="CHAR")
            if f.fix_suggestion:
                pdf.set_x(pdf.l_margin)
                pdf.set_text_color(21, 128, 61)
                pdf.multi_cell(pdf.epw, 4.8, _safe_text(f"Recommended Fix: {f.fix_suggestion}"), wrapmode="CHAR")
            pdf.ln(2.5)

    return bytes(pdf.output())


def write_pdf_report(report: ScanReport, output_path: Path) -> Path:
    output_path.write_bytes(render_pdf_bytes(report))
    return output_path
