"""Typer CLI entrypoint for Preflight."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from preflight.ingest import IngestError, ingest_target
from preflight.live_probe import generate_verification_token
from preflight.llm import load_dotenv_defaults
from preflight.models import ScanConfig, ScanReport, Severity
from preflight.pipeline import run_live_only, run_scan
from preflight.repo_map import build_repo_map
from preflight.report import write_report_bundle

app = typer.Typer(
    name="preflight",
    help="Preflight: Code-to-Live Pre-Ship Auditor (Repo Map + Static/LLM Audit + Authorized Live Prober).",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def _init_env() -> None:
    load_dotenv_defaults()


def _print_summary(report: ScanReport, paths: dict[str, Path]) -> None:
    color = {
        "READY": "green",
        "NEEDS_FIXES": "yellow",
        "NOT_READY": "red",
    }.get(report.verdict.value, "white")

    console.print(
        Panel(
            f"[bold {color}]Score: {report.overall_score}/100  |  Verdict: {report.verdict.value}[/bold {color}]\n"
            f"Target: {report.target} ({report.source_type.value})\n"
            f"Files: {report.repo_map.total_files} | Routes: {len(report.repo_map.discovered_routes)} | "
            f"LLM: {report.llm_used} | Time: {report.duration_seconds:.2f}s",
            title="Preflight Pre-Ship Summary",
        )
    )

    table = Table(title="Category Scores")
    table.add_column("Category", style="cyan")
    table.add_column("Score", justify="right")
    table.add_column("Critical", justify="right", style="red")
    table.add_column("High", justify="right", style="yellow")
    table.add_column("Medium", justify="right")
    table.add_column("Low", justify="right")

    for cs in report.category_scores:
        c = cs.finding_counts
        table.add_row(
            cs.category.value,
            f"{cs.score}/100",
            str(c.get("critical", 0)),
            str(c.get("high", 0)),
            str(c.get("medium", 0)),
            str(c.get("low", 0)),
        )
    console.print(table)

    if report.live_probe:
        lp = report.live_probe
        status_style = "green" if lp.verified else "red"
        console.print(
            f"\n[bold]Live Verification ([{status_style}]{'VERIFIED' if lp.verified else 'BLOCKED'}[/{status_style}]):[/bold] {lp.status_note}"
        )

    active = [f for f in report.findings if not f.false_positive]
    top_findings = sorted(
        active,
        key=lambda f: (
            {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}[f.severity],
            f.file,
        ),
    )[:8]
    if top_findings:
        console.print("\n[bold]Top Findings:[/bold]")
        for f in top_findings:
            console.print(f"  - [{f.severity.value.upper()}] {f.title} ({f.file}:{f.line_start})")

    console.print("\n[bold]Generated Reports:[/bold]")
    for k, p in paths.items():
        console.print(f"  - {k}: {p}")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Local folder path, .zip archive, or https://github.com/<owner>/<repo> URL"),
    context: str = typer.Option("", "--context", "-c", help="What this project is meant to do (helps detect intent mismatches)"),
    live_url: str = typer.Option("", "--live-url", help="Optional deployed/staging URL for authorized Code-to-Live verification"),
    verify_token: str = typer.Option("", "--verify-token", help="Ownership verification token if using a custom token"),
    allow_localhost: bool = typer.Option(False, "--allow-localhost", help="Explicitly permit live probing on localhost / 127.0.0.1"),
    llm: str = typer.Option("auto", "--llm", help="LLM provider: auto, gemini, openrouter, openai, ollama, or none"),
    model: str = typer.Option("", "--model", help="Override LLM model ID"),
    no_external_tools: bool = typer.Option(False, "--no-external-tools", help="Skip external binaries (semgrep, gitleaks, bandit, pip-audit)"),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir", "-o", help="Custom output directory (defaults to `<repo-name>-report`)"),
    fail_under: Optional[int] = typer.Option(None, "--fail-under", help="Exit with code 1 if overall score is below this threshold"),
) -> None:
    """Run a full Pre-Ship Audit (Functional Repo Map + Security/Vibe Checks + optional LLM + optional Live Probe)."""
    config = ScanConfig(
        target=target,
        context_text=context,
        live_url=live_url,
        verify_token=verify_token,
        allow_localhost=allow_localhost,
        llm_provider=llm,  # type: ignore[arg-type]
        llm_model=model,
        run_external_tools=not no_external_tools,
    )
    try:
        report = run_scan(config)
    except (IngestError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    paths = write_report_bundle(report, output_dir)
    _print_summary(report, paths)

    if fail_under is not None and report.overall_score < fail_under:
        console.print(f"[red]Gate failed: score {report.overall_score} < {fail_under}[/red]")
        raise typer.Exit(code=1)


@app.command()
def docs(
    target: str = typer.Argument(..., help="Local folder, .zip, or GitHub URL"),
    output: Path = typer.Option(Path("ARCHITECTURE.md"), "--output", "-o", help="Output markdown file path"),
) -> None:
    """Generate a functional architecture map grouping similar-working files and discovered routes."""
    try:
        with ingest_target(target) as ws:
            repo_map = build_repo_map(ws.root, ws.files, ws.all_relative_paths, skipped_files=ws.skipped_files)
    except IngestError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(repo_map.architecture_overview, encoding="utf-8")
    console.print(f"[green]Generated functional architecture doc:[/green] {output}")


@app.command("verify-token")
def verify_token_cmd(
    url: str = typer.Argument(..., help="Target deployed/staging URL (e.g. https://staging.myapp.com)"),
) -> None:
    """Generate an ownership verification token before running authorized live probes."""
    try:
        host, token = generate_verification_token(url)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        Panel(
            f"[bold]Host:[/bold] {host}\n"
            f"[bold]Token:[/bold] {token}\n\n"
            f"Prove ownership using EITHER method before running `--live-url`:\n"
            f"  1. DNS TXT record at `_preflight-verify.{host}` with value `{token}`\n"
            f"  2. Serve `{token}` as plain text at `https://{host}/.well-known/preflight-verify.txt`",
            title="Preflight Domain Ownership Verification",
        )
    )


@app.command()
def live(
    url: str = typer.Argument(..., help="Authorized staging/deployed URL to verify"),
    verify_token: str = typer.Option("", "--verify-token", help="Custom expected verification token"),
    allow_localhost: bool = typer.Option(False, "--allow-localhost", help="Allow probing localhost / 127.0.0.1"),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir", "-o", help="Custom output directory (defaults to `<host>-report`)"),
) -> None:
    """Run safe, authorized, read-only live security checks against a verified URL."""
    try:
        report = run_live_only(url, verify_token=verify_token, allow_localhost=allow_localhost)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    paths = write_report_bundle(report, output_dir)
    _print_summary(report, paths)
    if report.live_probe and not report.live_probe.verified:
        raise typer.Exit(code=2)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host for the FastAPI server"),
    port: int = typer.Option(8000, "--port", help="Bind port for the FastAPI server"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload for local development"),
) -> None:
    """Start the Phase 2 FastAPI backend server."""
    import uvicorn

    console.print(f"[green]Starting Preflight API on http://{host}:{port}[/green]")
    uvicorn.run(
        "preflight.api:app",
        host=host,
        port=port,
        reload=reload,
        proxy_headers=True,
        forwarded_allow_ips="*",
    )


@app.command()
def benchmark(
    llm: str = typer.Option("none", "--llm", help="LLM provider to include in benchmark (default: none)"),
) -> None:
    """Run the 10-repo labeled Precision / Recall / F1 benchmark suite."""
    from preflight.benchmark import run_benchmark

    summary = run_benchmark(llm_provider=llm)
    console.print(
        Panel(
            f"[bold]Repos:[/bold] {summary.total_repos}  |  "
            f"[bold green]Precision:[/bold green] {summary.precision:.2%}  |  "
            f"[bold cyan]Recall:[/bold cyan] {summary.recall:.2%}  |  "
            f"[bold]F1:[/bold] {summary.f1:.2%}  |  "
            f"[bold]Verdict Accuracy:[/bold] {summary.verdict_accuracy:.2%}",
            title="Preflight Benchmark Results",
        )
    )
    table = Table(title="Per-Repo Evaluation")
    table.add_column("Repo", style="cyan")
    table.add_column("Expected")
    table.add_column("Actual")
    table.add_column("Score", justify="right")
    table.add_column("TP", justify="right", style="green")
    table.add_column("FP", justify="right", style="red")
    table.add_column("FN", justify="right", style="yellow")
    for c in summary.cases:
        table.add_row(
            c.name,
            c.expected_verdict,
            c.actual_verdict,
            str(c.actual_score),
            str(len(c.true_positives)),
            str(len(c.false_positives)),
            str(len(c.false_negatives)),
        )
    console.print(table)


@app.command()
def diff(
    previous_report: Path = typer.Argument(..., help="Path to earlier report.json"),
    current_report: Path = typer.Argument(..., help="Path to newer report.json"),
) -> None:
    """Compare two scan reports and output score delta and PR comment markdown."""
    from preflight.diff import compare_scans

    prev = ScanReport.model_validate_json(previous_report.read_text(encoding="utf-8"))
    curr = ScanReport.model_validate_json(current_report.read_text(encoding="utf-8"))
    res = compare_scans(prev, curr)
    console.print(res.pr_comment_markdown)


@app.command("ci-init")
def ci_init(
    output: Path = typer.Option(Path(".github/workflows/preflight.yml"), "--output", "-o"),
    fail_under: int = typer.Option(75, "--fail-under"),
) -> None:
    """Write a ready-to-use GitHub Actions pre-ship audit workflow."""
    from preflight.diff import generate_github_workflow

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(generate_github_workflow(fail_under=fail_under), encoding="utf-8")
    console.print(f"[green]Created GitHub Actions workflow:[/green] {output}")


@app.command()
def worker(
    redis_url: str = typer.Option("redis://127.0.0.1:6379/0", "--redis-url", envvar="PREFLIGHT_REDIS_URL"),
    data_dir: Path = typer.Option(Path(".preflight-data"), "--data-dir", envvar="PREFLIGHT_DATA_DIR"),
) -> None:
    """Start a standalone Redis scan queue worker process."""
    from preflight.observability import redact_sensitive_text
    from preflight.queue import run_worker_loop

    console.print(f"[green]Starting Preflight Redis worker ({redact_sensitive_text(redis_url)})[/green]")
    run_worker_loop(data_dir=data_dir.resolve(), redis_url=redis_url)


@app.command("monitor-run")
def monitor_run(
    data_dir: Path = typer.Option(Path(".preflight-data"), "--data-dir", envvar="PREFLIGHT_DATA_DIR"),
) -> None:
    """Execute all due scheduled monitors and emit drift alerts if thresholds are breached."""
    from preflight.monitors import run_due_monitors

    results = run_due_monitors(data_dir=data_dir.resolve())
    if not results:
        console.print("[dim]No scheduled monitors due right now.[/dim]")
        return
    for mon, job, alert in results:
        console.print(f"[green]{mon.name}[/green] -> {job.overall_score}/100 ({job.verdict})")
        if alert:
            console.print(f"  [yellow]Alert:[/yellow] {alert.message}")


@app.command("approve-upi")
def approve_upi_cmd(
    order_id: str = typer.Argument(..., help="UPI order ID (e.g. upi-abc123def4)"),
    data_dir: Path = typer.Option(Path(".preflight-data"), "--data-dir", envvar="PREFLIGHT_DATA_DIR"),
) -> None:
    """Credit a pending UPI order after verifying incoming bank/PhonePe receipt."""
    from preflight.auth import AuthStore
    from preflight.billing import approve_upi_order

    auth_store = AuthStore(data_dir.resolve() / "jobs.db")
    try:
        res = approve_upi_order(order_id, auth_store)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(
        f"[green]Approved {res['order_id']}[/green]: added +{res['scans_added']} scans"
    )


@app.command("pending-upi")
def pending_upi_cmd(
    data_dir: Path = typer.Option(Path(".preflight-data"), "--data-dir", envvar="PREFLIGHT_DATA_DIR"),
) -> None:
    """List pending and awaiting-verification UPI orders."""
    from preflight.auth import AuthStore

    auth_store = AuthStore(data_dir.resolve() / "jobs.db")
    orders = auth_store.list_upi_orders(("pending_review", "pending"), limit=50)
    if not orders:
        console.print("[dim]No pending UPI orders.[/dim]")
        return
    table = Table(title="Pending UPI Orders")
    table.add_column("Order ID", style="cyan")
    table.add_column("Status")
    table.add_column("Amount (INR)", justify="right")
    table.add_column("Scans", justify="right")
    table.add_column("UTR")
    table.add_column("User")
    for o in orders:
        who = o.get("github_login") or o.get("user_email") or o["user_id"]
        table.add_row(
            o["order_id"],
            o["status"],
            str(o["amount_inr"]),
            str(o["scans_added"]),
            o.get("utr") or "-",
            str(who),
        )
    console.print(table)


@app.command("reject-upi")
def reject_upi_cmd(
    order_id: str = typer.Argument(..., help="UPI order ID (e.g. upi-abc123def4)"),
    reason: str = typer.Option("Payment could not be matched in bank statement.", "--reason"),
    data_dir: Path = typer.Option(Path(".preflight-data"), "--data-dir", envvar="PREFLIGHT_DATA_DIR"),
) -> None:
    """Reject a pending UPI order when UTR or amount does not match bank credit."""
    from preflight.auth import AuthStore
    from preflight.billing import reject_upi_order

    auth_store = AuthStore(data_dir.resolve() / "jobs.db")
    try:
        res = reject_upi_order(order_id, reason, auth_store)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"[yellow]Rejected {res['order_id']}[/yellow]: {res['reject_reason']}")


@app.command("purge-reports")
def purge_reports_cmd(
    retention_days: Optional[int] = typer.Option(None, "--retention-days", envvar="PREFLIGHT_REPORT_RETENTION_DAYS"),
    data_dir: Path = typer.Option(Path(".preflight-data"), "--data-dir", envvar="PREFLIGHT_DATA_DIR"),
) -> None:
    """Delete expired scan reports, orphaned upload temp dirs, and expired sessions."""
    from preflight.retention import purge_expired_reports

    res = purge_expired_reports(data_dir=data_dir.resolve(), retention_days=retention_days)
    console.print(
        f"[green]Retention complete[/green] (retention={res.retention_days}d): "
        f"jobs={res.jobs_deleted}, report_dirs={res.report_dirs_deleted}, "
        f"orphan_uploads={res.orphan_uploads_deleted}, expired_sessions={res.expired_sessions_deleted}"
    )


if __name__ == "__main__":
    app()
