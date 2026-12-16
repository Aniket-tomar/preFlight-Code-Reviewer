"""Phase 4 scheduled repository & live-URL monitors with score-drift alerts."""

from __future__ import annotations

import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from preflight.db import DatabaseConnection, open_db

from preflight.diff import compare_scans
from preflight.job_store import JobStore, ScanJob
from preflight.models import ScanConfig, ScanReport
from preflight.pipeline import run_live_only, run_scan
from preflight.report import extract_repo_name, write_report_bundle


class MonitorRule(BaseModel):
    monitor_id: str
    user_id: str = ""
    name: str
    target: str
    live_url: str = ""
    verify_token: str = ""
    interval_minutes: int = 1440
    alert_threshold: int = 75
    webhook_url: str = ""
    enabled: bool = True
    last_run_at: str = ""
    next_run_at: str = ""
    last_job_id: str = ""
    last_score: int | None = None
    last_verdict: str = ""
    created_at: str


class MonitorAlert(BaseModel):
    alert_id: str
    monitor_id: str
    monitor_name: str
    job_id: str
    previous_score: int | None = None
    current_score: int
    score_delta: int | None = None
    verdict: str
    message: str
    delivered: bool = False
    created_at: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _validate_webhook_url(url: str) -> str:
    clean = url.strip()
    if not clean:
        return ""
    parsed = urlparse(clean)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Webhook URL must be a valid http:// or https:// URL.")
    return clean


class MonitorStore:
    """Thread-safe SQLite / PostgreSQL store for recurring audit monitors and drift alerts."""

    def __init__(self, db_path: Path, database_url: str | None = None) -> None:
        self.db_path = db_path
        self.database_url = database_url
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_tables()

    def _connect(self) -> DatabaseConnection:
        return open_db(self.db_path, database_url=self.database_url)

    def _init_tables(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitors (
                    monitor_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    live_url TEXT NOT NULL DEFAULT '',
                    verify_token TEXT NOT NULL DEFAULT '',
                    interval_minutes INTEGER NOT NULL DEFAULT 1440,
                    alert_threshold INTEGER NOT NULL DEFAULT 75,
                    webhook_url TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_run_at TEXT NOT NULL DEFAULT '',
                    next_run_at TEXT NOT NULL DEFAULT '',
                    last_job_id TEXT NOT NULL DEFAULT '',
                    last_score INTEGER,
                    last_verdict TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_alerts (
                    alert_id TEXT PRIMARY KEY,
                    monitor_id TEXT NOT NULL,
                    monitor_name TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    previous_score INTEGER,
                    current_score INTEGER NOT NULL,
                    score_delta INTEGER,
                    verdict TEXT NOT NULL,
                    message TEXT NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_monitor(self, row: Any) -> MonitorRule:
        data = dict(row)
        data["enabled"] = bool(data["enabled"])
        return MonitorRule(**data)

    def _row_to_alert(self, row: Any) -> MonitorAlert:
        data = dict(row)
        data["delivered"] = bool(data["delivered"])
        return MonitorAlert(**data)

    def create_monitor(
        self,
        target: str,
        name: str = "",
        live_url: str = "",
        verify_token: str = "",
        interval_minutes: int = 1440,
        alert_threshold: int = 75,
        webhook_url: str = "",
        user_id: str = "",
    ) -> MonitorRule:
        clean_target = target.strip()
        if not clean_target:
            raise ValueError("Monitor target is required.")
        interval = max(5, min(int(interval_minutes), 43_200))
        threshold = max(0, min(int(alert_threshold), 100))
        clean_hook = _validate_webhook_url(webhook_url)
        now = _utc_now()
        next_run = (now + timedelta(minutes=interval)).isoformat()

        rule = MonitorRule(
            monitor_id=f"mon-{uuid.uuid4().hex[:10]}",
            user_id=user_id,
            name=name.strip() or extract_repo_name(clean_target),
            target=clean_target,
            live_url=live_url.strip(),
            verify_token=verify_token.strip(),
            interval_minutes=interval,
            alert_threshold=threshold,
            webhook_url=clean_hook,
            enabled=True,
            next_run_at=next_run,
            created_at=now.isoformat(),
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO monitors (
                    monitor_id, user_id, name, target, live_url, verify_token,
                    interval_minutes, alert_threshold, webhook_url, enabled,
                    last_run_at, next_run_at, last_job_id, last_score, last_verdict, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.monitor_id,
                    rule.user_id,
                    rule.name,
                    rule.target,
                    rule.live_url,
                    rule.verify_token,
                    rule.interval_minutes,
                    rule.alert_threshold,
                    rule.webhook_url,
                    1,
                    rule.last_run_at,
                    rule.next_run_at,
                    rule.last_job_id,
                    rule.last_score,
                    rule.last_verdict,
                    rule.created_at,
                ),
            )
            conn.commit()
        return rule

    def list_monitors(self, user_id: str | None = None, limit: int = 50) -> list[MonitorRule]:
        with self._lock, self._connect() as conn:
            if user_id:
                rows = conn.execute(
                    "SELECT * FROM monitors WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                    (user_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM monitors ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_monitor(r) for r in rows]

    def get_monitor(self, monitor_id: str) -> MonitorRule | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM monitors WHERE monitor_id = ?", (monitor_id,)).fetchone()
        return self._row_to_monitor(row) if row else None

    def set_enabled(self, monitor_id: str, enabled: bool) -> MonitorRule | None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE monitors SET enabled = ? WHERE monitor_id = ?", (1 if enabled else 0, monitor_id))
            conn.commit()
            row = conn.execute("SELECT * FROM monitors WHERE monitor_id = ?", (monitor_id,)).fetchone()
        return self._row_to_monitor(row) if row else None

    def delete_monitor(self, monitor_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM monitors WHERE monitor_id = ?", (monitor_id,))
            conn.execute("DELETE FROM monitor_alerts WHERE monitor_id = ?", (monitor_id,))
            conn.commit()
        return cur.rowcount > 0

    def list_due_monitors(self, now: datetime | None = None) -> list[MonitorRule]:
        cutoff = (now or _utc_now()).isoformat()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM monitors WHERE enabled = 1 AND (next_run_at = '' OR next_run_at <= ?)",
                (cutoff,),
            ).fetchall()
        return [self._row_to_monitor(r) for r in rows]

    def record_run(
        self,
        monitor_id: str,
        job_id: str,
        score: int,
        verdict: str,
        interval_minutes: int,
    ) -> MonitorRule | None:
        now = _utc_now()
        next_run = (now + timedelta(minutes=interval_minutes)).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE monitors
                SET last_run_at = ?, next_run_at = ?, last_job_id = ?, last_score = ?, last_verdict = ?
                WHERE monitor_id = ?
                """,
                (now.isoformat(), next_run, job_id, score, verdict, monitor_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM monitors WHERE monitor_id = ?", (monitor_id,)).fetchone()
        return self._row_to_monitor(row) if row else None

    def create_alert(self, alert: MonitorAlert) -> MonitorAlert:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO monitor_alerts (
                    alert_id, monitor_id, monitor_name, job_id, previous_score,
                    current_score, score_delta, verdict, message, delivered, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.monitor_id,
                    alert.monitor_name,
                    alert.job_id,
                    alert.previous_score,
                    alert.current_score,
                    alert.score_delta,
                    alert.verdict,
                    alert.message,
                    1 if alert.delivered else 0,
                    alert.created_at,
                ),
            )
            conn.commit()
        return alert

    def list_alerts(self, limit: int = 30) -> list[MonitorAlert]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM monitor_alerts ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]


def _deliver_webhook_alert(
    webhook_url: str,
    alert: MonitorAlert,
    http_client: httpx.Client | None = None,
) -> bool:
    if not webhook_url:
        return False
    owns = http_client is None
    client = http_client or httpx.Client(timeout=8.0)
    try:
        resp = client.post(
            webhook_url,
            json={
                "text": f"[Preflight Alert] {alert.monitor_name}: {alert.message}",
                "alert": alert.model_dump(mode="json"),
            },
        )
        resp.raise_for_status()
        return True
    except httpx.HTTPError:
        return False
    finally:
        if owns:
            client.close()


def execute_monitor(
    monitor: MonitorRule,
    store: JobStore,
    monitor_store: MonitorStore,
    reports_root: Path,
    github_token: str = "",
    http_client: httpx.Client | None = None,
) -> tuple[MonitorRule, ScanJob, MonitorAlert | None]:
    """Execute one scheduled monitor audit, detect score drift, and emit/deliver an alert if triggered."""
    job_id = f"job-{uuid.uuid4().hex[:10]}"
    repo_name = extract_repo_name(monitor.target)
    report_dir = reports_root / f"{repo_name}-mon-{job_id.replace('job-', '')[:6]}-report"
    live_only = monitor.target.startswith(("http://", "https://")) and "github.com" not in monitor.target.lower()
    source_type = "live_only" if live_only else "monitor"

    job = store.create_job(
        job_id=job_id,
        repo_name=repo_name,
        target=monitor.target,
        source_type=source_type,
        report_dir=str(report_dir),
        user_id=monitor.user_id,
    )
    store.mark_running(job_id)

    prev_report: ScanReport | None = None
    if monitor.last_job_id:
        prev_job = store.get_job(monitor.last_job_id)
        if prev_job and prev_job.status == "done" and prev_job.report_dir:
            prev_json = Path(prev_job.report_dir) / "report.json"
            if prev_json.is_file():
                try:
                    prev_report = ScanReport.model_validate_json(prev_json.read_text(encoding="utf-8"))
                except Exception:
                    prev_report = None

    try:
        if live_only:
            report = run_live_only(
                monitor.target,
                verify_token=monitor.verify_token,
                allow_localhost=False,
            )
        else:
            report = run_scan(
                ScanConfig(
                    target=monitor.target,
                    live_url=monitor.live_url,
                    verify_token=monitor.verify_token,
                    github_token=(github_token or os.environ.get("GITHUB_TOKEN", "")).strip(),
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

    updated_monitor = (
        monitor_store.record_run(
            monitor.monitor_id,
            job_id=job_id,
            score=report.overall_score,
            verdict=report.verdict.value,
            interval_minutes=monitor.interval_minutes,
        )
        or monitor
    )
    finished_job = store.get_job(job_id) or job

    score_delta: int | None = None
    if prev_report is not None:
        score_delta = compare_scans(prev_report, report).score_delta
    elif monitor.last_score is not None:
        score_delta = report.overall_score - monitor.last_score

    reasons: list[str] = []
    if report.overall_score < monitor.alert_threshold:
        reasons.append(f"Score {report.overall_score}/100 is below threshold ({monitor.alert_threshold})")
    if score_delta is not None and score_delta <= -5:
        reasons.append(f"Score regressed by {score_delta} points")
    if report.verdict.value == "NOT_READY" and monitor.last_verdict != "NOT_READY":
        reasons.append("Verdict dropped to NOT_READY")

    alert: MonitorAlert | None = None
    if reasons:
        draft = MonitorAlert(
            alert_id=f"alt-{uuid.uuid4().hex[:10]}",
            monitor_id=monitor.monitor_id,
            monitor_name=monitor.name,
            job_id=job_id,
            previous_score=monitor.last_score,
            current_score=report.overall_score,
            score_delta=score_delta,
            verdict=report.verdict.value,
            message="; ".join(reasons),
            created_at=_utc_now().isoformat(),
        )
        draft.delivered = _deliver_webhook_alert(monitor.webhook_url, draft, http_client=http_client)
        alert = monitor_store.create_alert(draft)

    return updated_monitor, finished_job, alert


def run_due_monitors(
    data_dir: Path,
    now: datetime | None = None,
) -> list[tuple[MonitorRule, ScanJob, MonitorAlert | None]]:
    """Run all enabled monitors whose next_run_at timestamp is due."""
    resolved = data_dir.resolve()
    store = JobStore(resolved / "jobs.db")
    monitor_store = MonitorStore(resolved / "jobs.db")
    reports_root = resolved / "reports"
    reports_root.mkdir(parents=True, exist_ok=True)

    results: list[tuple[MonitorRule, ScanJob, MonitorAlert | None]] = []
    for mon in monitor_store.list_due_monitors(now=now):
        results.append(execute_monitor(mon, store, monitor_store, reports_root))
    return results
