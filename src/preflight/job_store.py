"""SQLite / PostgreSQL-backed job store for asynchronous scan orchestration."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from preflight.db import DatabaseConnection, open_db

JobStatus = Literal["queued", "running", "done", "failed"]


class ScanJob(BaseModel):
    job_id: str
    user_id: str = ""
    repo_name: str
    target: str
    source_type: str
    status: JobStatus = "queued"
    overall_score: int | None = None
    verdict: str | None = None
    report_dir: str = ""
    error: str = ""
    created_at: str
    completed_at: str = ""


class JobStore:
    """Thread-safe SQLite / PostgreSQL store for scan jobs."""

    def __init__(self, db_path: Path, database_url: str | None = None) -> None:
        self.db_path = db_path
        self.database_url = database_url
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> DatabaseConnection:
        return open_db(self.db_path, database_url=self.database_url)

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_jobs (
                    job_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL DEFAULT '',
                    repo_name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    overall_score INTEGER,
                    verdict TEXT,
                    report_dir TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            if conn.backend == "sqlite":
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(scan_jobs)").fetchall()}
                if "user_id" not in cols:
                    conn.execute("ALTER TABLE scan_jobs ADD COLUMN user_id TEXT NOT NULL DEFAULT ''")
            conn.commit()

    def create_job(
        self,
        job_id: str,
        repo_name: str,
        target: str,
        source_type: str,
        report_dir: str,
        user_id: str = "",
    ) -> ScanJob:
        job = ScanJob(
            job_id=job_id,
            user_id=user_id,
            repo_name=repo_name,
            target=target,
            source_type=source_type,
            status="queued",
            report_dir=report_dir,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_jobs (
                    job_id, user_id, repo_name, target, source_type, status,
                    overall_score, verdict, report_dir, error, created_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.job_id,
                    job.user_id,
                    job.repo_name,
                    job.target,
                    job.source_type,
                    job.status,
                    job.overall_score,
                    job.verdict,
                    job.report_dir,
                    job.error,
                    job.created_at,
                    job.completed_at,
                ),
            )
            conn.commit()
        return job

    def mark_running(self, job_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE scan_jobs SET status = 'running' WHERE job_id = ?", (job_id,))
            conn.commit()

    def mark_done(self, job_id: str, overall_score: int, verdict: str, report_dir: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scan_jobs
                SET status = 'done', overall_score = ?, verdict = ?, report_dir = ?, completed_at = ?
                WHERE job_id = ?
                """,
                (overall_score, verdict, report_dir, now, job_id),
            )
            conn.commit()

    def mark_failed(self, job_id: str, error: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scan_jobs
                SET status = 'failed', error = ?, completed_at = ?
                WHERE job_id = ?
                """,
                (error[:1000], now, job_id),
            )
            conn.commit()

    def get_job(self, job_id: str) -> ScanJob | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)).fetchone()
        return ScanJob(**dict(row)) if row else None

    def list_jobs(self, limit: int = 50, user_id: str | None = None) -> list[ScanJob]:
        with self._lock, self._connect() as conn:
            if user_id:
                rows = conn.execute(
                    "SELECT * FROM scan_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                    (user_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scan_jobs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [ScanJob(**dict(r)) for r in rows]

    def delete_job(self, job_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM scan_jobs WHERE job_id = ?", (job_id,))
            conn.commit()
        return cur.rowcount > 0
