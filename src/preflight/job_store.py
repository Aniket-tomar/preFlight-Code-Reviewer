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
    duration_seconds: float = 0.0
    tokens_used: int = 0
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
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            if conn.backend == "sqlite":
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(scan_jobs)").fetchall()}
                if "user_id" not in cols:
                    conn.execute("ALTER TABLE scan_jobs ADD COLUMN user_id TEXT NOT NULL DEFAULT ''")
                if "duration_seconds" not in cols:
                    conn.execute("ALTER TABLE scan_jobs ADD COLUMN duration_seconds REAL NOT NULL DEFAULT 0.0")
                if "tokens_used" not in cols:
                    conn.execute("ALTER TABLE scan_jobs ADD COLUMN tokens_used INTEGER NOT NULL DEFAULT 0")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS report_artifacts (
                        job_id TEXT NOT NULL,
                        filename TEXT NOT NULL,
                        content BLOB NOT NULL,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (job_id, filename)
                    )
                    """
                )
            else:
                conn.execute("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS user_id TEXT NOT NULL DEFAULT ''")
                conn.execute("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS duration_seconds DOUBLE PRECISION NOT NULL DEFAULT 0.0")
                conn.execute("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS tokens_used INTEGER NOT NULL DEFAULT 0")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS report_artifacts (
                        job_id TEXT NOT NULL,
                        filename TEXT NOT NULL,
                        content BYTEA NOT NULL,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (job_id, filename)
                    )
                    """
                )
            conn.commit()

    def ping(self) -> bool:
        try:
            with self._lock, self._connect() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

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
                    overall_score, verdict, report_dir, error, duration_seconds, tokens_used, created_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    job.duration_seconds,
                    job.tokens_used,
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

    def mark_done(
        self,
        job_id: str,
        overall_score: int,
        verdict: str,
        report_dir: str,
        duration_seconds: float = 0.0,
        tokens_used: int = 0,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scan_jobs
                SET status = 'done', overall_score = ?, verdict = ?, report_dir = ?,
                    duration_seconds = ?, tokens_used = ?, completed_at = ?
                WHERE job_id = ?
                """,
                (overall_score, verdict, report_dir, float(duration_seconds), int(tokens_used), now, job_id),
            )
            conn.commit()

    def mark_failed(self, job_id: str, error: str, duration_seconds: float = 0.0) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scan_jobs
                SET status = 'failed', error = ?, duration_seconds = ?, completed_at = ?
                WHERE job_id = ?
                """,
                (error[:1000], float(duration_seconds), now, job_id),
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

    def list_expired_jobs(self, cutoff_iso: str, limit: int = 500) -> list[ScanJob]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM scan_jobs
                WHERE status IN ('done', 'failed') AND created_at < ?
                ORDER BY created_at ASC LIMIT ?
                """,
                (cutoff_iso, limit),
            ).fetchall()
        return [ScanJob(**dict(r)) for r in rows]

    def get_metrics_summary(self) -> dict[str, float | int]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_jobs,
                    SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END) AS done_jobs,
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_jobs,
                    SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running_jobs,
                    SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END) AS queued_jobs,
                    COALESCE(AVG(CASE WHEN status = 'done' AND duration_seconds > 0 THEN duration_seconds END), 0.0) AS avg_duration_seconds,
                    COALESCE(SUM(tokens_used), 0) AS tokens_used_total
                FROM scan_jobs
                """
            ).fetchone()
        if not row:
            return {
                "total_jobs": 0,
                "done_jobs": 0,
                "failed_jobs": 0,
                "running_jobs": 0,
                "queued_jobs": 0,
                "avg_duration_seconds": 0.0,
                "tokens_used_total": 0,
            }
        return {
            "total_jobs": int(row["total_jobs"] or 0),
            "done_jobs": int(row["done_jobs"] or 0),
            "failed_jobs": int(row["failed_jobs"] or 0),
            "running_jobs": int(row["running_jobs"] or 0),
            "queued_jobs": int(row["queued_jobs"] or 0),
            "avg_duration_seconds": round(float(row["avg_duration_seconds"] or 0.0), 3),
            "tokens_used_total": int(row["tokens_used_total"] or 0),
        }

    def delete_job(self, job_id: str) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM report_artifacts WHERE job_id = ?", (job_id,))
            cur = conn.execute("DELETE FROM scan_jobs WHERE job_id = ?", (job_id,))
            conn.commit()
        return cur.rowcount > 0

    def save_artifact(self, job_id: str, filename: str, content: bytes) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM report_artifacts WHERE job_id = ? AND filename = ?",
                (job_id, filename),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE report_artifacts SET content = ?, updated_at = ? WHERE job_id = ? AND filename = ?",
                    (content, now, job_id, filename),
                )
            else:
                conn.execute(
                    "INSERT INTO report_artifacts (job_id, filename, content, updated_at) VALUES (?, ?, ?, ?)",
                    (job_id, filename, content, now),
                )
            conn.commit()

    def save_artifacts_from_dir(self, job_id: str, report_dir: Path) -> None:
        if not report_dir.is_dir():
            return
        allowed = {"report.json", "REPORT.md", "ARCHITECTURE.md", "report.html", "REPORT.pdf", "context_index.json", "qa_cache.json"}
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            for item in report_dir.iterdir():
                if not item.is_file() or item.name not in allowed:
                    continue
                data = item.read_bytes()
                existing = conn.execute(
                    "SELECT 1 FROM report_artifacts WHERE job_id = ? AND filename = ?",
                    (job_id, item.name),
                ).fetchone()
                if existing:
                    conn.execute(
                        "UPDATE report_artifacts SET content = ?, updated_at = ? WHERE job_id = ? AND filename = ?",
                        (data, now, job_id, item.name),
                    )
                else:
                    conn.execute(
                        "INSERT INTO report_artifacts (job_id, filename, content, updated_at) VALUES (?, ?, ?, ?)",
                        (job_id, item.name, data, now),
                    )
            conn.commit()

    def get_artifact(self, job_id: str, filename: str) -> bytes | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT content FROM report_artifacts WHERE job_id = ? AND filename = ?",
                (job_id, filename),
            ).fetchone()
        if not row:
            return None
        val = row["content"]
        return bytes(val) if isinstance(val, (bytes, bytearray, memoryview)) else None
