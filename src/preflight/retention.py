"""Data retention & cleanup job for expired scan reports, orphaned uploads, and expired sessions."""

from __future__ import annotations

import os
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import BaseModel

from preflight.auth import AuthStore
from preflight.job_store import JobStore
from preflight.observability import get_logger

logger = get_logger("preflight.retention")

DEFAULT_RETENTION_DAYS = 30
DEFAULT_ORPHAN_UPLOAD_MINUTES = 60


class RetentionResult(BaseModel):
    retention_days: int
    jobs_deleted: int = 0
    report_dirs_deleted: int = 0
    orphan_uploads_deleted: int = 0
    expired_sessions_deleted: int = 0


def configured_retention_days() -> int:
    raw = os.environ.get("PREFLIGHT_REPORT_RETENTION_DAYS", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    return DEFAULT_RETENTION_DAYS


def safe_rmtree_within(target: Path, allowed_root: Path) -> bool:
    """Delete `target` only if it resolves strictly inside `allowed_root`."""
    try:
        t_res = target.resolve()
        r_res = allowed_root.resolve()
    except OSError:
        return False
    if t_res == r_res or r_res not in t_res.parents or not t_res.exists():
        return False
    shutil.rmtree(t_res, ignore_errors=True)
    return True


def purge_expired_reports(
    data_dir: Path,
    retention_days: int | None = None,
    now: datetime | None = None,
    orphan_upload_minutes: int = DEFAULT_ORPHAN_UPLOAD_MINUTES,
) -> RetentionResult:
    """Delete old scan reports, expired job records, leftover upload temp dirs, and expired sessions."""
    days = configured_retention_days() if retention_days is None else max(0, int(retention_days))
    resolved_data = data_dir.resolve()
    reports_root = resolved_data / "reports"
    uploads_root = resolved_data / "uploads"
    db_path = resolved_data / "jobs.db"

    current = now or datetime.now(timezone.utc)
    result = RetentionResult(retention_days=days)

    store = JobStore(db_path)
    auth_store = AuthStore(db_path)

    # 1. Purge expired sessions
    result.expired_sessions_deleted = auth_store.purge_expired_sessions(now_iso=current.isoformat())

    # 2. Purge stale leftover uploads (e.g., if a worker crashed mid-scan)
    if uploads_root.is_dir():
        upload_cutoff_ts = current.timestamp() - max(1, orphan_upload_minutes) * 60
        for child in list(uploads_root.iterdir()):
            try:
                if child.stat().st_mtime < upload_cutoff_ts:
                    if child.is_dir():
                        if safe_rmtree_within(child, uploads_root):
                            result.orphan_uploads_deleted += 1
                    elif child.is_file():
                        child.unlink(missing_ok=True)
                        result.orphan_uploads_deleted += 1
            except OSError:
                continue

    if days <= 0:
        return result

    cutoff_dt = current - timedelta(days=days)
    cutoff_iso = cutoff_dt.isoformat()
    cutoff_ts = cutoff_dt.timestamp()

    # 3. Delete expired scan jobs and their report directories
    expired_jobs = store.list_expired_jobs(cutoff_iso)
    referenced_dirs: set[Path] = set()
    for job in store.list_jobs(limit=2000):
        if job.report_dir:
            try:
                referenced_dirs.add(Path(job.report_dir).resolve())
            except OSError:
                pass

    for job in expired_jobs:
        if job.report_dir:
            rdir = Path(job.report_dir)
            if safe_rmtree_within(rdir, reports_root):
                result.report_dirs_deleted += 1
        if store.delete_job(job.job_id):
            result.jobs_deleted += 1

    # 4. Sweep unreferenced report directories older than cutoff_dt
    if reports_root.is_dir():
        for child in list(reports_root.iterdir()):
            if not child.is_dir():
                continue
            try:
                res_child = child.resolve()
                if res_child in referenced_dirs:
                    # Only skip if its job wasn't just deleted
                    if any(j.report_dir and Path(j.report_dir).resolve() == res_child for j in expired_jobs):
                        continue
                    continue
                if child.stat().st_mtime < cutoff_ts:
                    if safe_rmtree_within(child, reports_root):
                        result.report_dirs_deleted += 1
            except OSError:
                continue

    logger.info(
        "Retention sweep complete",
        extra={
            "status": "ok",
            "duration_ms": round((time.time() - current.timestamp()) * 1000, 2) if now is None else 0.0,
        },
    )
    return result
