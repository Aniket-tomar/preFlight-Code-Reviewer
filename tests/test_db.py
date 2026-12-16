"""Tests for dual SQLite / PostgreSQL database adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from preflight.db import is_postgres_url, open_db, resolve_database_url, translate_qmark_to_pyformat
from preflight.job_store import JobStore


def test_postgres_url_and_placeholder_translation(monkeypatch: Any) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@db.example.com:5432/preflight")
    resolved = resolve_database_url()
    assert resolved == "postgresql://user:pass@db.example.com:5432/preflight"
    assert is_postgres_url(resolved)

    sql = "SELECT * FROM scan_jobs WHERE user_id = ? AND status = '?' AND job_id = ?"
    translated = translate_qmark_to_pyformat(sql)
    assert translated == "SELECT * FROM scan_jobs WHERE user_id = %s AND status = '?' AND job_id = %s"


def test_open_db_postgres_path_with_mock_psycopg(tmp_path: Path, monkeypatch: Any) -> None:
    executed: list[tuple[str, tuple[Any, ...]]] = []

    class _FakeCursor:
        def fetchall(self) -> list[dict[str, Any]]:
            return []

        def fetchone(self) -> dict[str, Any] | None:
            return None

    class _FakePgConn:
        rowcount = 0

        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeCursor:
            executed.append((sql, params))
            return _FakeCursor()

        def commit(self) -> None:
            pass

        def rollback(self) -> None:
            pass

        def close(self) -> None:
            pass

    monkeypatch.setattr("psycopg.connect", lambda dsn, row_factory=None: _FakePgConn())
    conn = open_db(tmp_path / "jobs.db", database_url="postgresql://u:p@host/db")
    assert conn.backend == "postgres"
    conn.close()

    store = JobStore(tmp_path / "jobs.db", database_url="postgresql://u:p@host/db")
    store.create_job("job-pg1", "demo", "https://github.com/octocat/demo", "github", "/tmp/rep")
    assert any("CREATE TABLE IF NOT EXISTS scan_jobs" in sql for sql, _ in executed)
    assert any("INSERT INTO scan_jobs" in sql and "%s" in sql for sql, _ in executed)
