"""Dual SQLite / PostgreSQL connection wrapper (`DATABASE_URL` when set, SQLite WAL otherwise)."""

from __future__ import annotations

import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

logger = logging.getLogger("preflight.db")


def resolve_database_url(database_url: str | None = None) -> str:
    url = (database_url if database_url is not None else os.environ.get("DATABASE_URL", "")).strip()
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


def is_postgres_url(url: str) -> bool:
    return url.startswith(("postgres://", "postgresql://"))


def translate_qmark_to_pyformat(sql: str) -> str:
    """Convert SQLite `?` placeholders to `%s` outside single-quoted string literals."""
    out: list[str] = []
    in_single = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < len(sql) and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class DatabaseConnection:
    """Thin context-managed wrapper exposing uniform SQLite/Postgres execute/commit semantics."""

    def __init__(self, raw: Any, backend: str) -> None:
        self._raw = raw
        self.backend = backend

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> Any:
        if self.backend == "postgres":
            pg_sql = translate_qmark_to_pyformat(sql)
            return self._raw.execute(pg_sql, tuple(params))
        return self._raw.execute(sql, params)

    def commit(self) -> None:
        self._raw.commit()

    def close(self) -> None:
        self._raw.close()

    def __enter__(self) -> DatabaseConnection:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if exc_type is not None:
                try:
                    self._raw.rollback()
                except Exception as rollback_exc:
                    logger.debug("Database rollback during exception cleanup failed: %s", rollback_exc)
        finally:
            self.close()


def open_db(db_path: Path, database_url: str | None = None) -> DatabaseConnection:
    """Open either PostgreSQL (`DATABASE_URL`) or SQLite WAL at `db_path`."""
    resolved = resolve_database_url(database_url)
    if is_postgres_url(resolved):
        import psycopg
        from psycopg.rows import dict_row

        dsn = resolved
        if "connect_timeout=" not in dsn:
            dsn = f"{dsn}{'&' if '?' in dsn else '?'}connect_timeout=5"
        conn = psycopg.connect(dsn, row_factory=dict_row)
        return DatabaseConnection(conn, backend="postgres")

    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return DatabaseConnection(conn, backend="sqlite")
