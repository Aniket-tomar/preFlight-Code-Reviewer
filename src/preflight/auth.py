"""SaaS auth layer: local password accounts, GitHub OAuth, encrypted token storage, and plan quotas."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel

PlanName = Literal["free", "pro"]

PLAN_LIMITS: dict[PlanName, dict[str, int]] = {
    "free": {"scans_per_month": 10, "max_files": 150},
    "pro": {"scans_per_month": 200, "max_files": 500},
}


class UserAccount(BaseModel):
    user_id: str
    email: str = ""
    github_login: str = ""
    plan: PlanName = "free"
    has_github_token: bool = False
    created_at: str


class UsageInfo(BaseModel):
    month: str
    scans_used: int
    scans_limit: int
    max_files: int
    plan: PlanName


def _get_fernet(data_dir: Path) -> Fernet:
    env_key = os.environ.get("PREFLIGHT_ENCRYPTION_KEY", "").strip()
    if env_key:
        digest = hashlib.sha256(env_key.encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))
    key_file = data_dir / "fernet.key"
    if key_file.is_file():
        return Fernet(key_file.read_bytes().strip())
    key = Fernet.generate_key()
    key_file.write_bytes(key)
    return Fernet(key)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected_hex = stored.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def current_month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


class AuthStore:
    """SQLite store for users, encrypted GitHub tokens, sessions, and monthly usage."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fernet = _get_fernet(self.db_path.parent)
        self._lock = threading.Lock()
        self._init_tables()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT UNIQUE,
                    password_hash TEXT NOT NULL DEFAULT '',
                    github_login TEXT NOT NULL DEFAULT '',
                    github_token_enc TEXT NOT NULL DEFAULT '',
                    plan TEXT NOT NULL DEFAULT 'free',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS usage (
                    user_id TEXT NOT NULL,
                    month TEXT NOT NULL,
                    scans_used INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, month)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS billing_events (
                    event_id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_user(self, row: sqlite3.Row) -> UserAccount:
        return UserAccount(
            user_id=row["user_id"],
            email=row["email"] or "",
            github_login=row["github_login"] or "",
            plan=row["plan"],
            has_github_token=bool(row["github_token_enc"]),
            created_at=row["created_at"],
        )

    def register_email_user(self, email: str, password: str, plan: PlanName = "free") -> UserAccount:
        norm = email.strip().lower()
        if not norm or "@" not in norm:
            raise ValueError("Valid email address is required.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters.")
        user_id = f"usr-{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        pw_hash = hash_password(password)
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT user_id FROM users WHERE email = ?", (norm,)).fetchone()
            if existing:
                raise ValueError("An account with that email already exists.")
            conn.execute(
                """
                INSERT INTO users (user_id, email, password_hash, github_login, github_token_enc, plan, created_at)
                VALUES (?, ?, ?, '', '', ?, ?)
                """,
                (user_id, norm, pw_hash, plan, now),
            )
            conn.commit()
        return UserAccount(user_id=user_id, email=norm, plan=plan, created_at=now)

    def authenticate_email(self, email: str, password: str) -> UserAccount | None:
        norm = email.strip().lower()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return None
        return self._row_to_user(row)

    def upsert_github_user(self, github_login: str, github_token: str, email: str = "") -> UserAccount:
        enc_token = self._fernet.encrypt(github_token.encode("utf-8")).decode("utf-8") if github_token else ""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE github_login = ?", (github_login,)).fetchone()
            if row:
                conn.execute(
                    "UPDATE users SET github_token_enc = ?, email = COALESCE(NULLIF(?, ''), email) WHERE user_id = ?",
                    (enc_token, email.lower().strip(), row["user_id"]),
                )
                conn.commit()
                updated = conn.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
                return self._row_to_user(updated)

            user_id = f"usr-{uuid.uuid4().hex[:10]}"
            norm_email = email.lower().strip() or f"{github_login.lower()}@users.noreply.github.com"
            conn.execute(
                """
                INSERT INTO users (user_id, email, password_hash, github_login, github_token_enc, plan, created_at)
                VALUES (?, ?, '', ?, ?, 'free', ?)
                """,
                (user_id, norm_email, github_login, enc_token, now),
            )
            conn.commit()
            created = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            return self._row_to_user(created)

    def get_github_token(self, user_id: str) -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT github_token_enc FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if not row or not row["github_token_enc"]:
            return ""
        try:
            return self._fernet.decrypt(row["github_token_enc"].encode("utf-8")).decode("utf-8")
        except InvalidToken:
            return ""

    def create_session(self, user_id: str, ttl_days: int = 7) -> str:
        raw_token = secrets.token_urlsafe(32)
        tok_hash = hash_session_token(raw_token)
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(days=ttl_days)).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (tok_hash, user_id, expires, now.isoformat()),
            )
            conn.commit()
        return raw_token

    def get_user_by_session(self, raw_token: str) -> UserAccount | None:
        if not raw_token:
            return None
        tok_hash = hash_session_token(raw_token)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.* FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (tok_hash, now),
            ).fetchone()
        return self._row_to_user(row) if row else None

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        tok_hash = hash_session_token(raw_token)
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
            conn.commit()

    def get_usage(self, user: UserAccount) -> UsageInfo:
        month = current_month()
        limits = PLAN_LIMITS[user.plan]
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT scans_used FROM usage WHERE user_id = ? AND month = ?",
                (user.user_id, month),
            ).fetchone()
        used = int(row["scans_used"]) if row else 0
        return UsageInfo(
            month=month,
            scans_used=used,
            scans_limit=limits["scans_per_month"],
            max_files=limits["max_files"],
            plan=user.plan,
        )

    def check_and_increment_usage(self, user: UserAccount) -> UsageInfo:
        month = current_month()
        limits = PLAN_LIMITS[user.plan]
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT scans_used FROM usage WHERE user_id = ? AND month = ?",
                (user.user_id, month),
            ).fetchone()
            used = int(row["scans_used"]) if row else 0
            if used >= limits["scans_per_month"]:
                raise PermissionError(
                    f"Monthly quota exceeded ({used}/{limits['scans_per_month']} scans on `{user.plan}` plan)."
                )
            if row:
                conn.execute(
                    "UPDATE usage SET scans_used = scans_used + 1 WHERE user_id = ? AND month = ?",
                    (user.user_id, month),
                )
            else:
                conn.execute(
                    "INSERT INTO usage (user_id, month, scans_used) VALUES (?, ?, 1)",
                    (user.user_id, month),
                )
            conn.commit()
        return UsageInfo(
            month=month,
            scans_used=used + 1,
            scans_limit=limits["scans_per_month"],
            max_files=limits["max_files"],
            plan=user.plan,
        )

    def get_user_by_id(self, user_id: str) -> UserAccount | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row else None

    def upgrade_user_plan(
        self,
        user_id: str,
        plan: PlanName = "pro",
        event_id: str = "",
        provider: str = "",
    ) -> UserAccount:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                raise ValueError(f"User not found: {user_id}")
            if event_id:
                existing = conn.execute(
                    "SELECT event_id FROM billing_events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if existing:
                    return self._row_to_user(row)
                conn.execute(
                    "INSERT INTO billing_events (event_id, provider, user_id, plan, created_at) VALUES (?, ?, ?, ?, ?)",
                    (event_id, provider or "unknown", user_id, plan, now),
                )
            conn.execute("UPDATE users SET plan = ? WHERE user_id = ?", (plan, user_id))
            conn.commit()
            updated = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._row_to_user(updated)
