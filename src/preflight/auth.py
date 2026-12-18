"""SaaS auth layer: local password accounts, GitHub OAuth, encrypted token storage, and plan quotas."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel

from preflight.db import DatabaseConnection, open_db

PlanName = Literal["guest", "free", "pro"]

PLAN_LIMITS: dict[PlanName, dict[str, Any]] = {
    "guest": {
        "scans_per_month": 3,
        "max_files": 50,
        "ai_calls_per_month": 10,
        "deep_review": False,
        "history_enabled": False,
        "export_enabled": False,
    },
    "free": {
        "scans_per_month": 3,
        "max_files": 50,
        "ai_calls_per_month": 25,
        "deep_review": False,
        "history_enabled": False,
        "export_enabled": False,
    },
    "pro": {
        "scans_per_month": 200,
        "max_files": 500,
        "ai_calls_per_month": 300,
        "deep_review": True,
        "history_enabled": True,
        "export_enabled": True,
    },
}


class UserAccount(BaseModel):
    user_id: str
    email: str = ""
    github_login: str = ""
    github_scope: str = ""
    github_private_access: bool = False
    plan: PlanName = "free"
    bonus_scans: int = 0
    is_guest: bool = False
    has_github_token: bool = False
    created_at: str


class UsageInfo(BaseModel):
    month: str
    scans_used: int
    scans_limit: int
    bonus_scans: int = 0
    ai_used: int = 0
    ai_limit: int = 25
    max_files: int
    plan: PlanName
    deep_review: bool = False
    history_enabled: bool = False
    export_enabled: bool = False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def _get_jwt_secret(data_dir: Path) -> bytes:
    env_key = os.environ.get("PREFLIGHT_JWT_SECRET", "").strip() or os.environ.get("PREFLIGHT_ENCRYPTION_KEY", "").strip()
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()
    key_file = data_dir / "jwt.key"
    if key_file.is_file():
        return key_file.read_bytes().strip()
    secret = secrets.token_bytes(32)
    key_file.write_bytes(secret)
    return secret


def encode_session_jwt(
    user_id: str,
    plan: PlanName,
    secret: bytes,
    ttl_days: int = 7,
    now_ts: int | None = None,
) -> str:
    """Create a standard 3-segment HS256 JWT for httpOnly session cookies."""
    issued = int(time.time()) if now_ts is None else now_ts
    expires = issued + ttl_days * 86400
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {"sub": user_id, "plan": plan, "jti": secrets.token_hex(12), "iat": issued, "exp": expires},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def decode_session_jwt(token: str, secret: bytes, now_ts: int | None = None) -> dict[str, Any] | None:
    """Verify HS256 JWT signature and expiration; return claims dict or None."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(expected_sig, sig_b64):
        return None
    try:
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        exp = int(claims.get("exp", 0))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    current = int(time.time()) if now_ts is None else now_ts
    if exp <= current or not claims.get("sub"):
        return None
    return claims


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
    """SQLite / PostgreSQL store for users, encrypted GitHub tokens, sessions, and monthly usage."""

    def __init__(self, db_path: Path, database_url: str | None = None) -> None:
        self.db_path = db_path
        self.database_url = database_url
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fernet = _get_fernet(self.db_path.parent)
        self._jwt_secret = _get_jwt_secret(self.db_path.parent)
        self._lock = threading.Lock()
        self._init_tables()

    def _connect(self) -> DatabaseConnection:
        return open_db(self.db_path, database_url=self.database_url)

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
                    github_scope TEXT NOT NULL DEFAULT '',
                    plan TEXT NOT NULL DEFAULT 'free',
                    bonus_scans INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            if conn.backend == "sqlite":
                user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
                if "bonus_scans" not in user_cols:
                    conn.execute("ALTER TABLE users ADD COLUMN bonus_scans INTEGER NOT NULL DEFAULT 0")
                if "github_scope" not in user_cols:
                    conn.execute("ALTER TABLE users ADD COLUMN github_scope TEXT NOT NULL DEFAULT ''")
            else:
                conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS github_scope TEXT NOT NULL DEFAULT ''")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS upi_orders (
                    order_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    pack_id TEXT NOT NULL,
                    amount_inr INTEGER NOT NULL,
                    scans_added INTEGER NOT NULL,
                    upi_id TEXT NOT NULL,
                    utr TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    paid_at TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL DEFAULT '',
                    reject_reason TEXT NOT NULL DEFAULT ''
                )
                """
            )
            if conn.backend == "sqlite":
                upi_cols = {r["name"] for r in conn.execute("PRAGMA table_info(upi_orders)").fetchall()}
                if "expires_at" not in upi_cols:
                    conn.execute("ALTER TABLE upi_orders ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''")
                if "reject_reason" not in upi_cols:
                    conn.execute("ALTER TABLE upi_orders ADD COLUMN reject_reason TEXT NOT NULL DEFAULT ''")
            else:
                conn.execute("ALTER TABLE upi_orders ADD COLUMN IF NOT EXISTS expires_at TEXT NOT NULL DEFAULT ''")
                conn.execute("ALTER TABLE upi_orders ADD COLUMN IF NOT EXISTS reject_reason TEXT NOT NULL DEFAULT ''")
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
                    ai_used INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, month)
                )
                """
            )
            if conn.backend == "sqlite":
                usage_cols = {r["name"] for r in conn.execute("PRAGMA table_info(usage)").fetchall()}
                if "ai_used" not in usage_cols:
                    conn.execute("ALTER TABLE usage ADD COLUMN ai_used INTEGER NOT NULL DEFAULT 0")
            else:
                conn.execute("ALTER TABLE usage ADD COLUMN IF NOT EXISTS ai_used INTEGER NOT NULL DEFAULT 0")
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

    def _row_to_user(self, row: Any) -> UserAccount:
        plan = row["plan"]
        keys = row.keys() if hasattr(row, "keys") else ()
        gh_scope = str(row["github_scope"] or "") if "github_scope" in keys else ""
        scopes = {s.strip() for s in gh_scope.replace(",", " ").split() if s.strip()}
        return UserAccount(
            user_id=row["user_id"],
            email=row["email"] or "",
            github_login=row["github_login"] or "",
            github_scope=gh_scope,
            github_private_access=("repo" in scopes),
            plan=plan,
            bonus_scans=int(row["bonus_scans"] or 0),
            is_guest=(plan == "guest"),
            has_github_token=bool(row["github_token_enc"]),
            created_at=row["created_at"],
        )

    def create_guest_user(self) -> UserAccount:
        user_id = f"gst-{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (user_id, email, password_hash, github_login, github_token_enc, plan, bonus_scans, created_at)
                VALUES (?, NULL, '', '', '', 'guest', 0, ?)
                """,
                (user_id, now),
            )
            conn.commit()
        return UserAccount(user_id=user_id, plan="guest", is_guest=True, created_at=now)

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

    def upsert_github_user(
        self,
        github_login: str,
        github_token: str,
        email: str = "",
        github_scope: str = "read:user user:email",
    ) -> UserAccount:
        enc_token = self._fernet.encrypt(github_token.encode("utf-8")).decode("utf-8") if github_token else ""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE github_login = ?", (github_login,)).fetchone()
            if row:
                conn.execute(
                    "UPDATE users SET github_token_enc = ?, github_scope = COALESCE(NULLIF(?, ''), github_scope), email = COALESCE(NULLIF(?, ''), email) WHERE user_id = ?",
                    (enc_token, github_scope.strip(), email.lower().strip(), row["user_id"]),
                )
                conn.commit()
                updated = conn.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
                return self._row_to_user(updated)

            user_id = f"usr-{uuid.uuid4().hex[:10]}"
            norm_email = email.lower().strip() or f"{github_login.lower()}@users.noreply.github.com"
            conn.execute(
                """
                INSERT INTO users (user_id, email, password_hash, github_login, github_token_enc, github_scope, plan, created_at)
                VALUES (?, ?, '', ?, ?, ?, 'free', ?)
                """,
                (user_id, norm_email, github_login, enc_token, github_scope.strip(), now),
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
        user = self.get_user_by_id(user_id)
        plan: PlanName = user.plan if user else "free"
        jwt_token = encode_session_jwt(user_id, plan, self._jwt_secret, ttl_days=ttl_days)
        tok_hash = hash_session_token(jwt_token)
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(days=ttl_days)).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (tok_hash, user_id, expires, now.isoformat()),
            )
            conn.commit()
        return jwt_token

    def get_user_by_session(self, raw_token: str) -> UserAccount | None:
        if not raw_token:
            return None
        claims = decode_session_jwt(raw_token, self._jwt_secret)
        if claims is None:
            return None
        tok_hash = hash_session_token(raw_token)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.* FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.token_hash = ? AND s.user_id = ? AND s.expires_at > ?
                """,
                (tok_hash, str(claims["sub"]), now),
            ).fetchone()
        return self._row_to_user(row) if row else None

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        tok_hash = hash_session_token(raw_token)
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
            conn.commit()

    def purge_expired_sessions(self, now_iso: str | None = None) -> int:
        cutoff = now_iso or datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (cutoff,))
            conn.commit()
        return int(cur.rowcount or 0)

    def get_usage(self, user: UserAccount) -> UsageInfo:
        month = current_month()
        limits = PLAN_LIMITS[user.plan]
        total_limit = limits["scans_per_month"] + user.bonus_scans
        ai_limit = limits["ai_calls_per_month"]
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT scans_used, ai_used FROM usage WHERE user_id = ? AND month = ?",
                (user.user_id, month),
            ).fetchone()
        used = int(row["scans_used"]) if row else 0
        ai_used = int(row["ai_used"]) if row else 0
        return UsageInfo(
            month=month,
            scans_used=used,
            scans_limit=total_limit,
            bonus_scans=user.bonus_scans,
            ai_used=ai_used,
            ai_limit=ai_limit,
            max_files=int(limits["max_files"]),
            plan=user.plan,
            deep_review=bool(limits["deep_review"]),
            history_enabled=bool(limits["history_enabled"]),
            export_enabled=bool(limits["export_enabled"]),
        )

    def check_and_increment_usage(self, user: UserAccount) -> UsageInfo:
        month = current_month()
        limits = PLAN_LIMITS[user.plan]
        total_limit = int(limits["scans_per_month"]) + user.bonus_scans
        ai_limit = int(limits["ai_calls_per_month"])
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT scans_used, ai_used FROM usage WHERE user_id = ? AND month = ?",
                (user.user_id, month),
            ).fetchone()
            used = int(row["scans_used"]) if row else 0
            ai_used = int(row["ai_used"]) if row else 0
            if used >= total_limit:
                raise PermissionError(
                    f"Monthly scan limit reached ({used}/{total_limit} scans on `{user.plan}` plan). "
                    "Upgrade to Pro for 200 scans/month, deep LLM review, history & PDF/Markdown exports."
                )
            if row:
                conn.execute(
                    "UPDATE usage SET scans_used = scans_used + 1 WHERE user_id = ? AND month = ?",
                    (user.user_id, month),
                )
            else:
                conn.execute(
                    "INSERT INTO usage (user_id, month, scans_used, ai_used) VALUES (?, ?, 1, 0)",
                    (user.user_id, month),
                )
            conn.commit()
        return UsageInfo(
            month=month,
            scans_used=used + 1,
            scans_limit=total_limit,
            bonus_scans=user.bonus_scans,
            ai_used=ai_used,
            ai_limit=ai_limit,
            max_files=int(limits["max_files"]),
            plan=user.plan,
            deep_review=bool(limits["deep_review"]),
            history_enabled=bool(limits["history_enabled"]),
            export_enabled=bool(limits["export_enabled"]),
        )

    def check_and_increment_ai_usage(self, user_id: str, plan: PlanName = "guest") -> UsageInfo:
        month = current_month()
        limits = PLAN_LIMITS[plan]
        ai_limit = int(limits["ai_calls_per_month"])
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT scans_used, ai_used FROM usage WHERE user_id = ? AND month = ?",
                (user_id, month),
            ).fetchone()
            scans_used = int(row["scans_used"]) if row else 0
            ai_used = int(row["ai_used"]) if row else 0
            if ai_used >= ai_limit:
                raise PermissionError(
                    f"Monthly Ask AI limit reached ({ai_used}/{ai_limit} queries on `{plan}` plan). "
                    "Supply your own BYOK API key or upgrade to Pro."
                )
            if row:
                conn.execute(
                    "UPDATE usage SET ai_used = ai_used + 1 WHERE user_id = ? AND month = ?",
                    (user_id, month),
                )
            else:
                conn.execute(
                    "INSERT INTO usage (user_id, month, scans_used, ai_used) VALUES (?, ?, 0, 1)",
                    (user_id, month),
                )
            conn.commit()
        return UsageInfo(
            month=month,
            scans_used=scans_used,
            scans_limit=int(limits["scans_per_month"]),
            ai_used=ai_used + 1,
            ai_limit=ai_limit,
            max_files=int(limits["max_files"]),
            plan=plan,
            deep_review=bool(limits["deep_review"]),
            history_enabled=bool(limits["history_enabled"]),
            export_enabled=bool(limits["export_enabled"]),
        )

    def add_scan_credits(
        self,
        user_id: str,
        scans_to_add: int,
        event_id: str = "",
        provider: str = "upi",
    ) -> UserAccount:
        if scans_to_add <= 0:
            raise ValueError("scans_to_add must be positive.")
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
                    (event_id, provider, user_id, f"+{scans_to_add}_scans", now),
                )
            conn.execute(
                "UPDATE users SET bonus_scans = bonus_scans + ? WHERE user_id = ?",
                (scans_to_add, user_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._row_to_user(updated)

    def create_upi_order(
        self,
        order_id: str,
        user_id: str,
        pack_id: str,
        amount_inr: int,
        scans_added: int,
        upi_id: str,
        expires_at: str = "",
    ) -> None:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        exp = expires_at or (now_dt + timedelta(minutes=15)).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO upi_orders (
                    order_id, user_id, pack_id, amount_inr, scans_added, upi_id, utr, status, created_at, paid_at, expires_at, reject_reason
                ) VALUES (?, ?, ?, ?, ?, ?, '', 'pending', ?, '', ?, '')
                """,
                (order_id, user_id, pack_id, amount_inr, scans_added, upi_id, now, exp),
            )
            conn.commit()

    def get_upi_order(self, order_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM upi_orders WHERE order_id = ?", (order_id,)).fetchone()
        return dict(row) if row else None

    def get_upi_order_by_utr(self, utr: str) -> dict[str, Any] | None:
        clean = utr.strip()
        if not clean:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM upi_orders WHERE utr = ? AND status IN ('paid', 'pending_review')",
                (clean,),
            ).fetchone()
        return dict(row) if row else None

    def list_upi_orders(
        self,
        statuses: tuple[str, ...] = ("pending_review", "pending"),
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        placeholders = ", ".join("?" for _ in statuses)
        sql = (
            f"SELECT o.*, COALESCE(u.email, '') AS user_email, COALESCE(u.github_login, '') AS github_login, "
            f"COALESCE(u.plan, '') AS user_plan "
            f"FROM upi_orders o LEFT JOIN users u ON o.user_id = u.user_id "
            f"WHERE o.status IN ({placeholders}) ORDER BY o.created_at DESC LIMIT ?"
        )
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, (*statuses, limit)).fetchall()
        return [dict(r) for r in rows]

    def mark_upi_order_review(self, order_id: str, utr: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE upi_orders SET status = 'pending_review', utr = ?, reject_reason = '' WHERE order_id = ?",
                (utr.strip(), order_id),
            )
            conn.commit()

    def mark_upi_order_rejected(self, order_id: str, reason: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE upi_orders SET status = 'rejected', reject_reason = ? WHERE order_id = ?",
                (reason.strip() or "Payment could not be matched in bank statement.", order_id),
            )
            conn.commit()

    def mark_upi_order_paid(self, order_id: str, utr: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE upi_orders SET status = 'paid', utr = ?, paid_at = ?, reject_reason = '' WHERE order_id = ?",
                (utr, now, order_id),
            )
            conn.commit()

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
