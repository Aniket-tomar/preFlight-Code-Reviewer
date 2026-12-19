"""Benchmark tests on intentionally broken vs clean repositories."""

from __future__ import annotations

from pathlib import Path

from preflight.models import FileGroup, ReadinessVerdict, ScanConfig
from preflight.pipeline import run_scan


def _build_broken_repo(root: Path) -> None:
    (root / "requirements.txt").write_text("fastapi\nrequests\n", encoding="utf-8")
    (root / "auth.py").write_text(
        "JWT_SECRET = 'super_secret_hardcoded_jwt_key_12345'\n"
        "def verify_token(token: str) -> bool:\n"
        "    return bool(token)\n",
        encoding="utf-8",
    )
    (root / "routes.py").write_text(
        "import os\n"
        "import sqlite3\n"
        "import subprocess\n"
        "import requests\n"
        "from fastapi import FastAPI\n\n"
        "app = FastAPI()\n"
        "DEBUG = True\n"
        "DB_URL = 'sqlite:///./local.db'\n\n"
        "@app.post('/login')\n"
        "def login(user: str):\n"
        "    return {'ok': True}\n\n"
        "@app.get('/users')\n"
        "def get_users(name: str):\n"
        "    conn = sqlite3.connect('local.db')\n"
        "    cur = conn.cursor()\n"
        "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
        "    return cur.fetchall()\n\n"
        "@app.post('/admin/run')\n"
        "def run_cmd(cmd: str):\n"
        "    try:\n"
        "        subprocess.run(cmd, shell=True)\n"
        "        requests.get('https://example.com/hook')\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )


def _build_clean_repo(root: Path) -> None:
    (root / "requirements.txt").write_text("fastapi==0.115.0\nuvicorn==0.30.0\n", encoding="utf-8")
    (root / ".env.example").write_text("DATABASE_URL=postgresql://user:pass@localhost:5432/app\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n__pycache__/\n", encoding="utf-8")
    (root / "Dockerfile").write_text(
        "FROM python:3.12-slim\n"
        "RUN useradd -m appuser\n"
        "USER appuser\n"
        "CMD [\"uvicorn\", \"main:app\"]\n",
        encoding="utf-8",
    )
    (root / "tests").mkdir()
    (root / "tests" / "test_health.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (root / "main.py").write_text(
        "import os\n"
        "from fastapi import FastAPI, Depends\n\n"
        "app = FastAPI()\n\n"
        "def get_current_user():\n"
        "    return os.getenv('AUTH_TOKEN')\n\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'status': 'ok'}\n\n"
        "@app.post('/items')\n"
        "def create_item(user=Depends(get_current_user)):\n"
        "    return {'created': True}\n",
        encoding="utf-8",
    )


def test_broken_repo_detection_and_grouping(tmp_path: Path) -> None:
    _build_broken_repo(tmp_path)
    report = run_scan(
        ScanConfig(
            target=str(tmp_path),
            llm_provider="none",
            run_external_tools=False,
        )
    )
    rules = {f.rule for f in report.findings}
    assert "SEC-HARDCODED-SECRET" in rules
    assert "PY-SQL-INJECTION" in rules
    assert "PY-CMD-INJECTION" in rules
    assert "CFG-DEBUG-TRUE" in rules
    assert "CFG-SQLITE-PROD" in rules
    assert "REL-NO-HTTP-TIMEOUT" in rules
    assert "REL-SWALLOWED-EXCEPTION" in rules
    assert "SEC-NO-AUTH-RATELIMIT" in rules
    assert "DEP-UNPINNED" in rules

    assert report.verdict == ReadinessVerdict.NOT_READY
    assert report.overall_score < 60
    assert FileGroup.AUTH.value in report.repo_map.groups
    assert FileGroup.API_ROUTES.value in report.repo_map.groups
    assert len(report.repo_map.discovered_routes) == 3


def test_clean_repo_scores_ready(tmp_path: Path) -> None:
    _build_clean_repo(tmp_path)
    report = run_scan(
        ScanConfig(
            target=str(tmp_path),
            llm_provider="none",
            run_external_tools=False,
        )
    )
    assert report.verdict == ReadinessVerdict.READY
    assert report.overall_score >= 85
    assert report.repo_map.production_signals.has_dockerfile
    assert report.repo_map.production_signals.has_health_endpoint
    assert report.repo_map.production_signals.has_tests


def test_ui_copy_and_env_fallback_do_not_false_positive(tmp_path: Path) -> None:
    (tmp_path / "ui.tsx").write_text(
        "export const label = (n: number) => `Select from ${n} repositories`;\n",
        encoding="utf-8",
    )
    (tmp_path / "sqli.ts").write_text(
        "export const q = (id: string) => `SELECT * FROM users WHERE id = ${id}`;\n",
        encoding="utf-8",
    )
    (tmp_path / "notifier.py").write_text(
        "import os\n"
        "def send_alert(webhook_url: str) -> str:\n"
        "    return os.environ.get('API_BASE') or 'http://localhost:8000'\n",
        encoding="utf-8",
    )
    (tmp_path / "db.py").write_text(
        "import os, sqlite3\n"
        "def connect():\n"
        "    dsn = os.environ.get('DATABASE_URL', '')\n"
        "    if dsn.startswith('postgres'):\n"
        "        return dsn\n"
        "    return sqlite3.connect('local.db')\n",
        encoding="utf-8",
    )

    report = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))
    by_file = {(f.file, f.rule) for f in report.findings}
    assert ("ui.tsx", "JS-SQL-INTERPOLATION") not in by_file
    assert ("sqli.ts", "JS-SQL-INTERPOLATION") in by_file
    assert ("notifier.py", "SEC-WEBHOOK-NO-SIGNATURE") not in by_file
    assert ("notifier.py", "CFG-HARDCODED-LOCALHOST") not in by_file
    assert ("db.py", "CFG-SQLITE-PROD") not in by_file
