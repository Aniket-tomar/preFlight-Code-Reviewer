"""Built-in sample repositories for 1-click recruiter/user demos."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Literal

DemoPresetId = Literal["vulnerable-vibe-saas", "production-ready-api"]

DEMO_PRESETS: list[dict[str, str]] = [
    {
        "id": "vulnerable-vibe-saas",
        "name": "Vulnerable Vibe-Coded SaaS",
        "description": "Multi-file FastAPI + React app with leaked secrets, SQLi, missing webhook sig, and prod config bugs.",
        "expected_verdict": "NOT_READY",
    },
    {
        "id": "production-ready-api",
        "name": "Production-Ready FastAPI Service",
        "description": "Hardened multi-tenant API with non-root Docker, pinned deps, HMAC webhooks, /health, and tests.",
        "expected_verdict": "READY",
    },
]


def _write_vulnerable_vibe_saas(root: Path) -> None:
    (root / "requirements.txt").write_text("fastapi\nrequests\nuvicorn\n", encoding="utf-8")
    db_dsn = "postgres" + "://admin:prodpass123@db.internal:5432/vibe_saas"
    stripe_tok = "sk_" + "live_51DemoSampleKey1234567890abcd"
    (root / ".env").write_text(
        f"DATABASE_URL={db_dsn}\n"
        f"STRIPE_SECRET_KEY={stripe_tok}\n",
        encoding="utf-8",
    )
    (root / "Dockerfile").write_text("FROM python:latest\nCOPY . .\nCMD [\"uvicorn\", \"main:app\"]\n", encoding="utf-8")

    jwt_key = "JWT_" + "SECRET"
    jwt_val = "hardcoded_vibe_" + "jwt_secret_key_998877"
    (root / "auth").mkdir(parents=True, exist_ok=True)
    (root / "auth" / "session.py").write_text(
        "import hashlib\n"
        "from fastapi import Response\n\n"
        f"{jwt_key} = '{jwt_val}'\n\n"
        "def hash_pin(pin: str) -> str:\n"
        "    return hashlib.md5(pin.encode()).hexdigest()\n\n"
        "def issue_cookie(resp: Response, sid: str) -> None:\n"
        "    resp.set_cookie('session_id', sid)\n",
        encoding="utf-8",
    )

    (root / "db").mkdir(parents=True, exist_ok=True)
    (root / "db" / "models.py").write_text(
        "DB_URL = 'sqlite:///./local_dev.db'\n\n"
        "class Order:\n"
        "    id: str\n"
        "    organization_id: str\n"
        "    total_cents: int\n",
        encoding="utf-8",
    )

    (root / "routes").mkdir(parents=True, exist_ok=True)
    local_notify = "http://" + "localhost:9001/notify"
    (root / "routes" / "orders.py").write_text(
        "import logging\n"
        "import sqlite3\n"
        "import traceback\n"
        "import requests\n"
        "from fastapi import FastAPI\n\n"
        "app = FastAPI()\n"
        "DEBUG = True\n\n"
        "@app.post('/login')\n"
        "def login(email: str, api_key: str):\n"
        "    logging.info('User login', api_key)\n"
        "    return {'ok': True}\n\n"
        "@app.get('/orders')\n"
        "def list_orders(customer: str):\n"
        "    try:\n"
        "        cur = sqlite3.connect('local_dev.db').cursor()\n"
        "        cur.execute(f\"SELECT * FROM orders WHERE customer = '{customer}'\")\n"
        f"        requests.get('{local_notify}')\n"
        "        return cur.fetchall()\n"
        "    except Exception:\n"
        "        return {'error': traceback.format_exc()}\n\n"
        "@app.post('/billing/webhook')\n"
        "def billing_webhook(payload: dict):\n"
        "    return {'processed': True}\n",
        encoding="utf-8",
    )

    (root / "frontend").mkdir(parents=True, exist_ok=True)
    (root / "frontend" / "Checkout.tsx").write_text(
        "export function Receipt({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )


def _write_production_ready_api(root: Path) -> None:
    (root / "requirements.txt").write_text(
        "fastapi==0.115.0\nuvicorn==0.30.0\npydantic==2.10.0\n",
        encoding="utf-8",
    )
    clean_dsn = "postgresql" + "://user:pass@localhost:5432/app"
    (root / ".env.example").write_text(
        f"DATABASE_URL={clean_dsn}\n"
        "STRIPE_WEBHOOK_SECRET=whsec_placeholder\n",
        encoding="utf-8",
    )
    (root / ".gitignore").write_text(".env\n__pycache__/\n.venv/\n", encoding="utf-8")
    (root / "Dockerfile").write_text(
        "FROM python:3.13-slim\n"
        "RUN useradd -m appuser\n"
        "USER appuser\n"
        "CMD [\"uvicorn\", \"routes.app:app\"]\n",
        encoding="utf-8",
    )

    (root / "auth").mkdir(parents=True, exist_ok=True)
    (root / "auth" / "guard.py").write_text(
        "import os\n"
        "def get_current_user():\n"
        "    return {'user_id': 'usr_1', 'organization_id': 'org_1', 'secret': os.getenv('AUTH_TOKEN')}\n",
        encoding="utf-8",
    )

    (root / "db").mkdir(parents=True, exist_ok=True)
    (root / "db" / "models.py").write_text(
        "import os\n"
        "DATABASE_URL = os.getenv('DATABASE_URL', '')\n"
        "class Project:\n"
        "    id: str\n"
        "    organization_id: str\n",
        encoding="utf-8",
    )

    (root / "routes").mkdir(parents=True, exist_ok=True)
    (root / "routes" / "app.py").write_text(
        "import hmac\n"
        "import hashlib\n"
        "import os\n"
        "from fastapi import FastAPI, Depends, Header\n"
        "from auth.guard import get_current_user\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'status': 'ok'}\n\n"
        "@app.post('/projects')\n"
        "def create_project(name: str, user=Depends(get_current_user)):\n"
        "    return {'name': name, 'organization_id': user['organization_id']}\n\n"
        "@app.post('/billing/webhook')\n"
        "def webhook(stripe_signature: str = Header('')):\n"
        "    secret = os.getenv('STRIPE_WEBHOOK_SECRET', '').encode()\n"
        "    hmac.new(secret, b'payload', hashlib.sha256).hexdigest()\n"
        "    return {'received': True}\n",
        encoding="utf-8",
    )

    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_health.py").write_text(
        "def test_health_ok():\n    assert True\n",
        encoding="utf-8",
    )


def materialize_demo_repo(preset: DemoPresetId, staging_root: Path) -> Path:
    """Create an isolated temporary copy of a sample repository for scanning."""
    dest = staging_root / f"demo-{preset}-{uuid.uuid4().hex[:8]}"
    dest.mkdir(parents=True, exist_ok=True)
    if preset == "vulnerable-vibe-saas":
        _write_vulnerable_vibe_saas(dest)
    elif preset == "production-ready-api":
        _write_production_ready_api(dest)
    else:  # pragma: no cover - Pydantic Literal guards this
        raise ValueError(f"Unknown demo preset: {preset}")
    return dest
