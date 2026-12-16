"""Tests for Phase 4 scheduled monitors, score-drift alerts, and API hardening."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from preflight.api import create_app
from preflight.hardening import SlidingWindowRateLimiter
from preflight.job_store import JobStore
from preflight.monitors import MonitorStore, execute_monitor, run_due_monitors


def test_sliding_window_rate_limiter_blocks_over_limit() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.allow("1.2.3.4:scans", now=100.0) == (True, 0)
    assert limiter.allow("1.2.3.4:scans", now=101.0) == (True, 0)
    allowed, retry = limiter.allow("1.2.3.4:scans", now=102.0)
    assert allowed is False
    assert retry >= 1
    assert limiter.allow("1.2.3.4:scans", now=161.0) == (True, 0)


def test_monitor_drift_alert_and_webhook_delivery(tmp_path: Path) -> None:
    repo = tmp_path / "monitored-app"
    repo.mkdir()
    (repo / "app.py").write_text("print('clean')\n", encoding="utf-8")

    db_path = tmp_path / "jobs.db"
    reports_root = tmp_path / "reports"
    reports_root.mkdir()
    store = JobStore(db_path)
    mon_store = MonitorStore(db_path)

    delivered: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    rule = mon_store.create_monitor(
        target=str(repo),
        name="monitored-app",
        interval_minutes=60,
        alert_threshold=90,
        webhook_url="https://hooks.example.com/preflight",
    )

    # First run: clean repo (no alert if >= threshold; wait threshold=90 and missing Dockerfile/tests drops score)
    updated, job1, alert1 = execute_monitor(rule, store, mon_store, reports_root, http_client=client)
    assert job1.status == "done"
    assert updated.last_score is not None

    # Introduce a critical/high issue to trigger regression & threshold alert
    (repo / "app.py").write_text("DEBUG = True\nAPI_KEY = 'sk-live-1234567890abcdef12345'\n", encoding="utf-8")
    updated2, job2, alert2 = execute_monitor(updated, store, mon_store, reports_root, http_client=client)
    assert job2.status == "done"
    assert alert2 is not None
    assert alert2.score_delta is not None and alert2.score_delta < 0
    assert alert2.delivered is True
    assert len(delivered) >= 1


def test_run_due_monitors_and_api_endpoints(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_RATE_LIMIT_PER_MIN", "2")
    repo = tmp_path / "api-mon-repo"
    repo.mkdir()
    (repo / "main.py").write_text("DEBUG = True\n", encoding="utf-8")

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.headers.get("x-content-type-options") == "nosniff"
        assert health.headers.get("x-frame-options") == "DENY"
        assert health.json()["sqlite_wal"] is True

        created = client.post(
            "/api/monitors",
            json={"target": str(repo), "interval_minutes": 60, "alert_threshold": 95},
        )
        assert created.status_code == 201
        mon_id = created.json()["monitor_id"]

        run_resp = client.post(f"/api/monitors/{mon_id}/run")
        assert run_resp.status_code == 200
        assert run_resp.json()["job"]["status"] == "done"
        assert run_resp.json()["alert"] is not None

        listed = client.get("/api/monitors")
        assert listed.status_code == 200
        assert len(listed.json()["monitors"]) == 1
        assert len(listed.json()["alerts"]) == 1

        # Trigger rate limit on 3rd POST /api/monitors* call
        r3 = client.post(f"/api/monitors/{mon_id}/toggle", json={"enabled": False})
        assert r3.status_code == 429

    # Test due monitor runner directly with future timestamp
    due_results = run_due_monitors(data_dir, now=datetime.now(timezone.utc) + timedelta(days=2))
    assert len(due_results) == 1
