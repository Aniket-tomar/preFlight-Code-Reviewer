"""Tests for Phase 6: 1-click sample demo repo API & multi-subsystem graph data."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from preflight.api import create_app


def _poll_until_done(client: TestClient, job_id: str, headers: dict[str, str], timeout_s: float = 10.0) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        resp = client.get(f"/api/scans/{job_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["job"]["status"] in {"done", "failed"}:
            return data
        time.sleep(0.05)
    raise AssertionError(f"Scan job {job_id} did not finish within {timeout_s}s")


def test_demo_presets_and_1click_scans(tmp_path: Path) -> None:
    app = create_app(data_dir=tmp_path)
    with TestClient(app) as client:
        presets_resp = client.get("/api/scans/demo/presets")
        assert presets_resp.status_code == 200
        presets = presets_resp.json()
        preset_ids = {item["id"] for item in presets}
        assert preset_ids == {"vulnerable-vibe-saas", "production-ready-api"}

        guest_resp = client.post("/api/auth/guest")
        assert guest_resp.status_code == 200
        token = guest_resp.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        vuln_resp = client.post(
            "/api/scans/demo",
            json={"preset": "vulnerable-vibe-saas", "llm_provider": "none"},
            headers=headers,
        )
        assert vuln_resp.status_code == 202, vuln_resp.text
        vuln_job = vuln_resp.json()
        assert vuln_job["repo_name"] == "vulnerable-vibe-saas"

        vuln_detail = _poll_until_done(client, vuln_job["job_id"], headers)
        assert vuln_detail["job"]["status"] == "done"
        vuln_report = vuln_detail["report"]
        assert vuln_report is not None
        assert vuln_report["verdict"] == "NOT_READY"
        assert vuln_report["overall_score"] < 75

        groups = vuln_report["repo_map"]["groups"]
        for expected_group in ("auth", "api_routes", "database", "config_infra", "frontend_ui"):
            assert expected_group in groups and len(groups[expected_group]) >= 1

        rules = {f["rule"] for f in vuln_report["findings"]}
        assert "PY-SQL-INJECTION" in rules
        assert "SEC-WEBHOOK-NO-SIGNATURE" in rules
        assert "JS-XSS-DANGEROUS-HTML" in rules

        clean_resp = client.post(
            "/api/scans/demo",
            json={"preset": "production-ready-api", "llm_provider": "none"},
            headers=headers,
        )
        assert clean_resp.status_code == 202, clean_resp.text
        clean_job = clean_resp.json()
        assert clean_job["repo_name"] == "production-ready-api"

        clean_detail = _poll_until_done(client, clean_job["job_id"], headers)
        assert clean_detail["job"]["status"] == "done"
        clean_report = clean_detail["report"]
        assert clean_report is not None
        assert clean_report["verdict"] == "READY"
        assert clean_report["overall_score"] >= 85
