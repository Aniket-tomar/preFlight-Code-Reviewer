"""Tests for the Phase 2 FastAPI server and SQLite job store."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from preflight.api import create_app


def _wait_for_job(client: TestClient, job_id: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scans/{job_id}")
        assert resp.status_code == 200
        data = resp.json()
        if data["job"]["status"] in {"done", "failed"}:
            return data
        time.sleep(0.1)
    raise AssertionError(f"Job {job_id} did not finish within {timeout_s}s")


def test_api_health_and_verify_token(tmp_path: Path) -> None:
    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        tok = client.post("/api/verify-token", json={"url": "https://staging.myapp.example"})
        assert tok.status_code == 200
        body = tok.json()
        assert body["host"] == "staging.myapp.example"
        assert body["token"].startswith("preflight-verify=")


def test_api_local_scan_and_artifact_download(tmp_path: Path) -> None:
    repo = tmp_path / "demo-service"
    repo.mkdir()
    (repo / "main.py").write_text("DEBUG = True\n", encoding="utf-8")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        create_resp = client.post(
            "/api/scans",
            json={
                "target": str(repo),
                "llm_provider": "none",
                "run_external_tools": False,
            },
        )
        assert create_resp.status_code == 202
        job = create_resp.json()
        assert job["repo_name"] == "demo-service"

        detail = _wait_for_job(client, job["job_id"])
        assert detail["job"]["status"] == "done"
        assert Path(detail["job"]["report_dir"]).name == "demo-service-report"
        assert detail["report"]["overall_score"] < 100

        md = client.get(f"/api/scans/{job['job_id']}/files/REPORT.md")
        assert md.status_code == 200
        assert "Preflight Pre-Ship Audit Report" in md.text

        bad = client.get(f"/api/scans/{job['job_id']}/files/../../etc/passwd")
        assert bad.status_code in {400, 404}

        listed = client.get("/api/scans")
        assert listed.status_code == 200
        assert any(j["job_id"] == job["job_id"] for j in listed.json())

        deleted = client.delete(f"/api/scans/{job['job_id']}")
        assert deleted.status_code == 200


def test_api_zip_upload_creates_named_report_and_cleans_zip(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("sample/app.py", "print('clean')\n")
    buf.seek(0)

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    with TestClient(app) as client:
        resp = client.post(
            "/api/scans/upload",
            files={"file": ("my-uploaded-app.zip", buf.getvalue(), "application/zip")},
            data={"llm_provider": "none", "run_external_tools": "false"},
        )
        assert resp.status_code == 202
        job_id = resp.json()["job_id"]

        detail = _wait_for_job(client, job_id)
        assert detail["job"]["status"] == "done"
        assert Path(detail["job"]["report_dir"]).name == "my-uploaded-app-report"
        assert not (data_dir / "uploads" / job_id).exists()
