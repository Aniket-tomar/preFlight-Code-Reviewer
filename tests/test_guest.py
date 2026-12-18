"""Tests for guest sessions and 3-scan quota enforcement."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from preflight.api import create_app


def test_multiple_guests_and_three_scan_quota(tmp_path: Path) -> None:
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    (repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        # Two sequential guests must not collide on UNIQUE email constraint
        g1 = client.post("/api/auth/guest")
        g2 = client.post("/api/auth/guest")
        assert g1.status_code == 200
        assert g2.status_code == 200
        assert g1.json()["user"]["user_id"] != g2.json()["user"]["user_id"]

        guest = g1.json()
        assert guest["user"]["plan"] == "guest"
        assert guest["user"]["is_guest"] is True
        assert guest["usage"]["scans_limit"] == 3
        headers = {"Authorization": f"Bearer {guest['token']}"}

        # /api/auth/me exposes guest quota metadata
        me = client.get("/api/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["usage"]["scans_limit"] == 3

        # 3 scans succeed; 4th hits 429 quota limit
        for i in range(3):
            res = client.post(
                "/api/scans",
                headers=headers,
                json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
            )
            assert res.status_code == 202, f"Scan {i + 1} unexpected status: {res.text}"

        blocked = client.post(
            "/api/scans",
            headers=headers,
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        assert blocked.status_code == 429
