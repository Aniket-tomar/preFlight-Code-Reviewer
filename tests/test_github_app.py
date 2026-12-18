"""Tests for GitHub OAuth repo picker and pull_request webhook audit bot."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from preflight.api import create_app
from preflight.auth import AuthStore
from preflight.github_app import (
    handle_pull_request_webhook,
    list_user_repos,
    verify_github_webhook_signature,
)
from preflight.job_store import JobStore


def test_verify_github_webhook_signature() -> None:
    secret = "gh_wh_secret_123"
    body = b'{"action":"opened"}'
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert verify_github_webhook_signature(body, sig, secret)
    assert not verify_github_webhook_signature(body, "sha256=deadbeef", secret)
    assert not verify_github_webhook_signature(body, sig, "")
    assert not verify_github_webhook_signature(body, "", secret)


def test_list_user_repos_and_pr_webhook_bot(tmp_path: Path) -> None:
    posted_comments: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user/repos" and request.method == "GET":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "octocat/demo-api",
                        "html_url": "https://github.com/octocat/demo-api",
                        "private": True,
                        "default_branch": "main",
                        "language": "Python",
                        "updated_at": "2026-12-15T10:00:00Z",
                    }
                ],
            )
        if request.url.path == "/repos/octocat/demo-api/issues/42/comments" and request.method == "POST":
            posted_comments.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(201, json={"id": 99})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    repos = list_user_repos("gho_test_token", http_client=client)
    assert len(repos) == 1
    assert repos[0].full_name == "octocat/demo-api"
    assert repos[0].private is True

    # Local repo simulating PR checkout
    pr_repo = tmp_path / "demo-api"
    pr_repo.mkdir()
    (pr_repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")

    store = JobStore(tmp_path / "jobs.db")
    reports_root = tmp_path / "reports"
    reports_root.mkdir()

    pr_payload = {
        "action": "opened",
        "number": 42,
        "pull_request": {
            "number": 42,
            "head": {"ref": "feat/auth", "sha": "abcdef1234567"},
        },
        "repository": {
            "full_name": "octocat/demo-api",
            "clone_url": "https://github.com/octocat/demo-api.git",
        },
    }
    res = handle_pull_request_webhook(
        pr_payload,
        store=store,
        reports_root=reports_root,
        github_token="gho_bot_token",
        http_client=client,
        scan_target_override=str(pr_repo),
    )
    assert res.status == "audited"
    assert res.repo == "octocat/demo-api"
    assert res.pr_number == 42
    assert res.comment_posted is True
    assert len(posted_comments) == 1
    assert "Preflight Pre-Ship Audit" in posted_comments[0]["body"]
    assert "PR #42" in posted_comments[0]["body"]

    ignored = handle_pull_request_webhook(
        {"action": "closed", "number": 42, "repository": {"full_name": "octocat/demo-api"}},
        store=store,
        reports_root=reports_root,
    )
    assert ignored.status == "ignored"


def test_api_github_repos_and_webhook_endpoints(tmp_path: Path, monkeypatch: Any) -> None:
    secret = "gh_webhook_secret_test"
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)

    data_dir = tmp_path / "data"
    app = create_app(data_dir=data_dir)
    auth_store = AuthStore(data_dir / "jobs.db")
    gh_user = auth_store.upsert_github_user("octocat", "gho_user_token", email="octo@example.com")
    session_token = auth_store.create_session(gh_user.user_id)
    headers = {"Authorization": f"Bearer {session_token}"}

    monkeypatch.setattr(
        "preflight.api.list_user_repos",
        lambda token, limit=30: [
            {
                "full_name": "octocat/hello-world",
                "html_url": "https://github.com/octocat/hello-world",
                "private": False,
                "default_branch": "main",
                "language": "TypeScript",
                "updated_at": "2026-12-15T10:00:00Z",
            }
        ],
    )

    with TestClient(app) as client:
        unauth = client.get("/api/github/repos")
        assert unauth.status_code == 401

        repos_resp = client.get("/api/github/repos", headers=headers)
        assert repos_resp.status_code == 200
        assert repos_resp.json()[0]["full_name"] == "octocat/hello-world"

        # Invalid signature rejected
        bad_wh = client.post(
            "/api/webhooks/github",
            content=b"{}",
            headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=bad"},
        )
        assert bad_wh.status_code == 401

        # Valid ping accepted
        ping_body = b'{"zen":"Keep it logically awesome."}'
        ping_sig = "sha256=" + hmac.new(secret.encode(), ping_body, hashlib.sha256).hexdigest()
        ping_wh = client.post(
            "/api/webhooks/github",
            content=ping_body,
            headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": ping_sig},
        )
        assert ping_wh.status_code == 200
        assert ping_wh.json()["status"] == "pong"


def test_github_oauth_callback_redirects_with_session_token(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("GITHUB_CLIENT_ID", "gh_cid")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "gh_csec")
    monkeypatch.setenv("PREFLIGHT_FRONTEND_URL", "http://localhost:3000")

    def fake_transport(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return httpx.Response(200, json={"access_token": "gho_oauth_tok"})
        if request.url.path == "/user":
            return httpx.Response(200, json={"login": "octocat", "email": None})
        if request.url.path == "/user/emails":
            return httpx.Response(200, json=[{"email": "octo@example.com", "primary": True, "verified": True}])
        return httpx.Response(404)

    real_client = httpx.Client
    monkeypatch.setattr(
        "preflight.api.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(fake_transport)),
    )

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        login_resp = client.get("/api/auth/github/login", follow_redirects=False)
        assert login_resp.status_code == 307
        loc = login_resp.headers["location"]
        state = loc.split("state=")[1].split("&")[0]

        cb_resp = client.get(f"/api/auth/github/callback?code=abc&state={state}", follow_redirects=False)
        assert cb_resp.status_code == 307
        redirect_to = cb_resp.headers["location"]
        assert redirect_to.startswith("http://localhost:3000/auth/github#token=")
        token = redirect_to.split("#token=", 1)[1]

        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert me.json()["user"]["github_login"] == "octocat"
        assert me.json()["user"]["email"] == "octo@example.com"
        assert me.json()["user"]["has_github_token"] is True
