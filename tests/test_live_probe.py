"""Tests for authorized, non-destructive live-site probing."""

from __future__ import annotations

import httpx

from preflight.live_probe import run_live_probes
from preflight.models import RepoMap, RouteInfo


def test_remote_domain_blocked_without_verification() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="not found")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings, summary = run_live_probes(
        "https://not-my-site.example",
        verify_token="preflight-verify=abc123",
        http_client=client,
    )
    assert not summary.verified
    assert summary.probes_run == 0
    assert findings == []


def test_localhost_requires_explicit_opt_in() -> None:
    findings, summary = run_live_probes("http://127.0.0.1:8000", allow_localhost=False)
    assert not summary.verified
    assert summary.probes_run == 0
    assert findings == []


def test_verified_live_probe_catches_exposures_and_unauth_route() -> None:
    token = "preflight-verify=testtoken123"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/preflight-verify.txt":
            return httpx.Response(200, text=token)
        if request.method == "OPTIONS" and path == "/":
            origin = request.headers.get("origin", "")
            return httpx.Response(
                204,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        if path == "/":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html", "X-Powered-By": "Express"},
                text='<html><script src="/static/app.js"></script></html>',
            )
        if path == "/.env":
            return httpx.Response(200, text="DATABASE_URL=postgres://prod\n", headers={"Content-Type": "text/plain"})
        if path == "/static/app.js":
            return httpx.Response(200, text='const key = "sk_live_1234567890abcdef1234";')
        if path == "/api/admin/users":
            return httpx.Response(200, json={"users": [{"id": 1}]})
        return httpx.Response(404, text="not found")

    repo_map = RepoMap(
        discovered_routes=[
            RouteInfo(method="GET", path="/api/admin/users", file="routes.py", line=12, auth_hint=False)
        ]
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings, summary = run_live_probes(
        "https://staging.myapp.example",
        repo_map=repo_map,
        verify_token=token,
        http_client=client,
    )
    assert summary.verified
    assert summary.verification_method == "well-known-http"
    assert summary.routes_checked == 1

    rules = {f.rule for f in findings}
    assert "LIVE-CORS-REFLECTION" in rules
    assert "LIVE-EXPOSED-ENV" in rules
    assert "LIVE-SEC-STRIPE-LIVE" in rules
    assert "LIVE-UNAUTH-ROUTE" in rules
    assert "LIVE-INFO-LEAK" in rules
