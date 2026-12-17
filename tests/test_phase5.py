"""Tests for Phase 5: Playbook SaaS hardening checks, OSV.dev CVEs, and live sourcemap/cache probes."""

from __future__ import annotations

from pathlib import Path

import httpx

from preflight.checks.dependencies import _run_osv_batch
from preflight.live_probe import run_live_probes
from preflight.models import DependencyInfo, RepoMap, RouteInfo, ScanConfig
from preflight.pipeline import run_scan


def test_phase5_python_saas_hardening_rules(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "class Project:\n"
        "    organization_id: str\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "import logging\n"
        "import traceback\n"
        "from fastapi import FastAPI, UploadFile\n\n"
        "app = FastAPI()\n"
        "rate_limit_counts = {}\n\n"
        "@app.post('/billing/webhook')\n"
        "def webhook(payload: dict):\n"
        "    logging.info(payload.get('api_key'), payload)\n"
        "    return {'ok': True}\n\n"
        "@app.post('/upload')\n"
        "def upload(file: UploadFile):\n"
        "    return {'name': file.filename}\n\n"
        "@app.get('/items')\n"
        "def list_items(db, coll):\n"
        "    try:\n"
        "        coll.find(payload)\n"
        "        return db.query('SELECT * FROM items')\n"
        "    except Exception:\n"
        "        return {'trace': traceback.format_exc()}\n",
        encoding="utf-8",
    )

    report = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))
    rules = {f.rule for f in report.findings}
    assert "SEC-WEBHOOK-NO-SIGNATURE" in rules
    assert "SEC-UNVALIDATED-UPLOAD" in rules
    assert "SEC-ERROR-DETAIL-LEAK" in rules
    assert "PY-NOSQL-INJECTION" in rules
    assert "SEC-MISSING-TENANT-SCOPE" in rules
    assert "REL-UNBOUNDED-QUERY" in rules
    assert "REL-INMEMORY-STATE" in rules


def test_phase5_js_and_logging_rules_and_clean_pass(tmp_path: Path) -> None:
    api_dir = tmp_path / "api"
    api_dir.mkdir()
    (api_dir / "users.ts").write_text(
        "export async function handler(req, res) {\n"
        "  console.log('Login attempt', req.body.password);\n"
        "  const rows = await User.find(req.body);\n"
        "  const ext = await fetch('https://upstream.example/data');\n"
        "  return res.status(500).json({ error: err.stack });\n"
        "}\n",
        encoding="utf-8",
    )
    (api_dir / "clean_webhook.py").write_text(
        "import hmac, hashlib\n"
        "from fastapi import FastAPI, Header, UploadFile\n"
        "app = FastAPI()\n"
        "MAX_UPLOAD_BYTES = 1024\n"
        "@app.post('/webhook')\n"
        "def hook(stripe_signature: str = Header('')):\n"
        "    hmac.new(b'k', b'v', hashlib.sha256).hexdigest()\n"
        "    return {'ok': True}\n"
        "@app.post('/upload')\n"
        "def upload(file: UploadFile):\n"
        "    if file.content_type not in {'image/png'}:\n"
        "        return {'err': 'bad'}\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )

    report = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))
    by_file = {(f.file, f.rule) for f in report.findings}
    assert ("api/users.ts", "SEC-LOG-SENSITIVE-DATA") in by_file
    assert ("api/users.ts", "JS-NOSQL-INJECTION") in by_file
    assert ("api/users.ts", "REL-JS-NO-TIMEOUT") in by_file
    assert ("api/users.ts", "SEC-ERROR-DETAIL-LEAK") in by_file

    # Clean webhook/upload file should NOT trigger false positives
    assert ("api/clean_webhook.py", "SEC-WEBHOOK-NO-SIGNATURE") not in by_file
    assert ("api/clean_webhook.py", "SEC-UNVALIDATED-UPLOAD") not in by_file


def test_phase5_osv_batch_mock() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "GHSA-test-1234"}]}]},
        )

    repo_map = RepoMap(
        dependencies=[
            DependencyInfo(name="fastapi", spec="==0.100.0", pinned=True, ecosystem="python", source_file="requirements.txt")
        ]
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings, ran = _run_osv_batch(repo_map, http_client=client)
    assert ran is True
    assert len(findings) == 1
    assert findings[0].rule == "OSV-GHSA-test-1234"


def test_phase5_live_sourcemap_and_cache_control_probe() -> None:
    token = "preflight-verify=p5tok"

    def handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/.well-known/preflight-verify.txt":
            return httpx.Response(200, text=token)
        if p == "/":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text='<html><script src="/assets/bundle.js"></script></html>',
            )
        if p == "/assets/bundle.js":
            return httpx.Response(200, text="console.log('hi');")
        if p == "/assets/bundle.js.map":
            return httpx.Response(200, json={"version": 3, "sources": ["app.ts"], "mappings": "AAAA"})
        if p == "/api/orders":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json", "Cache-Control": "public, max-age=60"},
                json={"orders": []},
            )
        return httpx.Response(404)

    repo_map = RepoMap(
        discovered_routes=[RouteInfo(method="GET", path="/api/orders", file="orders.py", line=5)]
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings, summary = run_live_probes(
        "https://staging.example.com",
        repo_map=repo_map,
        verify_token=token,
        http_client=client,
    )
    assert summary.verified
    rules = {f.rule for f in findings}
    assert "LIVE-EXPOSED-SOURCEMAP" in rules
    assert "LIVE-UNSAFE-CACHE-HEADER" in rules
