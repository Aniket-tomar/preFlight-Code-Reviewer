"""Tests for Phase 3: deeper SAST/live checks, Q&A, scan diff, benchmark, and SaaS auth/quotas."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import RunnableLambda

from preflight.api import create_app
from preflight.auth import PLAN_LIMITS
from preflight.benchmark import run_benchmark
from preflight.diff import compare_scans, generate_github_workflow
from preflight.live_probe import run_live_probes
from preflight.models import Category, Finding, RepoMap, RouteInfo, ScanConfig, Severity
from preflight.pipeline import run_scan
from preflight.qa import FindingExplanation, QAAnswer, answer_repo_question, explain_finding


class _FakeQAChatModel(BaseChatModel):
    structured_result: Any

    @property
    def _llm_type(self) -> str:
        return "fake-qa"

    def _generate(self, messages: list[Any], stop: list[str] | None = None, **kwargs: Any) -> ChatResult:
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="ok"))])

    def with_structured_output(self, schema: Any, **kwargs: Any) -> RunnableLambda:
        return RunnableLambda(lambda _pv: self.structured_result)


def test_deep_sast_ssrf_redirect_traversal_and_cookie(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "import requests\n"
        "from fastapi import FastAPI, Response\n"
        "from fastapi.responses import FileResponse, RedirectResponse\n"
        "app = FastAPI()\n"
        "@app.get('/proxy')\n"
        "def proxy(target_url: str):\n"
        "    return requests.get(target_url, timeout=5).text\n"
        "@app.get('/go')\n"
        "def go(next_url: str):\n"
        "    return RedirectResponse(next_url)\n"
        "@app.get('/dl')\n"
        "def dl(file_path: str):\n"
        "    return FileResponse(file_path)\n"
        "@app.post('/set')\n"
        "def set_c(resp: Response):\n"
        "    resp.set_cookie('sid', 'abc')\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    report = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))
    rules = {f.rule for f in report.findings}
    assert "PY-SSRF-RISK" in rules
    assert "PY-OPEN-REDIRECT" in rules
    assert "PY-PATH-TRAVERSAL" in rules
    assert "SEC-COOKIE-FLAGS" in rules


def test_live_probe_cookie_and_ratelimit_headers() -> None:
    token = "preflight-verify=tok123"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/preflight-verify.txt":
            return httpx.Response(200, text=token)
        if request.url.path == "/" and request.method == "GET":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html", "Set-Cookie": "sid=xyz; Path=/"},
                text="<html>ok</html>",
            )
        if request.url.path == "/login" and request.method == "OPTIONS":
            return httpx.Response(204)
        return httpx.Response(404)

    repo_map = RepoMap(
        discovered_routes=[RouteInfo(method="POST", path="/login", file="auth.py", line=10)]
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
    assert "LIVE-INSECURE-COOKIE" in rules
    assert "LIVE-NO-RATELIMIT-HEADERS" in rules


def test_qa_and_scan_diff_and_ci_workflow(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text("DEBUG = True\ndef login():\n    return True\n", encoding="utf-8")
    r1 = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))

    # Fix DEBUG = True for second scan
    (tmp_path / "auth.py").write_text("def login():\n    return True\n", encoding="utf-8")
    r2 = run_scan(ScanConfig(target=str(tmp_path), llm_provider="none", run_external_tools=False))

    diff = compare_scans(r1, r2)
    assert diff.score_delta > 0
    assert any(f.rule == "CFG-DEBUG-TRUE" for f in diff.fixed_findings)
    assert "Preflight Pre-Ship Audit" in diff.pr_comment_markdown
    assert "preflight-audit scan ." in generate_github_workflow(75)

    det_ans = answer_repo_question("Where is login defined?", r2, r2.context_index, chat_model=None)
    assert not det_ans.used_llm
    assert "auth.py" in det_ans.answer
    assert "No LLM credentials configured" in det_ans.llm_error

    fake_llm = _FakeQAChatModel(
        structured_result=QAAnswer(
            answer="`login()` is defined in `auth.py`.",
            referenced_files=["auth.py"],
            related_rules=[],
            used_llm=True,
        )
    )
    llm_ans = answer_repo_question(
        "Where is login defined?",
        r2,
        r2.context_index,
        chat_model=fake_llm,
        llm_label="gemini:gemini-3.8-flash",
    )
    assert llm_ans.used_llm
    assert llm_ans.llm_model == "gemini:gemini-3.8-flash"
    assert "auth.py" in llm_ans.referenced_files

    # Structured output returning None falls back to plain chat generation
    none_structured = _FakeQAChatModel(structured_result=None)
    plain_ans = answer_repo_question(
        "Explain this repo",
        r2,
        {},
        chat_model=none_structured,
        llm_label="ollama:qwen2.5-coder:7b",
    )
    assert plain_ans.used_llm
    assert plain_ans.answer == "ok"
    assert plain_ans.llm_model == "ollama:qwen2.5-coder:7b"

    # Raising non-auth error in structured output falls back to plain chat output
    class _UnsupportedStructuredQAChatModel(_FakeQAChatModel):
        def with_structured_output(self, schema: Any, **kwargs: Any) -> RunnableLambda:
            def _unsupported(_pv: Any) -> Any:
                raise ValueError("json_schema response_format is not supported by this model")
            return RunnableLambda(_unsupported)

    recovered_ans = answer_repo_question(
        "Explain this repo",
        r2,
        r2.context_index,
        chat_model=_UnsupportedStructuredQAChatModel(structured_result=None),
        llm_label="openrouter:meta-llama/llama-3.3-70b-instruct:free",
    )
    assert recovered_ans.used_llm
    assert recovered_ans.answer == "ok"

    # Raising auth error inside LangChain falls back cleanly while surfacing llm_error
    class _FailingQAChatModel(_FakeQAChatModel):
        def with_structured_output(self, schema: Any, **kwargs: Any) -> RunnableLambda:
            def _boom(_pv: Any) -> Any:
                raise RuntimeError("401 invalid api key")
            return RunnableLambda(_boom)

    err_ans = answer_repo_question(
        "Explain this repo",
        r2,
        r2.context_index,
        chat_model=_FailingQAChatModel(structured_result=None),
        llm_label="gemini:gemini-3.8-flash",
    )
    assert not err_ans.used_llm
    assert "401 invalid api key" in err_ans.llm_error

    # Per-finding explanation (deterministic + LLM structured)
    target_finding = r1.findings[0]
    det_exp = explain_finding(target_finding, r1, r1.context_index, chat_model=None)
    assert not det_exp.used_llm
    assert target_finding.file in det_exp.summary
    assert det_exp.remediation_steps

    llm_exp_model = _FakeQAChatModel(
        structured_result=FindingExplanation(
            finding_id=target_finding.id,
            summary="DEBUG=True exposes tracebacks in production.",
            risk_impact="Attackers can read stack frames and env hints.",
            remediation_steps=["Set DEBUG = False or read from an env var."],
            suggested_patch="DEBUG = os.getenv('DEBUG', 'false').lower() == 'true'",
        )
    )
    llm_exp = explain_finding(
        target_finding,
        r1,
        r1.context_index,
        chat_model=llm_exp_model,
        llm_label="openrouter:openai/gpt-4o-mini",
    )
    assert llm_exp.used_llm
    assert llm_exp.llm_model == "openrouter:openai/gpt-4o-mini"
    assert "tracebacks" in llm_exp.summary
    assert llm_exp.suggested_patch


def test_benchmark_suite_high_precision_and_recall() -> None:
    summary = run_benchmark(llm_provider="none")
    assert summary.total_repos == 10
    assert summary.precision == 1.0
    assert summary.recall >= 0.9
    assert summary.verdict_accuracy >= 0.9


def test_api_auth_quotas_qa_and_diff(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_AUTH_REQUIRED", "true")
    repo = tmp_path / "sample-app"
    repo.mkdir()
    (repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")

    app = create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        # Anonymous scan blocked when PREFLIGHT_AUTH_REQUIRED=true
        unauth = client.post("/api/scans", json={"target": str(repo), "llm_provider": "none"})
        assert unauth.status_code == 401

        reg = client.post("/api/auth/register", json={"email": "dev@example.com", "password": "secretpassword"})
        assert reg.status_code == 200
        token = reg.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        s1 = client.post(
            "/api/scans",
            headers=headers,
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        assert s1.status_code == 202
        j1 = s1.json()["job_id"]

        # Wait for j1 completion
        for _ in range(50):
            d1 = client.get(f"/api/scans/{j1}", headers=headers).json()
            if d1["job"]["status"] == "done":
                break
            time.sleep(0.1)
        assert d1["job"]["status"] == "done"

        qa = client.post(
            f"/api/scans/{j1}/ask",
            headers=headers,
            json={"question": "Why did DEBUG flag?", "llm_provider": "none"},
        )
        assert qa.status_code == 200
        assert "app.py" in qa.json()["answer"]

        first_finding_id = d1["report"]["findings"][0]["id"]
        exp = client.post(
            f"/api/scans/{j1}/findings/{first_finding_id}/explain",
            headers=headers,
            json={"llm_provider": "none"},
        )
        assert exp.status_code == 200
        assert exp.json()["finding_id"] == first_finding_id
        assert exp.json()["remediation_steps"]

        # Create second scan after fixing DEBUG and diff against j1
        (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
        s2 = client.post(
            "/api/scans",
            headers=headers,
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        j2 = s2.json()["job_id"]
        for _ in range(50):
            d2 = client.get(f"/api/scans/{j2}", headers=headers).json()
            if d2["job"]["status"] == "done":
                break
            time.sleep(0.1)

        diff = client.get(f"/api/scans/{j2}/diff/{j1}", headers=headers)
        assert diff.status_code == 200
        assert diff.json()["score_delta"] > 0

        wf = client.get("/api/ci-workflow")
        assert wf.status_code == 200
        assert "preflight-audit" in wf.json()["yaml"]

        llm_st = client.get("/api/llm/status")
        assert llm_st.status_code == 200
        assert "configured" in llm_st.json()

        # Verify free plan quota enforcement (exhaust remaining scans)
        limit = PLAN_LIMITS["free"]["scans_per_month"]
        for _ in range(limit - 2):
            r = client.post(
                "/api/scans",
                headers=headers,
                json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
            )
            assert r.status_code == 202
        over = client.post(
            "/api/scans",
            headers=headers,
            json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
        )
        assert over.status_code == 429
