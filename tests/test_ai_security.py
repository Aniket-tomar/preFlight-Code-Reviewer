"""Tests for Ask AI / Explain security: 5 rpm rate limit, monthly quota, cache, token cap, and ownership."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import RunnableLambda

import preflight.api as api_mod
from preflight.auth import PLAN_LIMITS
from preflight.llm import LLMConfig, build_chat_model
from preflight.qa import QAAnswer


class _FakeAskModel(BaseChatModel):
    @property
    def _llm_type(self) -> str:
        return "fake-ask"

    def _generate(self, messages: list[Any], stop: list[str] | None = None, **kwargs: Any) -> ChatResult:
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="ok"))])

    def with_structured_output(self, schema: Any, **kwargs: Any) -> RunnableLambda:
        return RunnableLambda(
            lambda _pv: QAAnswer(
                answer="Grounded test answer.",
                referenced_files=["app.py"],
                related_rules=[],
                used_llm=True,
            )
        )


def _create_completed_scan(client: TestClient, repo: Path, headers: dict[str, str]) -> str:
    res = client.post(
        "/api/scans",
        headers=headers,
        json={"target": str(repo), "llm_provider": "none", "run_external_tools": False},
    )
    assert res.status_code == 202
    job_id = res.json()["job_id"]
    for _ in range(50):
        d = client.get(f"/api/scans/{job_id}", headers=headers).json()
        if d["job"]["status"] == "done":
            return job_id
        time.sleep(0.1)
    raise AssertionError("Scan did not complete in time")


def test_ask_ai_5_rpm_limit_and_max_length_and_ownership(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_AI_RATE_LIMIT_PER_MIN", "5")
    repo = tmp_path / "ask-repo"
    repo.mkdir()
    (repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")

    app = api_mod.create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        reg = client.post("/api/auth/register", json={"email": "owner@example.com", "password": "password123"})
        headers = {"Authorization": f"Bearer {reg.json()['token']}"}
        job_id = _create_completed_scan(client, repo, headers)

        # Separate unauthenticated client (no cookie jar) cannot access or query another user's job
        with TestClient(app) as anon_client:
            assert anon_client.get(f"/api/scans/{job_id}").status_code == 404
            assert anon_client.post(
                f"/api/scans/{job_id}/ask",
                json={"question": "How does this work?", "llm_provider": "none"},
            ).status_code == 404

        # Prompt > 1000 chars rejected with 422
        too_long = client.post(
            f"/api/scans/{job_id}/ask",
            headers=headers,
            json={"question": "x" * 1001, "llm_provider": "none"},
        )
        assert too_long.status_code == 422

        # Remaining 3 requests allowed within 1 minute (5 total incl. anon + 422); 6th blocked with 429
        for i in range(3):
            r = client.post(
                f"/api/scans/{job_id}/ask",
                headers=headers,
                json={"question": f"Question {i}?", "llm_provider": "none"},
            )
            assert r.status_code == 200
        blocked = client.post(
            f"/api/scans/{job_id}/ask",
            headers=headers,
            json={"question": "Question 6?", "llm_provider": "none"},
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_ask_ai_monthly_quota_cache_and_byok_bypass(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("PREFLIGHT_AI_RATE_LIMIT_PER_MIN", "0")
    monkeypatch.setattr(
        api_mod,
        "build_chat_model",
        lambda provider="auto", model="", api_key="", max_output_tokens=700: (
            LLMConfig(provider="gemini", model="gemini-3.8-flash"),
            _FakeAskModel(),
        ),
    )

    repo = tmp_path / "quota-repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    app = api_mod.create_app(data_dir=tmp_path / "data")
    with TestClient(app) as client:
        guest = client.post("/api/auth/guest").json()
        headers = {"Authorization": f"Bearer {guest['token']}"}
        job_id = _create_completed_scan(client, repo, headers)

        guest_limit = PLAN_LIMITS["guest"]["ai_calls_per_month"]
        # Repeat identical question twice -> only counts as 1 AI call due to cache!
        r1 = client.post(f"/api/scans/{job_id}/ask", headers=headers, json={"question": "Explain app.py"})
        r2 = client.post(f"/api/scans/{job_id}/ask", headers=headers, json={"question": "Explain app.py"})
        assert r1.status_code == 200
        assert r2.status_code == 200

        me = client.get("/api/auth/me", headers=headers).json()
        assert me["usage"]["ai_used"] == 1
        assert me["usage"]["ai_limit"] == guest_limit

        # Exhaust remaining server-key AI quota with distinct questions
        for i in range(guest_limit - 1):
            resp = client.post(
                f"/api/scans/{job_id}/ask",
                headers=headers,
                json={"question": f"Distinct question #{i}"},
            )
            assert resp.status_code == 200

        over = client.post(
            f"/api/scans/{job_id}/ask",
            headers=headers,
            json={"question": "One question too many"},
        )
        assert over.status_code == 429

        # User-supplied BYOK key still works without touching server quota
        byok = client.post(
            f"/api/scans/{job_id}/ask",
            headers=headers,
            json={"question": "Allowed with my own key", "llm_api_key": "AIza-user-key"},
        )
        assert byok.status_code == 200


def test_build_chat_model_sets_output_token_cap(monkeypatch: Any) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai-key")
    resolved = build_chat_model(provider="openai", max_output_tokens=700)
    assert resolved is not None
    _, model = resolved
    assert getattr(model, "max_tokens", None) == 700
