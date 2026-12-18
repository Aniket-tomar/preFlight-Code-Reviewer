"""Tests for LangChain LLM triage/review and per-repo report bundle generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import RunnableLambda

from preflight.llm import (
    ArchFindingItem,
    ArchReviewResponse,
    LLMConfig,
    TriageDecision,
    TriageResponse,
    build_chat_model,
    load_dotenv_defaults,
    review_architecture_and_intent,
    triage_findings,
)
from preflight.models import Category, FileGroup, FileSummary, Finding, RepoMap, ScanConfig, Severity
from preflight.pipeline import run_scan
from preflight.report import default_report_dir, extract_repo_name, write_report_bundle


class _FakeStructuredChatModel(BaseChatModel):
    """Minimal LangChain BaseChatModel stub supporting with_structured_output."""

    structured_result: Any

    @property
    def _llm_type(self) -> str:
        return "fake-structured"

    def _generate(self, messages: list[Any], stop: list[str] | None = None, **kwargs: Any) -> ChatResult:
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="ok"))])

    def with_structured_output(self, schema: Any, **kwargs: Any) -> RunnableLambda:
        return RunnableLambda(lambda _prompt_val: self.structured_result)


def test_langchain_triage_marks_false_positive_and_updates_fix(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 'not_a_real_secret'\n", encoding="utf-8")
    finding = Finding(
        id="PF-12345",
        category=Category.SECURITY,
        severity=Severity.HIGH,
        file="app.py",
        line_start=1,
        line_end=1,
        rule="SEC-HARDCODED-SECRET",
        title="Hardcoded Secret",
        message="Looks like a secret",
    )

    fake_llm = _FakeStructuredChatModel(
        structured_result=TriageResponse(
            decisions=[
                TriageDecision(
                    id="PF-12345",
                    false_positive=True,
                    false_positive_reason="Placeholder test string",
                    adjusted_severity=None,
                    improved_fix="No action needed.",
                    detailed_explanation="This string is a benign placeholder literal, not a live credential.",
                )
            ]
        )
    )
    updated = triage_findings(fake_llm, tmp_path, [finding])
    assert updated[0].false_positive is True
    assert updated[0].false_positive_reason == "Placeholder test string"
    assert updated[0].fix_suggestion == "No action needed."
    assert "benign placeholder" in updated[0].ai_explanation


def test_langchain_architecture_review_returns_findings(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text("def login():\n    return True\n", encoding="utf-8")
    repo_map = RepoMap(
        frameworks=["FastAPI"],
        groups={
            FileGroup.AUTH.value: [
                FileSummary(path="auth.py", language="Python", group=FileGroup.AUTH, lines=2)
            ]
        },
    )
    fake_llm = _FakeStructuredChatModel(
        structured_result=ArchReviewResponse(
            executive_summary="Auth module always returns True without password check.",
            findings=[
                ArchFindingItem(
                    file="auth.py",
                    line=1,
                    category=Category.SECURITY,
                    severity=Severity.CRITICAL,
                    title="Auth Bypass in login()",
                    message="login() unconditionally returns True.",
                    fix_suggestion="Verify password hash before issuing session.",
                )
            ],
        )
    )
    summary, arch_findings = review_architecture_and_intent(
        fake_llm,
        LLMConfig(provider="gemini", model="gemini-3.8-flash"),
        tmp_path,
        repo_map,
        context_text="Secure user login API",
    )
    assert "always returns True" in summary
    assert len(arch_findings) == 1
    assert arch_findings[0].source == "llm:langchain-gemini"


def test_per_repo_report_folder_naming(tmp_path: Path, monkeypatch: Any) -> None:
    assert extract_repo_name("https://github.com/octocat/hello-world.git") == "hello-world"
    assert extract_repo_name("/tmp/my-cool-app.zip") == "my-cool-app"
    assert extract_repo_name("https://staging.example.com") == "staging.example.com"
    assert default_report_dir("https://github.com/octocat/hello-world") == Path("hello-world-report")

    proj = tmp_path / "my-vibe-app"
    proj.mkdir()
    (proj / "main.py").write_text("DEBUG = True\n", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    report = run_scan(ScanConfig(target=str(proj), llm_provider="none", run_external_tools=False))
    paths = write_report_bundle(report)

    expected_dir = (tmp_path / "my-vibe-app-report").resolve()
    assert expected_dir.is_dir()
    assert paths["json"].resolve() == expected_dir / "report.json"
    assert paths["markdown"].is_file()
    assert paths["architecture"].is_file()
    assert paths["html"].is_file()
    assert "Preflight Pre-Ship Report" in paths["html"].read_text(encoding="utf-8")


def test_build_chat_model_explicit_auto_and_dotenv(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    assert build_chat_model("auto") is None

    oa = build_chat_model("auto", api_key="sk-test-openai-key")
    assert oa is not None
    assert oa[0].provider == "openai"
    assert oa[1].openai_api_key.get_secret_value() == "sk-test-openai-key"

    or_auto = build_chat_model("auto", api_key="sk-or-v1-test-openrouter-key")
    assert or_auto is not None
    assert or_auto[0].provider == "openrouter"
    assert or_auto[0].model == "openai/gpt-4o-mini"
    assert or_auto[1].openai_api_base == "https://openrouter.ai/api/v1"
    assert or_auto[1].openai_api_key.get_secret_value() == "sk-or-v1-test-openrouter-key"

    or_via_openai = build_chat_model("openai", model="google/gemini-2.5-flash", api_key="sk-or-v1-key2")
    assert or_via_openai is not None
    assert or_via_openai[0].provider == "openrouter"
    assert or_via_openai[0].model == "google/gemini-2.5-flash"

    gm = build_chat_model("auto", api_key="AIzaSyTestGeminiKey")
    assert gm is not None
    assert gm[0].provider == "gemini"

    env_file = tmp_path / ".env"
    env_file.write_text('OPENROUTER_API_KEY="sk-or-v1-from-dotenv"\n# comment\nOPENAI_API_KEY=\n', encoding="utf-8")
    load_dotenv_defaults(env_file)
    resolved = build_chat_model("auto")
    assert resolved is not None
    assert resolved[0].provider == "openrouter"
