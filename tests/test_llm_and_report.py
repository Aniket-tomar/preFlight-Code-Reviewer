"""Tests for BYOK LLM triage and report bundle generation."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from preflight.llm import LLMTarget, triage_findings
from preflight.models import Category, Finding, ScanConfig, Severity
from preflight.pipeline import run_scan
from preflight.report import write_report_bundle


def test_llm_triage_marks_false_positive_and_updates_fix(tmp_path: Path) -> None:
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

    def handler(request: httpx.Request) -> httpx.Response:
        body = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "decisions": [
                                    {
                                        "id": "PF-12345",
                                        "false_positive": True,
                                        "false_positive_reason": "Placeholder test string",
                                        "adjusted_severity": None,
                                        "improved_fix": "No action needed.",
                                    }
                                ]
                            }
                        )
                    }
                }
            ]
        }
        return httpx.Response(200, json=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    target = LLMTarget(
        provider="gemini",
        base_url="https://example.invalid/chat/completions",
        api_key="dummy",
        model="gemini-3.8-flash",
    )
    updated = triage_findings(target, tmp_path, [finding], client=client)
    assert updated[0].false_positive is True
    assert updated[0].false_positive_reason == "Placeholder test string"


def test_write_report_bundle_outputs_all_formats(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "main.py").write_text("DEBUG = True\n", encoding="utf-8")

    report = run_scan(ScanConfig(target=str(proj), llm_provider="none", run_external_tools=False))
    out_dir = tmp_path / "out"
    paths = write_report_bundle(report, out_dir)

    assert paths["json"].is_file()
    assert paths["markdown"].is_file()
    assert paths["architecture"].is_file()
    assert paths["html"].is_file()
    assert "Preflight Pre-Ship Report" in paths["html"].read_text(encoding="utf-8")
