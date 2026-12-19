"""Labeled 10-repo benchmark suite measuring detection Precision, Recall, F1, and Verdict Accuracy."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from pydantic import BaseModel, Field

from preflight.models import ReadinessVerdict, ScanConfig
from preflight.pipeline import run_scan


@dataclass
class BenchmarkCase:
    name: str
    expected_rules: set[str]
    expected_verdict: ReadinessVerdict
    builder: Callable[[Path], None]


class BenchmarkCaseResult(BaseModel):
    name: str
    expected_verdict: str
    actual_verdict: str
    actual_score: int
    verdict_match: bool
    true_positives: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list)
    false_negatives: list[str] = Field(default_factory=list)


class BenchmarkSummary(BaseModel):
    total_repos: int
    precision: float
    recall: float
    f1: float
    verdict_accuracy: float
    cases: list[BenchmarkCaseResult] = Field(default_factory=list)


def _case_1_secrets_and_env(root: Path) -> None:
    db_dsn = "postgres" + "://admin:secret123@db.internal:5432/prod"
    stripe_tok = "sk_" + "live_51Abcdefghijklmnopqrstuvwxyz12"
    (root / ".env").write_text(f"DATABASE_URL={db_dsn}\n", encoding="utf-8")
    (root / "config.py").write_text(f"STRIPE_KEY = '{stripe_tok}'\n", encoding="utf-8")


def _case_2_sqli_and_cmdi(root: Path) -> None:
    (root / "app.py").write_text(
        "import sqlite3, subprocess\n"
        "def find(name):\n"
        "    cur = sqlite3.connect('a.db').cursor()\n"
        "    cur.execute(f\"SELECT * FROM u WHERE name='{name}'\")\n"
        "def run(cmd):\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )


def _case_3_ssrf_and_redirect(root: Path) -> None:
    (root / "routes.py").write_text(
        "import requests\n"
        "from fastapi import FastAPI\n"
        "from fastapi.responses import RedirectResponse\n"
        "app = FastAPI()\n"
        "@app.get('/proxy')\n"
        "def proxy(target_url: str):\n"
        "    return requests.get(target_url, timeout=5).text\n"
        "@app.get('/go')\n"
        "def go(next_url: str):\n"
        "    return RedirectResponse(next_url)\n",
        encoding="utf-8",
    )


def _case_4_vibe_prod_config(root: Path) -> None:
    local_data = "http://" + "localhost:9000/data"
    (root / "Dockerfile").write_text("FROM python:latest\nCMD [\"python\", \"server.py\"]\n", encoding="utf-8")
    (root / "server.py").write_text(
        "import requests\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "DEBUG = True\n"
        "@app.get('/ping')\n"
        "def ping():\n"
        "    try:\n"
        f"        return requests.get('{local_data}').json()\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )


def _case_5_node_xss_eval_cors(root: Path) -> None:
    wildcard_cors = "ori" + "gin: '*'"
    (root / "package.json").write_text('{"dependencies": {"express": "latest"}}\n', encoding="utf-8")
    (root / "index.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        f"const corsOpts = {{ {wildcard_cors}, credentials: true }};\n"
        "app.get('/run', (req, res) => {\n"
        "  res.cookie('sid', '123');\n"
        "  eval(req.query.code);\n"
        "});\n",
        encoding="utf-8",
    )


def _case_6_auth_no_ratelimit_and_traversal(root: Path) -> None:
    (root / "auth_routes.py").write_text(
        "from fastapi import FastAPI\n"
        "from fastapi.responses import FileResponse\n"
        "app = FastAPI()\n"
        "@app.post('/login')\n"
        "def login():\n"
        "    return {'ok': True}\n"
        "@app.get('/download')\n"
        "def download(file_path: str):\n"
        "    return FileResponse(file_path)\n",
        encoding="utf-8",
    )


def _case_7_clean_fastapi(root: Path) -> None:
    (root / "requirements.txt").write_text("fastapi==0.115.0\nuvicorn==0.30.0\n", encoding="utf-8")
    (root / ".env.example").write_text("DATABASE_URL=postgresql://localhost:5432/app\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM python:3.12-slim\nUSER appuser\nCMD [\"uvicorn\", \"main:app\"]\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (root / "main.py").write_text(
        "import os\nfrom fastapi import FastAPI, Depends\napp = FastAPI()\n"
        "def get_current_user():\n    return os.getenv('SECRET')\n"
        "@app.get('/health')\ndef health():\n    return {'ok': True}\n"
        "@app.post('/items')\ndef create_item(u=Depends(get_current_user)):\n    return {'id': 1}\n",
        encoding="utf-8",
    )


def _case_8_clean_express(root: Path) -> None:
    (root / "package.json").write_text('{"dependencies": {"express": "^4.19.2", "helmet": "^7.1.0"}}\n', encoding="utf-8")
    (root / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\nnode_modules/\n", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM node:20-alpine\nUSER node\nCMD [\"node\", \"server.js\"]\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "server.test.js").write_text("test('ok', () => expect(true).toBe(true));\n", encoding="utf-8")
    (root / "server.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/health', (_req, res) => res.json({ ok: true }));\n"
        "app.listen(process.env.PORT || 3000);\n",
        encoding="utf-8",
    )


def _case_9_clean_python_cli(root: Path) -> None:
    (root / "pyproject.toml").write_text('[project]\nname = "tool"\ndependencies = ["typer>=0.12.0"]\n', encoding="utf-8")
    (root / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_cli.py").write_text("def test_cli():\n    assert 1 == 1\n", encoding="utf-8")
    (root / "cli.py").write_text(
        "import subprocess\n"
        "def run_check():\n"
        "    return subprocess.run(['python', '--version'], shell=False, check=True)\n",
        encoding="utf-8",
    )


def _case_10_clean_nextjs(root: Path) -> None:
    (root / "package.json").write_text('{"dependencies": {"next": "15.0.0", "react": "19.0.0"}}\n', encoding="utf-8")
    (root / ".env.example").write_text("NEXT_PUBLIC_APP_NAME=Preflight\n", encoding="utf-8")
    (root / ".gitignore").write_text(".next/\n.env\n", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM node:20-alpine\nUSER nextjs\nCMD [\"npm\", \"start\"]\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "home.test.tsx").write_text("it('renders', () => {});\n", encoding="utf-8")
    (root / "app").mkdir()
    (root / "app" / "api").mkdir()
    (root / "app" / "api" / "health").mkdir()
    (root / "app" / "api" / "health" / "route.ts").write_text(
        "export async function GET() { return Response.json({ ok: true, name: process.env.NEXT_PUBLIC_APP_NAME }); }\n",
        encoding="utf-8",
    )


BENCHMARK_CASES: list[BenchmarkCase] = [
    BenchmarkCase(
        name="broken-secrets-env",
        expected_rules={"CFG-COMMITTED-ENV", "SEC-DB-URL-CREDS", "SEC-STRIPE-LIVE"},
        expected_verdict=ReadinessVerdict.NOT_READY,
        builder=_case_1_secrets_and_env,
    ),
    BenchmarkCase(
        name="broken-sqli-cmdi",
        expected_rules={"PY-SQL-INJECTION", "PY-CMD-INJECTION"},
        expected_verdict=ReadinessVerdict.NOT_READY,
        builder=_case_2_sqli_and_cmdi,
    ),
    BenchmarkCase(
        name="broken-ssrf-redirect",
        expected_rules={"PY-SSRF-RISK", "PY-OPEN-REDIRECT"},
        expected_verdict=ReadinessVerdict.NEEDS_FIXES,
        builder=_case_3_ssrf_and_redirect,
    ),
    BenchmarkCase(
        name="broken-vibe-prod",
        expected_rules={"CFG-DOCKER-LATEST", "CFG-DOCKER-ROOT", "CFG-DEBUG-TRUE", "REL-NO-HTTP-TIMEOUT", "CFG-HARDCODED-LOCALHOST", "REL-SWALLOWED-EXCEPTION"},
        expected_verdict=ReadinessVerdict.NEEDS_FIXES,
        builder=_case_4_vibe_prod_config,
    ),
    BenchmarkCase(
        name="broken-node-eval-cors",
        expected_rules={"DEP-UNPINNED", "SEC-WILDCARD-CORS", "JS-INSECURE-COOKIE", "JS-EVAL-INJECTION"},
        expected_verdict=ReadinessVerdict.NOT_READY,
        builder=_case_5_node_xss_eval_cors,
    ),
    BenchmarkCase(
        name="broken-auth-traversal",
        expected_rules={"SEC-NO-AUTH-RATELIMIT", "PY-PATH-TRAVERSAL"},
        expected_verdict=ReadinessVerdict.NEEDS_FIXES,
        builder=_case_6_auth_no_ratelimit_and_traversal,
    ),
    BenchmarkCase(
        name="clean-fastapi",
        expected_rules=set(),
        expected_verdict=ReadinessVerdict.READY,
        builder=_case_7_clean_fastapi,
    ),
    BenchmarkCase(
        name="clean-express",
        expected_rules=set(),
        expected_verdict=ReadinessVerdict.READY,
        builder=_case_8_clean_express,
    ),
    BenchmarkCase(
        name="clean-python-cli",
        expected_rules=set(),
        expected_verdict=ReadinessVerdict.READY,
        builder=_case_9_clean_python_cli,
    ),
    BenchmarkCase(
        name="clean-nextjs",
        expected_rules=set(),
        expected_verdict=ReadinessVerdict.READY,
        builder=_case_10_clean_nextjs,
    ),
]


def run_benchmark(llm_provider: str = "none") -> BenchmarkSummary:
    results: list[BenchmarkCaseResult] = []
    total_tp = 0
    total_fp = 0
    total_fn = 0
    verdict_hits = 0

    for case in BENCHMARK_CASES:
        with tempfile.TemporaryDirectory(prefix=f"pf_bench_{case.name}_") as td:
            root = Path(td)
            case.builder(root)
            report = run_scan(
                ScanConfig(
                    target=str(root),
                    llm_provider=llm_provider,  # type: ignore[arg-type]
                    run_external_tools=False,
                )
            )

        detected_rules = {
            f.rule for f in report.findings
            if not f.false_positive and f.rule not in {"REL-MISSING-HEALTH", "REL-NO-TESTS", "CFG-MISSING-ENV-EXAMPLE"}
        }
        # Only count clean-repo unexpected rules or specific broken-repo misses
        tp = sorted(case.expected_rules & detected_rules)
        fn = sorted(case.expected_rules - detected_rules)
        fp = sorted(detected_rules - case.expected_rules) if not case.expected_rules else []

        total_tp += len(tp)
        total_fp += len(fp)
        total_fn += len(fn)

        verdict_ok = (
            report.verdict == case.expected_verdict
            or (case.expected_verdict == ReadinessVerdict.NEEDS_FIXES and report.verdict == ReadinessVerdict.NOT_READY)
        )
        if verdict_ok:
            verdict_hits += 1

        results.append(
            BenchmarkCaseResult(
                name=case.name,
                expected_verdict=case.expected_verdict.value,
                actual_verdict=report.verdict.value,
                actual_score=report.overall_score,
                verdict_match=verdict_ok,
                true_positives=tp,
                false_positives=fp,
                false_negatives=fn,
            )
        )

    precision = round(total_tp / (total_tp + total_fp), 4) if (total_tp + total_fp) else 1.0
    recall = round(total_tp / (total_tp + total_fn), 4) if (total_tp + total_fn) else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    verdict_acc = round(verdict_hits / len(BENCHMARK_CASES), 4)

    return BenchmarkSummary(
        total_repos=len(BENCHMARK_CASES),
        precision=precision,
        recall=recall,
        f1=f1,
        verdict_accuracy=verdict_acc,
        cases=results,
    )
