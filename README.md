# Preflight — Code-to-Live Pre-Ship Auditor

Preflight turns fast-moving or AI-generated ("vibe-coded") repositories into production-ready software by combining three layers in one pipeline:

1. **Functional Repo Map (`ARCHITECTURE.md`):** Groups files by what they work on together (Auth, API Routes, Database, Config/Infra, Frontend, Core Logic), extracts AST symbols & HTTP endpoints, and highlights missing production essentials (`Dockerfile`, `.env.example`, tests, `/health`).
2. **Deterministic + Vibe-Bug Audit:** Runs built-in AST security rules, secret scanning, dependency pinning checks, production-readiness rules (`DEBUG=True`, wildcard CORS, missing HTTP timeouts, SQLite in prod, empty `catch`, missing auth rate limits), and auto-integrates `gitleaks`, `semgrep`, `bandit`, `pip-audit`, or `npm audit` when installed. Optional BYOK **LangChain** reasoning (`GEMINI_API_KEY`, `OPENAI_API_KEY`, or `OLLAMA_HOST`) triages false positives with structured Pydantic outputs and checks logic against your `--context`. Each scan writes to its own `<repo-name>-report/` folder.
3. **Authorized Code-to-Live Verification:** Strictly gated by **domain ownership verification** (DNS `TXT` at `_preflight-verify.<host>` or `/.well-known/preflight-verify.txt`, or explicit `--allow-localhost`), safely checks exposed `.env`/`.git`, security headers, live CORS reflection, client JS bundle secret leaks, and whether routes discovered in code enforce auth live.

## Quick Start

```bash
uv sync --extra dev
uv run preflight scan ./my-project
```

### Generate Functional Architecture Docs Only
```bash
uv run preflight docs https://github.com/owner/repo -o ARCHITECTURE.md
```

### Authorized Live-Site Verification
```bash
# 1. Generate your domain verification token
uv run preflight verify-token https://staging.example.com

# 2. Scan code + verify live deployment together
uv run preflight scan ./my-project --live-url https://staging.example.com
```

### Optional BYOK LLM Triage
Set `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `OLLAMA_HOST` and run `preflight scan` (or disable with `--llm none`).

## Phase 2: FastAPI Backend + Next.js Dashboard

```bash
# Terminal 1: Start the FastAPI backend
uv run preflight serve --port 8000

# Terminal 2: Start the Next.js dashboard
cd web
npm install
npm run dev
```

Open `http://localhost:3000` to upload `.zip` archives, scan GitHub URLs or local directories, generate ownership verification tokens, and inspect interactive reports.

## Phase 3: Q&A, Scan Diff, Benchmark & Docker

```bash
# Run the 10-repo Precision / Recall benchmark
uv run preflight benchmark

# Compare two scans and print PR review markdown
uv run preflight diff old-report/report.json new-report/report.json

# Generate a GitHub Actions CI gate workflow
uv run preflight ci-init --fail-under 75

# Deploy Redis + Worker + FastAPI + Next.js with Docker Compose
docker compose up --build
```

## Phase 4: PDF Export, Redis Worker & Billing
- Every scan now exports `REPORT.pdf` alongside `REPORT.md`, `ARCHITECTURE.md`, `report.json`, and `report.html`.
- Set `PREFLIGHT_REDIS_URL=redis://127.0.0.1:6379/0` and run `uv run preflight worker` to offload scans from FastAPI to background worker processes.
- Upgrade flow (`free` -> `pro`) supports Stripe (`STRIPE_SECRET_KEY`, `STRIPE_PRO_PRICE_ID`, `STRIPE_WEBHOOK_SECRET`), Razorpay (`RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`), or `PREFLIGHT_BILLING_MODE=sandbox` for local testing.
