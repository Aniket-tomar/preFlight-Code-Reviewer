# Preflight — Code-to-Live Pre-Ship Auditor

Preflight turns fast-moving or AI-generated ("vibe-coded") repositories into production-ready software by combining three layers in one pipeline:

1. **Functional Repo Map (`ARCHITECTURE.md`):** Groups files by what they work on together (Auth, API Routes, Database, Config/Infra, Frontend, Core Logic), extracts AST symbols & HTTP endpoints, and highlights missing production essentials (`Dockerfile`, `.env.example`, tests, `/health`).
2. **Deterministic + Vibe-Bug Audit:** Runs built-in AST security rules, secret scanning, dependency pinning checks, production-readiness rules (`DEBUG=True`, wildcard CORS, missing HTTP timeouts, SQLite in prod, empty `catch`, missing auth rate limits), and auto-integrates `gitleaks`, `semgrep`, `bandit`, `pip-audit`, or `npm audit` when installed. Optional BYOK LLM (`GEMINI_API_KEY`, `OPENAI_API_KEY`, or `OLLAMA_HOST`) triages false positives and checks logic against your `--context`.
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
