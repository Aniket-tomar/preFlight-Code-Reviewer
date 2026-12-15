# Preflight — Pre-Ship Code, Architecture & Live-Site Verifier

## Vision
Preflight is a **Code-to-Live Pre-Ship Auditor** designed to turn AI-generated ("vibe-coded") and fast-moving projects into production-ready software.

Unlike a generic AI chat prompt ("find bugs in my code"):
1. **Understand (Functional Repo Map):** Groups files by subsystem/capability (Auth, API Routes, Database, Config/Infra, Frontend, Core Logic), extracts symbols and routes deterministically via AST/parsers, and generates `ARCHITECTURE.md`.
2. **Verify Code (Deterministic First, LLM Second):** Runs real static rules, secret scanners, dependency audits, and "works locally, fails in prod" checks first. An optional BYOK **LangChain** reasoning layer (Gemini / OpenAI / Ollama) triages findings, spots cross-file logic mismatches against user `--context`, and writes fixes. Every scan writes into an isolated `<repo-name>-report/` directory.
3. **Verify Live Deployment (Authorized Grey-Box Prober):** Uses the routes discovered from the codebase to run safe, read-only probes against a staging/deployed URL — **strictly gated by domain ownership verification** (DNS TXT or `/.well-known/preflight-verify.txt`) or explicit `--allow-localhost`.

## Architecture Rules (Keep Complexity Linear)
1. **Fixed Data Contract:** All components communicate through Pydantic models in `src/preflight/models.py`.
2. **Never Execute Scanned Code:** Ingested repos are parsed statically only. No `import`, `eval`, or running user scripts.
3. **Pluggable Check Registry:** Each check category lives in its own file under `src/preflight/checks/` and returns `list[Finding]`.
4. **Tool-First, LLM-Optional:** Every scan works offline/deterministically with `--llm none`. LLM is strictly an enhancement layer.
5. **Untrusted Input Boundary:** Repo contents and code comments are wrapped as untrusted data in LLM prompts; structured JSON output is validated with Pydantic.
6. **Authorized Non-Destructive Live Probing:** Remote URLs require verified ownership tokens before sending any HTTP probe; only read-only `GET`/`HEAD`/`OPTIONS` checks are used.
7. **UI-Ready Pipeline:** `src/preflight/pipeline.py` exposes clean Python functions (`run_scan`) so FastAPI + Next.js can wrap it later with zero rewrite.

## Build Phases
- **v1 (Current):** Core Python Engine + CLI + `REPORT.md` / `ARCHITECTURE.md` / `report.json` / `report.html` + Benchmark/Test Suite.
- **v2 (Next):** FastAPI async API + Redis job queue + Next.js web dashboard + GitHub OAuth / PR bot.
