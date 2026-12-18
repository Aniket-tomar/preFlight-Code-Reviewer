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
- **v1:** Core Python Engine + CLI + `REPORT.md` / `ARCHITECTURE.md` / `report.json` / `report.html` + Benchmark/Test Suite.
- **v2:** FastAPI async API + Redis job queue + Next.js web dashboard + GitHub OAuth / PR bot + Auth/Billing/Monitors.
- **Production Hardening & Deployment (Current):**
  - **Worker Isolation & Timeouts (`src/preflight/sandbox.py`, `src/preflight/queue.py`):** Each scan executes inside a locked-down subprocess (`PREFLIGHT_WORKER_ISOLATION=subprocess`) or short-lived Docker container (`container`) with stripped app/DB/billing secrets, POSIX `RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_FSIZE` limits, non-root UID (`10001`), read-only filesystem guards outside the scan temp/report directory, and `SandboxNetworkPolicy` (`PREFLIGHT_SANDBOX_EGRESS_MODE=llm-only`) restricting outbound sockets to LLM provider hosts. Global scan timeouts (`PREFLIGHT_SCAN_TIMEOUT_SECONDS`) kill the entire descendant process group (`kill_process_tree`) on expiry.
  - **Source Deletion & Retention (`src/preflight/ingest.py`, `src/preflight/qa.py`, `src/preflight/retention.py`):** Uploaded archives and cloned repos are deleted immediately after each scan; `context_index.json` retains only metadata and redacted finding snippets rather than full source code. `purge_expired_reports()` (CLI `preflight purge-reports`, worker periodic loop, and `POST /api/admin/retention`) cleans up expired reports, orphan uploads, and expired sessions.
  - **Database & Queue Scaling (`src/preflight/db.py`, `src/preflight/job_store.py`, `src/preflight/queue.py`):** Dual SQLite WAL / PostgreSQL (`DATABASE_URL` with `connect_timeout=5`) for jobs, users, encrypted tokens, monitors, and `report_artifacts` BLOB/BYTEA storage; Redis (`PREFLIGHT_REDIS_URL`) powers the async scan queue, transient `.zip` upload staging (deleted immediately on worker pickup), and distributed sliding-window rate limits so API and Worker scale in separate containers without shared disk.
  - **Observability (`src/preflight/observability.py`, `src/preflight/api.py`):** Structured JSON logging with credential redaction, Sentry SDK hooks (`SENTRY_DSN`, `before_send` scrubbing), `GET /health` & `GET /api/health` (DB + Redis checks), and `GET /metrics` (JSON + Prometheus format tracking scan duration, failures, timeouts, and LLM tokens used).
  - **Self-Hardening & Threat Model (`docs/SECURITY.md`):** CORS locked to `PREFLIGHT_CORS_ORIGINS`/`PREFLIGHT_FRONTEND_URL`, auto-`Secure` `HttpOnly` cookies, Redis-backed/in-memory sliding-window rate limits (API, Auth, AI), SSRF URL guards, production local-target blocking (`PREFLIGHT_ALLOW_LOCAL_TARGETS=false`), streaming upload + zip-bomb byte/ratio checks, exact dependency pinning in `pyproject.toml`/`uv.lock`, and threat-model notes for zip bombs, prompt injection, and token theft.
  - **Deployment & CI (`Dockerfile`, `Dockerfile.worker`, `web/Dockerfile`, `docker-compose.yml`, `render.yaml`, `docs/DEPLOY.md`, `.github/workflows/ci.yml`):** Multi-stage non-root Docker images for API, Worker, and Web; Railway/Render deployment guide (API + worker + managed Postgres + Redis) and env var reference; GitHub Actions CI running `ruff`, `pytest`, and Next.js lint/typecheck.
