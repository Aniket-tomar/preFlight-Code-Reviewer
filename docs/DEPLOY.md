# Deploying Preflight

Preflight runs as four production components:
1. **Frontend (`web/`):** Next.js app (Vercel or `web/Dockerfile`).
2. **API (`Dockerfile`):** FastAPI server (`preflight serve --host 0.0.0.0 --port $PORT`).
3. **Worker (`Dockerfile.worker`):** Isolated Redis scan worker (`preflight worker`) running each scan in a locked-down subprocess with timeouts, resource limits, and scheduled report retention.
4. **Managed State:** PostgreSQL (`DATABASE_URL`) + Redis (`PREFLIGHT_REDIS_URL`).

---

## Option 1: Deploy on Render (Blueprint)

1. Push this repository to GitHub.
2. In Render, choose **New + -> Blueprint** and select this repository (`render.yaml` is at the repo root).
3. Render provisions:
   - `preflight-api` (`Dockerfile`, health check `/health`)
   - `preflight-worker` (`Dockerfile.worker`)
   - `preflight-redis` (managed Redis)
   - `preflight-db` (managed PostgreSQL)
4. Set the remaining sync-required secrets in the Render dashboard (`preflight-api` and `preflight-worker`):
   - `PREFLIGHT_CORS_ORIGINS=https://<your-frontend-domain>`
   - `PREFLIGHT_FRONTEND_URL=https://<your-frontend-domain>`
   - `PREFLIGHT_API_URL=https://<your-render-api-domain>`
   - `OPENROUTER_API_KEY` or `GEMINI_API_KEY` / `OPENAI_API_KEY`
   - `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET` (optional)
   - `SENTRY_DSN` (optional error tracking)
5. Deploy `web/` on Vercel (Root Directory: `web`, env var `NEXT_PUBLIC_API_URL=https://<your-render-api-domain>`).

---

## Option 2: Deploy on Railway

Create one Railway Project containing four services:

1. **Managed PostgreSQL:** Add a Railway PostgreSQL database plugin. Note its `DATABASE_URL`.
2. **Managed Redis:** Add a Railway Redis plugin. Note its `REDIS_URL`.
3. **API Service (`preflight-api`):**
   - Source: GitHub repo, Dockerfile Path: `Dockerfile`
   - Healthcheck Path: `/health`
   - Env vars:
     - `PREFLIGHT_ENV=production`
     - `PREFLIGHT_COOKIE_SECURE=true`
     - `PREFLIGHT_ALLOW_LOCAL_TARGETS=false`
     - `PREFLIGHT_AUTH_REQUIRED=true`
     - `DATABASE_URL=${{Postgres.DATABASE_URL}}`
     - `PREFLIGHT_REDIS_URL=${{Redis.REDIS_URL}}`
     - `PREFLIGHT_CORS_ORIGINS=https://<your-frontend-domain>`
     - `PREFLIGHT_FRONTEND_URL=https://<your-frontend-domain>`
     - `PREFLIGHT_API_URL=https://<your-railway-api-domain>`
     - `PREFLIGHT_ENCRYPTION_KEY=<32+ byte random secret>`
     - `PREFLIGHT_JWT_SECRET=<32+ byte random secret>`
4. **Worker Service (`preflight-worker`):**
   - Source: same GitHub repo, Dockerfile Path: `Dockerfile.worker`
   - Env vars:
     - `PREFLIGHT_ENV=production`
     - `PREFLIGHT_WORKER_ISOLATION=subprocess`
     - `PREFLIGHT_SANDBOX_EGRESS_MODE=llm-only`
     - `PREFLIGHT_SCAN_TIMEOUT_SECONDS=300`
     - `PREFLIGHT_SCAN_CPU_SECONDS=180`
     - `PREFLIGHT_SCAN_MEMORY_MB=1024`
     - `PREFLIGHT_REPORT_RETENTION_DAYS=30`
     - `DATABASE_URL=${{Postgres.DATABASE_URL}}`
     - `PREFLIGHT_REDIS_URL=${{Redis.REDIS_URL}}`
     - LLM keys (`GEMINI_API_KEY` / `OPENROUTER_API_KEY` / `OPENAI_API_KEY`) and `SENTRY_DSN`
5. **Cross-Container Storage (No Shared Disk Required):**
   - Uploaded `.zip` archives are transiently staged in Redis (`preflight:upload:<job_id>`) and deleted immediately when the worker picks up the job.
   - Completed report artifacts (`report.json`, `REPORT.md`, `REPORT.pdf`, `report.html`, `ARCHITECTURE.md`, `context_index.json`) are stored in PostgreSQL (`report_artifacts` table) as well as local disk so `preflight-api` serves results and downloads even without a shared filesystem volume.
6. **Frontend (`web/`):** Deploy on Vercel (Root Directory: `web`) or as a Railway service (`web/Dockerfile`) with `NEXT_PUBLIC_API_URL=https://<your-railway-api-domain>`.

---

## Option 3: Docker Compose (Self-Hosted / Staging)

```bash
cp .env.example .env
# Fill in secrets and LLM keys in .env
docker compose up --build -d
```

- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000` (`/health`, `/metrics`)
- Worker runs with `read_only: true`, `/tmp` tmpfs (`noexec,nosuid`), `cap_drop: [ALL]`, and `no-new-privileges:true`.

---

## Complete Environment Variable Reference

| Variable | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `PREFLIGHT_ENV` | Prod | `development` | Set to `production` to auto-enable secure cookies and disable local path scans |
| `DATABASE_URL` | Prod | SQLite (`jobs.db`) | PostgreSQL connection string (`postgresql://...`) |
| `PREFLIGHT_REDIS_URL` | Prod | Empty (in-process) | Redis URL (`redis://...`) for async scan queue and distributed rate limits |
| `PREFLIGHT_DATA_DIR` | No | `.preflight-data` | Base directory for reports, uploads, and SQLite DB |
| `PREFLIGHT_CORS_ORIGINS` | Prod | `PREFLIGHT_FRONTEND_URL` | Comma-separated allowed frontend origins (no `*`) |
| `PREFLIGHT_FRONTEND_URL` | Prod | `http://localhost:3000` | Canonical frontend URL for OAuth redirects and cookie policy |
| `PREFLIGHT_API_URL` | Prod | Request base URL | Canonical public API URL |
| `PREFLIGHT_AUTH_REQUIRED` | Prod | `false` | Require authentication on all scan/monitor endpoints |
| `PREFLIGHT_COOKIE_SECURE` | Prod | Auto (`true` in prod/HTTPS) | Force `Secure` flag on session cookie |
| `PREFLIGHT_COOKIE_SAMESITE` | No | `lax` (`none` if cross-site HTTPS) | Cookie `SameSite` attribute (`lax`, `strict`, `none`) |
| `PREFLIGHT_ALLOW_LOCAL_TARGETS` | No | `true` in dev, `false` in prod | Permit scanning server-local filesystem paths via API |
| `PREFLIGHT_ENCRYPTION_KEY` | Prod | Generated file key | Secret used for Fernet encryption of GitHub tokens |
| `PREFLIGHT_JWT_SECRET` | Prod | `PREFLIGHT_ENCRYPTION_KEY` | HS256 secret for signing session JWTs |
| `PREFLIGHT_WORKER_ISOLATION` | No | `subprocess` | `subprocess`, `container`, or `auto` |
| `PREFLIGHT_SANDBOX_EGRESS_MODE` | No | `llm-only` | `llm-only` restricts worker outbound sockets to LLM hosts |
| `PREFLIGHT_ALLOWED_EGRESS_HOSTS` | No | Empty | Extra comma-separated hostnames permitted in sandbox |
| `PREFLIGHT_SCAN_TIMEOUT_SECONDS` | No | `300` | Global scan timeout; kills child process tree on expiry |
| `PREFLIGHT_SCAN_CPU_SECONDS` | No | `180` | POSIX `RLIMIT_CPU` cap per scan subprocess |
| `PREFLIGHT_SCAN_MEMORY_MB` | No | `1024` | POSIX `RLIMIT_AS` memory cap (MB) per scan subprocess |
| `PREFLIGHT_SCAN_FSIZE_MB` | No | `128` | POSIX `RLIMIT_FSIZE` max file write size (MB) |
| `PREFLIGHT_REPORT_RETENTION_DAYS` | No | `30` | Days to retain finished scan reports (`0` disables) |
| `PREFLIGHT_RETENTION_INTERVAL_SECONDS` | No | `3600` | How often worker runs `purge_expired_reports` |
| `PREFLIGHT_RATE_LIMIT_PER_MIN` | No | `60` | Per-IP POST rate limit for scans/monitors/billing |
| `PREFLIGHT_AUTH_RATE_LIMIT_PER_MIN` | No | `15` | Per-IP POST rate limit for `/api/auth/*` |
| `PREFLIGHT_AI_RATE_LIMIT_PER_MIN` | No | `5` | Per-IP POST rate limit for `/ask` and `/explain` |
| `PREFLIGHT_LOG_FORMAT` | No | `json` | `json` (structured logs) or `text` |
| `PREFLIGHT_LOG_LEVEL` | No | `INFO` | Python log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `SENTRY_DSN` | No | Empty | Sentry DSN for API & worker exception tracking |
| `SENTRY_ENVIRONMENT` | No | `PREFLIGHT_ENV` | Sentry environment tag |
| `SENTRY_TRACES_SAMPLE_RATE` | No | `0.1` | Sentry performance trace sample rate (`0.0`–`1.0`) |
| `GEMINI_API_KEY` / `OPENROUTER_API_KEY` / `OPENAI_API_KEY` | No | Empty | Optional server-side LLM provider keys |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` / `GITHUB_WEBHOOK_SECRET` | No | Empty | GitHub OAuth & PR webhook secrets |
| `PREFLIGHT_BILLING_MODE` / `STRIPE_*` / `RAZORPAY_*` / `PREFLIGHT_ADMIN_KEY` | No | `coming_soon` | Billing mode (`coming_soon`, `live`, or non-prod `sandbox`), payment keys, and admin key |

### GitHub OAuth Setup
- Register a GitHub OAuth App with **Authorization callback URL** set to `https://<api-domain>/api/auth/github/callback`.
- Set `PREFLIGHT_FRONTEND_URL` on `preflight-api` to your exact frontend origin (for example `https://preflight-audit-vert.vercel.app`) so the popup callback redirects to `<frontend>/auth/github` and returns the session token safely.

---

## Post-Deploy Verification

1. `GET https://<api-host>/health` -> Expect `200 OK` with `"db_ok": true`, `"redis_ok": true`, `"isolation_mode": "subprocess"`.
2. `GET https://<api-host>/metrics` (or `?format=prometheus`) -> Verify scan/duration/failure/token counters.
3. Run a manual retention sweep anytime via CLI: `preflight purge-reports --retention-days 30`.
