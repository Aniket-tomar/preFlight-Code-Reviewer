# Deploying Preflight

## Option 1: Fastest Cloud Split (Vercel Frontend + Render Backend)

### 1. Deploy the Backend (`api`, `worker`, Postgres, Redis)
1. Push this repo to GitHub.
2. On Render, create a **Blueprint** pointing to `render.yaml` (or deploy `Dockerfile` on any container host like Fly.io / Railway).
3. Set environment variables on `preflight-api`:
   - `PREFLIGHT_CORS_ORIGINS`: `https://<your-app>.vercel.app`
   - `PREFLIGHT_FRONTEND_URL`: `https://<your-app>.vercel.app`
   - `OPENROUTER_API_KEY` (or `GEMINI_API_KEY` / `OPENAI_API_KEY`)
   - `GITHUB_CLIENT_ID` & `GITHUB_CLIENT_SECRET` (optional OAuth; callback URL: `https://<api-host>/api/auth/github/callback`)
   - `GITHUB_WEBHOOK_SECRET` (optional PR webhook bot)

### 2. Deploy the Frontend (`web/` on Vercel)
1. Import the repo in Vercel and set **Root Directory** to `web`.
2. Add environment variable:
   - `NEXT_PUBLIC_API_URL`: `https://<your-preflight-api-host>`
3. Deploy.

---

## Option 2: Single-Host Docker Compose

```bash
cp .env.example .env
# Fill in OPENROUTER_API_KEY / GITHUB_CLIENT_ID / etc.
docker compose up --build -d
```

- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000` (`/api/health`)

## Database Notes
- By default, Preflight stores jobs, users, and monitors in SQLite (`WAL` mode) at `$PREFLIGHT_DATA_DIR/jobs.db`.
- Set `DATABASE_URL=postgresql://...` to switch `JobStore`, `AuthStore`, and `MonitorStore` to PostgreSQL automatically.
