# Preflight Pre-Ship Audit Report

- **Scan ID:** `scan-6f4bc89898`
- **Target:** `https://github.com/Aniket-tomar/canavas-to-code.git` (github)
- **Overall Score:** **69/100** (`NOT_READY`)
- **Tools Used:** npm-audit, preflight-ast-rules, preflight-deps, preflight-secrets, preflight-vibe-prod
- **LLM Layer:** `none`
- **Duration:** 83.11s

## Category Breakdown

| Category | Score | Critical | High | Medium | Low |
| :--- | :--- | :--- | :--- | :--- | :--- |
| security | **93/100** | 0 | 0 | 1 | 0 |
| reliability | **94/100** | 0 | 0 | 0 | 2 |
| config | **100/100** | 0 | 0 | 0 | 0 |
| dependencies | **0/100** | 2 | 6 | 9 | 0 |

## Top Priority Fixes (Quick Wins)

1. [CRITICAL] Vulnerable npm Package `cross-spawn` (critical) (`package-lock.json:1`) — Run `npm audit fix` or upgrade `cross-spawn` to a patched version.
1. [CRITICAL] Vulnerable npm Package `next` (critical) (`package-lock.json:1`) — Run `npm audit fix` or upgrade `next` to a patched version.
1. [HIGH] Vulnerable npm Package `brace-expansion` (high) (`package-lock.json:1`) — Run `npm audit fix` or upgrade `brace-expansion` to a patched version.
1. [HIGH] Vulnerable npm Package `js-yaml` (high) (`package-lock.json:1`) — Run `npm audit fix` or upgrade `js-yaml` to a patched version.
1. [HIGH] Vulnerable npm Package `sharp` (high) (`package-lock.json:1`) — Run `npm audit fix` or upgrade `sharp` to a patched version.

## Detailed Findings (20 active)

### [CRITICAL] Vulnerable npm Package `cross-spawn` (critical)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-CROSS-SPAWN` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `cross-spawn` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `cross-spawn` to a patched version.

### [CRITICAL] Vulnerable npm Package `next` (critical)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-NEXT` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `next` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `next` to a patched version.

### [HIGH] Vulnerable npm Package `brace-expansion` (high)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-BRACE-EXPANSION` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `brace-expansion` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `brace-expansion` to a patched version.

### [HIGH] Vulnerable npm Package `js-yaml` (high)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-JS-YAML` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `js-yaml` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `js-yaml` to a patched version.

### [HIGH] Vulnerable npm Package `sharp` (high)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-SHARP` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `sharp` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `sharp` to a patched version.

### [HIGH] Vulnerable npm Package `source-map-js` (high)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-SOURCE-MAP-JS` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `source-map-js` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `source-map-js` to a patched version.

### [HIGH] Vulnerable npm Package `undici` (high)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-UNDICI` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `undici` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `undici` to a patched version.

### [HIGH] Vulnerable npm Package `zod` (high)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-ZOD` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `zod` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `zod` to a patched version.

### [MEDIUM] State-Changing Route `POST /api/generate` Has No Apparent Auth Guard
- **Location:** `app/api/generate/route.js:5` | **Rule:** `SEC-UNPROTECTED-MUTATION-ROUTE` | **Source:** `static`
- **Issue:** No auth dependency or token check was detected inside `POST`.
- **Fix:** Verify whether this endpoint requires authentication/authorization middleware (e.g., `Depends(get_current_user)`).

### [MEDIUM] Vulnerable npm Package `@measured/puck` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-@MEASURED/PUCK` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `@measured/puck` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `@measured/puck` to a patched version.

### [MEDIUM] Vulnerable npm Package `@typescript-eslint/eslint-plugin` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-@TYPESCRIPT-ESLINT/ESLINT-PLUGIN` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `@typescript-eslint/eslint-plugin` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `@typescript-eslint/eslint-plugin` to a patched version.

### [MEDIUM] Vulnerable npm Package `@typescript-eslint/parser` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-@TYPESCRIPT-ESLINT/PARSER` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `@typescript-eslint/parser` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `@typescript-eslint/parser` to a patched version.

### [MEDIUM] Vulnerable npm Package `@typescript-eslint/type-utils` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-@TYPESCRIPT-ESLINT/TYPE-UTILS` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `@typescript-eslint/type-utils` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `@typescript-eslint/type-utils` to a patched version.

### [MEDIUM] Vulnerable npm Package `@typescript-eslint/typescript-estree` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-@TYPESCRIPT-ESLINT/TYPESCRIPT-ESTREE` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `@typescript-eslint/typescript-estree` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `@typescript-eslint/typescript-estree` to a patched version.

### [MEDIUM] Vulnerable npm Package `@typescript-eslint/utils` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-@TYPESCRIPT-ESLINT/UTILS` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `@typescript-eslint/utils` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `@typescript-eslint/utils` to a patched version.

### [MEDIUM] Vulnerable npm Package `minimatch` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-MINIMATCH` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `minimatch` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `minimatch` to a patched version.

### [MEDIUM] Vulnerable npm Package `typescript-eslint` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-TYPESCRIPT-ESLINT` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `typescript-eslint` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `typescript-eslint` to a patched version.

### [MEDIUM] Vulnerable npm Package `uuid` (moderate)
- **Location:** `package-lock.json:1` | **Rule:** `NPM-AUDIT-UUID` | **Source:** `tool:npm-audit`
- **Issue:** `npm audit` flagged `uuid` in dependency tree.
- **Fix:** Run `npm audit fix` or upgrade `uuid` to a patched version.

### [LOW] No `/health` or `/healthz` Endpoint Detected
- **Location:** `(project-wide):1` | **Rule:** `REL-MISSING-HEALTH` | **Source:** `static`
- **Issue:** Load balancers, Kubernetes, Render, and Railway rely on a health endpoint for zero-downtime deploys.
- **Fix:** Add a lightweight `GET /health` route returning `200 OK` and verifying critical connections.

### [LOW] No Automated Test Suite Detected
- **Location:** `(project-wide):1` | **Rule:** `REL-NO-TESTS` | **Source:** `static`
- **Issue:** Zero test files were found, making regressions invisible during deploys.
- **Fix:** Add smoke and integration tests for critical endpoints and business logic.
