# Keyveil — Zero-Exposure Secrets Vault & Credential-Injecting Proxy

## 1. Thesis & Competitive Synthesis

Keyveil combines the strongest security, vault, and developer-experience primitives from **Passport (Postman)**, **AgentKeys**, and **Infisical**, while eliminating SaaS lock-in, enterprise paywalls, and critical exfiltration flaws:

| Capability | Adopted From | Keyveil Hardening / Edge |
|---|---|---|
| Write-only vault (`describe` vs plaintext) | Infisical + AgentKeys + Passport | Plaintext is NEVER returned by any UI, Control Plane API, or Data Plane API |
| 3-tier envelope encryption + rolling KEK rotation | Infisical + AgentKeys | HKDF-SHA256 KEK derivation + AES-256-GCM + AAD `(projectId\|secretId\|version\|env)` |
| Pre-resolution `(agent, method, host, path, allowedLocations)` auth | Passport | Enforced on EVERY proxy mode; 0ms instant revocation via local SQLite WAL |
| Drop-in Reverse Proxy (`/r/:slug/*`) | Keyveil original | Zero-rewrite SDK migration (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`) + zero OS CA cert friction |
| Explicit Gateway (`/v1/proxy` + `X-Target-Url`) | AgentKeys | Mandatory host allowlist + post-DNS SSRF blocking + `redirect: "manual"` |
| `{{vault:<alias>}}` placeholders + `allowedLocations` pinning | Passport | Stable aliases across grant renewals; LLM hosts locked to headers-only by default |
| Response Secret Scrubbing | Keyveil original | Scrubs injected secrets (raw, URL-encoded, Base64) from headers + bodies + SSE streams |
| 7 Auth Types + Cookie Paste-All + OAuth2 Auto-Refresh | AgentKeys | Adds `body_json` injection + locked concurrent OAuth2 token refresh |
| Passive 401/403 Health Auto-Detection | AgentKeys | Marks secrets `degraded`/`expired` and fires HMAC-signed webhooks |
| Step-Up HITL Approvals + Honey Tokens + Hash-Chained Audit | Infisical + Passport | Built-in free; SHA-256 tamper-evident audit chain; per-call + timed JIT approvals |
| `.env` Bulk Importer + cURL Parser + Migration Planner + CLI `lens`/`doctor`/`run` | Infisical + Passport | End-to-end app migration workflow + Data-Plane-Only MCP server |

---

## 2. Monorepo Layout & Ownership

- `packages/shared` (`@keyveil/shared`) — Shared TypeScript types, header constants, provider templates, provider detector.
- `packages/core` (`@keyveil/core`) — Cryptographic engine, SQLite (`node:sqlite` WAL) persistence & migrations, policy evaluator, post-DNS SSRF guard, response scrubber, `.env` & cURL & Cookie parsers, audit hash chain.
- `packages/server` (`@keyveil/server`) — Hono HTTP server hosting Control Plane API (`/api/v1/*`), Reverse Proxy (`/r/:routeSlug/*`), Explicit Gateway (`/v1/proxy`), OAuth2 refresher, webhook dispatcher, and static Web UI.
- `packages/web` (`@keyveil/web`) — React 19 + Vite + Tailwind CSS v4 Operator Dashboard.
- `packages/sdk` (`@keyveil/sdk`) — Zero-dependency TypeScript SDK (`KeyveilClient`, `kv.for(...)`, drop-in baseURL helpers).
- `packages/cli` (`@keyveil/cli`) — `keyveil` CLI (`doctor`, `keygen`, `import-env`, `lens`, `run`, `proxy-test`).
- `packages/mcp` (`@keyveil/mcp`) — Data-plane-only stdio MCP server (`list_grants`, `proxy_request`).

---

## 3. Security Invariants (Non-Negotiable)

1. **Zero Plaintext Readback:** No API endpoint or UI view ever returns decrypted secret values. Secrets return `maskedPreview` only.
2. **Hard Control-Plane / Data-Plane Split:** Agent proxy tokens (`kvp_...`) can ONLY hit `/r/:routeSlug/*`, `/v1/proxy`, and `/v1/agent/whoami`. They are rejected (`403`) on all `/api/v1/*` control-plane endpoints.
3. **Authorize Before Decrypt:** Kill switch, token hash lookup, honey-token detection, agent status, expiry, `maxUses`, IP/CIDR allowlist, host/method/path glob policy, rate limit, SSRF check, and HITL approval MUST pass BEFORE decrypting any secret from SQLite.
4. **Mandatory Destination Binding & Post-DNS SSRF Defense:** Every secret and route binds to explicit `allowedHosts`. Upstream DNS is resolved prior to fetch and checked against loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), and ULA (`fc00::/7`) unless `route.allowPrivateUpstream === true` (admin-only).
5. **No Redirect Credential Leakage:** All upstream fetches MUST set `redirect: 'manual'`.
6. **Anti-Reflection Response Scrubbing:** Upstream responses strip `set-cookie` and any spoofed `x-keyveil-*` headers, and scrub any occurrence of injected secret values (raw, `encodeURIComponent`, Base64) from headers and body streams, replacing with `[REDACTED_BY_KEYVEIL]` and emitting `X-Keyveil-Redactions: <count>`.
7. **Deterministic Proxy Headers & RFC 7807 Errors:** Every proxy response includes `X-Keyveil-Request-Id` and `X-Keyveil-Decision`. Proxy denials return `application/problem+json` (`ProblemDetails`) + `X-Keyveil-Error`.

---

## 4. Control Plane REST API Contract (`/api/v1/*`)

Control Plane accepts TWO operator authentication methods (strictly rejecting `kvp_...` and `kvp_honey_...` agent tokens with `403`):
1. **Browser Session**: `HttpOnly; SameSite=Lax` cookie `keyveil_session` + `X-Keyveil-CSRF` on state-changing requests (`POST`/`PUT`/`PATCH`/`DELETE`), except `/api/v1/auth/setup` and `/api/v1/auth/login`.
2. **Operator Access Token (`kvo_...`)** (for native macOS app & Admin CLI): `Authorization: Bearer kvo_...` or `X-Keyveil-Operator-Token: kvo_...` (no CSRF header required; `kvo_...` tokens are strictly rejected `403` on the Data Plane `/r/*` and `/v1/proxy`!).

### Auth, Operator Tokens & System
- `GET /health` → `{ ok: true, version, initialized, globalKillSwitch }`
- `GET /api/v1/auth/status` → `AuthStatusResponse` (`{ initialized, authenticated, authMethod, user, csrfToken, allowedOrgIds }`)
- `POST /api/v1/auth/setup` — First-run admin creation (`{ email, name, password, organizationName? }`) → creates default organization + default project + admin session. Fails `409` if already initialized.
- `POST /api/v1/auth/login` — `{ email, password }` → `{ user, csrfToken }`
- `POST /api/v1/auth/logout` → `{ ok: true }`
- `GET /api/v1/operator-tokens` → `{ operatorTokens: OperatorToken[] }`
- `POST /api/v1/operator-tokens` — `CreateOperatorTokenInput` → `CreateOperatorTokenResponse` (one-time `kvo_...` token)
- `POST /api/v1/operator-tokens/:id/revoke` → `{ operatorToken: OperatorToken }`
- `GET /api/v1/users` (admin) / `POST /api/v1/users` (admin) / `DELETE /api/v1/users/:id` (admin)
- `GET /api/v1/system` → `SystemState`
- `PATCH /api/v1/system` (admin) → toggle `globalKillSwitch`, `maxBodyBytes`, `defaultRateLimitRpm`
- `POST /api/v1/system/rewrap-keys` (admin) → `{ rewrappedProjects, rewrappedWebhooks, activeKeyVersion }`
- `GET /api/v1/overview?organizationId=` → `DashboardOverview`
- `GET /api/v1/providers` → `ProviderTemplate[]`

### Organizations
- `GET /api/v1/organizations` → `{ organizations: Organization[] }`
- `POST /api/v1/organizations` (admin) — `CreateOrganizationInput` → `{ organization: Organization }`
- `PATCH /api/v1/organizations/:id` (admin) — `UpdateOrganizationInput` → `{ organization: Organization }`
- `DELETE /api/v1/organizations/:id` (admin) → `{ ok: true }`

### Projects
- `GET /api/v1/projects?organizationId=` → `{ projects: Project[] }`
- `POST /api/v1/projects` (admin) — `{ organizationId?, name, slug?, description?, environments? }` → `{ project: Project }`
- `PATCH /api/v1/projects/:id` (admin) → `{ project: Project }`
- `DELETE /api/v1/projects/:id` (admin) → `{ ok: true }`

### Secrets (Write-Only Vault)
- `GET /api/v1/secrets?projectId=&environment=&folder=&tag=&q=` → `{ secrets: SecretMetadata[] }`
- `POST /api/v1/secrets` (admin, secret_writer) — `CreateSecretInput` → `{ secret: SecretMetadata, route?: ProxyRoute }`
- `GET /api/v1/secrets/:id` → `{ secret: SecretMetadata, versions: SecretVersionSummary[] }`
- `PATCH /api/v1/secrets/:id` (admin, secret_writer) — `UpdateSecretInput` → `{ secret: SecretMetadata }`
- `POST /api/v1/secrets/:id/rotate` (admin, secret_writer) — `RotateSecretInput` → `{ secret: SecretMetadata }`
- `POST /api/v1/secrets/:id/rollback` (admin, secret_writer) — `{ version: number, note?: string }` → `{ secret: SecretMetadata }`
- `DELETE /api/v1/secrets/:id` (admin) → `{ ok: true }`
- `POST /api/v1/secrets/parse-env` (admin, secret_writer) — `{ content: string }` → `{ candidates: EnvImportCandidate[] }`
- `POST /api/v1/secrets/import-env` (admin, secret_writer) — `{ projectId, environment, folder?, createDefaultRoutes?: boolean, items: Array<{ envKey, name, alias?, provider, authType, value, allowedHosts, upstreamBaseUrl?, headerName? }> }` → `{ imported: SecretMetadata[], routes: ProxyRoute[], sanitizedEnv: string }`
- `POST /api/v1/secrets/parse-cookies` — `{ rawCookieHeader: string }` → `{ cookies: Array<{ name: string; value: string }> }`

### Proxy Routes & Policies
- `GET /api/v1/routes?projectId=&environment=` → `{ routes: ProxyRoute[] }`
- `POST /api/v1/routes` (admin, secret_writer) — `CreateRouteInput` → `{ route: ProxyRoute }`
- `PATCH /api/v1/routes/:id` (admin, secret_writer) — `UpdateRouteInput` → `{ route: ProxyRoute }`
- `DELETE /api/v1/routes/:id` (admin) → `{ ok: true }`
- `POST /api/v1/routes/parse-curl` — `{ command: string }` → `{ parsed: CurlParseResult }`

### Agents & Grants
- `GET /api/v1/agents?projectId=` → `{ agents: AgentIdentity[] }`
- `POST /api/v1/agents` (admin) — `CreateAgentInput` → `{ agent: AgentIdentity }`
- `PATCH /api/v1/agents/:id` (admin) — `UpdateAgentInput` → `{ agent: AgentIdentity }`
- `DELETE /api/v1/agents/:id` (admin) → `{ ok: true }`
- `GET /api/v1/grants?agentId=&routeId=&secretId=` → `{ grants: AgentGrant[] }`
- `POST /api/v1/grants` (admin) — `CreateGrantInput` → `CreateGrantResponse` (includes one-time `token` + `snippets`)
- `POST /api/v1/grants/:id/revoke` (admin) → `{ grant: AgentGrant }`

### HITL Approvals
- `GET /api/v1/approvals?status=` → `{ approvals: ApprovalRequest[] }`
- `POST /api/v1/approvals/:id/approve` (admin, approver) — `{ grantDurationMinutes?: number, note?: string }` → `{ approval: ApprovalRequest }`
- `POST /api/v1/approvals/:id/deny` (admin, approver) — `{ note?: string }` → `{ approval: ApprovalRequest }`

### Audit Logs & Webhooks
- `GET /api/v1/audit?limit=&offset=&decision=&actorType=&q=` → `{ entries: AuditLogEntry[], total: number }`
- `GET /api/v1/audit/verify` → `AuditChainVerification`
- `GET /api/v1/audit/export?format=jsonl|csv` → text download
- `GET /api/v1/webhooks` (admin, auditor) → `{ webhooks: WebhookConfig[] }`
- `POST /api/v1/webhooks` (admin) — `CreateWebhookInput` → `{ webhook: WebhookConfig, signingSecret: string }`
- `PATCH /api/v1/webhooks/:id` (admin) → `{ webhook: WebhookConfig }`
- `DELETE /api/v1/webhooks/:id` (admin) → `{ ok: true }`
- `POST /api/v1/webhooks/:id/test` (admin) → `{ ok: boolean, statusCode: number | null, error?: string }`

### Migration Planner
- `GET /api/v1/migrations?projectId=` → `{ apps: MigrationApp[] }`
- `POST /api/v1/migrations` (admin, secret_writer) — `CreateMigrationAppInput` → `{ app: MigrationApp }`
- `PATCH /api/v1/migrations/:id` (admin, secret_writer) → `{ app: MigrationApp }`
- `DELETE /api/v1/migrations/:id` (admin) → `{ ok: true }`

---

## 5. Data Plane Proxy Contract

### Caller Authentication (Data Plane Only)
Accepted in priority order:
1. `X-Keyveil-Token: kvp_...`
2. `Authorization: Bearer kvp_...`
3. `x-api-key: kvp_...` (supports Anthropic SDK drop-in)
4. `x-goog-api-key: kvp_...` (supports Google Gemini SDK drop-in)
5. `apikey: kvp_...` (supports Supabase SDK drop-in)

Keyveil strips the caller's `kvp_...` token before forwarding upstream.

### Mode A — Drop-In Reverse Proxy: `ALL /r/:routeSlug/*`
- Resolves route by `slug`, verifies the `kvp_...` grant matches `route.id` or `route.secretId`.
- Joins wildcard path + query string onto `route.upstreamBaseUrl`.
- Enforces `allowedHosts`, `allowedMethods`, `allowedPathGlobs`, `allowedLocations`, SSRF check, rate limit, `maxUses`, HITL approval.
- Injects secret according to `secret.authType` (and supports `{{vault:<alias>}}` substitution inside allowed headers/slots).

### Mode B — Hardened Explicit Gateway: `ALL /v1/proxy`
- Reads `X-Target-Url` (required, must be `http://` or `https://`) and optional `X-Target-Method` (defaults to request method).
- Enforces grant + bound secret/route's **mandatory `allowedHosts`**, `allowedMethods`, `allowedPathGlobs`, `allowedLocations`, SSRF check, rate limit, `maxUses`, HITL approval.
- Injects secret and returns scrubbed upstream response.

### Data Plane Introspection: `GET /v1/agent/whoami`
- Authenticated with `kvp_...`. Returns ONLY metadata about the calling agent and this grant (`agentName`, `routeSlug`, `secretAlias`, `allowedHosts`, `allowedMethods`, `allowedPathGlobs`, `maxUses`, `useCount`, `expiresAt`, `requireApproval`) — NEVER plaintext secrets or other grants.
