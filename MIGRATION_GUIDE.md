# Keyveil Migration Guide

A practical, step-by-step playbook for moving **all** of your existing applications, scripts, CI pipelines, and AI coding agents (Claude Code, Cursor, custom agents) off raw `.env` API keys onto Keyveil — with zero downtime and minimal or zero code changes.

---

## Overview of the 6-Step Migration Flow

1. **Discover** raw secrets locally with `keyveil lens` (masked output only).
2. **Import** secrets write-only into Keyveil Vault & generate sanitized `.env.keyveil` templates.
3. **Lock Down** Routes, Agents, Grants, `allowedHosts`, `allowedLocations`, and HITL approvals.
4. **Switch Apps** provider-by-provider (OpenAI, Anthropic, Gemini, Stripe, GitHub, Resend, Custom APIs).
5. **Switch AI Coding Agents** (Claude Code, Cursor, MCP, `keyveil run`).
6. **Verify & Cut Over** with `keyveil doctor` / `keyveil proxy-test`, rotate old upstream keys, and delete raw `.env` files.

---

## Phase 1: Discover Existing Raw Secrets Safely

Run `keyveil lens` across your workspace or repositories. It recursively scans `.env*` files (skipping `node_modules`, `.git`, and `dist`), identifies providers by key prefix and variable name, suggests Keyveil routes, and **strictly masks every secret value** so raw keys are never echoed into terminal logs or AI context windows:

```bash
keyveil lens ~/Projects/my-app
# Machine-readable output for migration tracking:
keyveil lens ~/Projects/my-app --json
```

Record each discovered app in the Keyveil Web UI under **Migration Planner** (`not_started` → `in_progress` → `migrated`) so you can track completion across your entire stack.

---

## Phase 2: Import `.env` Into the Write-Only Vault

### Step 2a: Generate a Sanitized `.env.keyveil` Template Locally

```bash
keyveil import-env .env --out .env.keyveil --proxy-url http://localhost:4040
```

This writes a safe `.env.keyveil` file containing:
- `KEYVEIL_URL=http://localhost:4040`
- Provider `*_BASE_URL` routes (e.g., `OPENAI_BASE_URL=http://localhost:4040/r/openai/v1`)
- Inert `{{vault:<alias>}}` placeholders in place of every raw secret
- All non-secret config variables (`PORT`, `NODE_ENV`, etc.) preserved untouched

### Step 2b: Store Raw Keys Once in Keyveil Vault

Choose either the **1-Command Admin CLI Push** or the **Web Dashboard Bulk Importer**:

**Option A — 1-Command Admin CLI Push (`kvo_...` Operator Token):**
```bash
# Authenticate once with an Operator Access Token (kvo_...) from Settings & RBAC
keyveil login --url http://localhost:4040 --token kvo_...

# Push raw secrets write-only, create default Reverse Proxy routes, AND write sanitized .env.keyveil
keyveil import-env .env --push \
  --project <projectId> --env prod \
  --create-routes --out .env.keyveil
```
*(Any `KEYVEIL_MASTER_KEY` in the source `.env` is automatically skipped and omitted so it never enters the vault or `.env.keyveil`.)*

**Option B — Keyveil Web Dashboard:**
1. Open the Keyveil Dashboard (`http://localhost:4040`) → select your **Organization** and **Project** → **Secrets Vault** → **Bulk `.env` Importer**.
2. Paste or drop your `.env` file.
3. Review detected providers, `allowedHosts` (e.g., `api.openai.com`), and header-only `allowedLocations`.
4. Leave **"Create default Reverse Proxy Routes"** checked and click **Import**.

Your raw keys are immediately envelope-encrypted inside SQLite (`AES-256-GCM` + `HKDF-SHA256`) and can **never** be read back in plaintext.

---

## Phase 3: Create Least-Privilege Agents & Scoped Grants

Rather than sharing one global token, create one **Agent Identity** per app, service, or coding agent (e.g., `billing-api`, `support-agent`, `claude-code-laptop`, `github-actions-ci`):

1. Open **Agents & Tokens** → **New Agent** (set `kind`, `rateLimitRpm`, optional `dailyRequestLimit`, and `trustedCidrs` for servers/CI).
2. Open **Routes & Policies** and tighten each route:
   - Lock `allowedHosts` to the exact provider domain (e.g., `api.stripe.com`).
   - Restrict `allowedMethods` and `allowedPathGlobs` (e.g., `GET /v1/customers/*` vs `POST /v1/refunds`).
   - Enable **HITL Approval** on sensitive routes or destructive HTTP methods (`DELETE`, Stripe refunds, production deploys).
3. Click **Mint Grant** to link the Agent to a Route/Secret. Copy the **shown-once `kvp_...` token** (plus the auto-generated `.env`, TypeScript, Python, cURL, and MCP snippets).

---

## Phase 4: Provider-by-Provider Migration Recipes

### OpenAI

**Zero-code `.env` swap** (works with official Node.js `openai`, Python `openai`, LangChain, Vercel AI SDK):
```dotenv
OPENAI_BASE_URL=http://localhost:4040/r/openai/v1
OPENAI_API_KEY=kvp_your_openai_agent_token
```

**TypeScript with `@keyveil/sdk`:**
```ts
import OpenAI from 'openai';
import { KeyveilClient } from '@keyveil/sdk';

const kv = new KeyveilClient({
  baseUrl: process.env.KEYVEIL_URL!,
  token: process.env.KEYVEIL_TOKEN!,
});
const openai = new OpenAI(kv.openAIConfig('openai'));
```

**Python:**
```python
from openai import OpenAI
import os

client = OpenAI(
    base_url=f"{os.environ['KEYVEIL_URL']}/r/openai/v1",
    api_key=os.environ["KEYVEIL_TOKEN"],
)
```

---

### Anthropic (Claude)

Keyveil natively accepts `x-api-key: kvp_...`, strips it, and injects your vaulted `sk-ant-...` key plus `anthropic-version`:

**Zero-code `.env` swap:**
```dotenv
ANTHROPIC_BASE_URL=http://localhost:4040/r/anthropic
ANTHROPIC_API_KEY=kvp_your_anthropic_agent_token
```

**TypeScript:**
```ts
import Anthropic from '@anthropic-ai/sdk';
import { KeyveilClient } from '@keyveil/sdk';

const kv = new KeyveilClient({
  baseUrl: process.env.KEYVEIL_URL!,
  token: process.env.KEYVEIL_TOKEN!,
});
const anthropic = new Anthropic(kv.anthropicConfig('anthropic'));
```

**Python:**
```python
from anthropic import Anthropic
import os

client = Anthropic(
    base_url=f"{os.environ['KEYVEIL_URL']}/r/anthropic",
    api_key=os.environ["KEYVEIL_TOKEN"],
)
```

---

### Google Gemini

Keyveil natively accepts `x-goog-api-key: kvp_...` (or `Authorization: Bearer kvp_...`) and injects the vaulted `AIza...` key into `x-goog-api-key`:

```bash
curl -s "http://localhost:4040/r/gemini/v1beta/models/gemini-2.5-flash:generateContent" \
  -H "x-goog-api-key: kvp_your_gemini_agent_token" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"parts":[{"text":"Hello from Keyveil"}]}]}'
```

Or with `@keyveil/sdk`:
```ts
const gemini = kv.for('gemini');
const res = await gemini.post('/v1beta/models/gemini-2.5-flash:generateContent', {
  json: { contents: [{ parts: [{ text: 'Hello from Keyveil' }] }] },
});
```

---

### Stripe (with Recommended HITL Approval for Refunds & Deletes)

1. Create route `/r/stripe` → `https://api.stripe.com`, `allowedHosts: ['api.stripe.com']`.
2. Enable `requireApproval: true` with `approvalMethods: ['DELETE', 'POST']` (or create two routes: `stripe-read` for `GET /v1/*` and `stripe-write` with HITL approval for `POST /v1/refunds`).
3. Call via Reverse Proxy or Explicit Gateway with justification:

```ts
const stripe = kv.for('stripe');
// Read customer safely
const customer = await stripe.get('/v1/customers/cus_123');

// Refund gated by HITL approval
const refund = await kv.proxy('https://api.stripe.com/v1/refunds', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: 'charge=ch_123&amount=500',
  justification: 'Approved customer support refund #9012',
});
```

---

### GitHub

**Octokit drop-in:**
```ts
import { Octokit } from '@octokit/rest';
import { KeyveilClient } from '@keyveil/sdk';

const kv = new KeyveilClient({
  baseUrl: process.env.KEYVEIL_URL!,
  token: process.env.KEYVEIL_TOKEN!,
});

const octokit = new Octokit(kv.githubConfig('github'));
// Equivalent to: new Octokit({ baseUrl: 'http://localhost:4040/r/github', auth: 'kvp_...' })
```

Tip: Create separate grants for read-only repo inspection (`allowedMethods: ['GET']`, `allowedPathGlobs: ['/repos/my-org/**']`) vs PR creation (`POST /repos/my-org/*/pulls`).

---

### Resend

**Zero-code `.env` swap** (official Resend SDK respects `RESEND_BASE_URL`):
```dotenv
RESEND_BASE_URL=http://localhost:4040/r/resend
RESEND_API_KEY=kvp_your_resend_agent_token
```

Or with `@keyveil/sdk`:
```ts
const res = await kv.for('resend').post('/emails', {
  json: {
    from: 'alerts@example.com',
    to: ['ops@example.com'],
    subject: 'Keyveil Migration Complete',
    text: 'Sent without raw API keys.',
  },
});
```

---

### Custom HTTP APIs (7 Auth Types + cURL Importer)

Keyveil supports **Bearer**, **Basic**, **Custom Header**, **Query Param**, **Cookie** (with **Paste DevTools Cookie Header** auto-parser), **JSON Body** (`body_json`), and **OAuth2 with automatic refresh**:

1. Copy a working `curl` command from your docs or browser DevTools.
2. In Keyveil Dashboard → **Routes & Policies** → **New Route**, click **Paste cURL** (`/api/v1/routes/parse-curl`) to auto-populate `upstreamBaseUrl`, `allowedHosts`, `allowedMethods`, and `allowedPathGlobs`.
3. Store the credential under **Secrets Vault** (choosing the matching auth type) and link it to the route.
4. For advanced multi-header templates, pass `{{vault:<alias>}}` inside any header permitted by `allowedLocations` and authenticate with `X-Keyveil-Token: kvp_...`.

---

## Phase 5: Migrating AI Coding Agents (Claude Code, Cursor & Local Scripts)

### 1. Remove Raw `.env` Exposure From Agent Workspaces
- Replace `.env` with `.env.keyveil` (containing only `*_BASE_URL` and `{{vault:<alias>}}` placeholders — zero raw secrets).
- Never export raw `OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, or `GITHUB_TOKEN` in your global `~/.zshrc` / `~/.bashrc`.

### 2. Wire Up the Data-Plane-Only Keyveil MCP Server

Keyveil's MCP server (`@keyveil/mcp`) gives coding agents **only** `keyveil_whoami` and `keyveil_proxy_request` — zero ability to read, export, or modify vault secrets.

**Claude Code (`~/.claude.json` or project `.mcp.json`):**
```json
{
  "mcpServers": {
    "keyveil": {
      "command": "node",
      "args": ["/absolute/path/to/keyveil/packages/mcp/dist/index.js"],
      "env": {
        "KEYVEIL_URL": "http://localhost:4040",
        "KEYVEIL_TOKENS": "{\"github\":\"kvp_gh_readonly\",\"stripe\":\"kvp_stripe_hitl\",\"linear\":\"kvp_linear_agent\"}"
      }
    }
  }
}
```

**Cursor (`.cursor/mcp.json` or Cursor Settings → MCP):**
Use the exact same JSON configuration block above.

### 3. Run Local Dev Commands Without Touching `.env` Using `keyveil run`

`keyveil run` strips any legacy raw secret env vars for the selected provider from the child environment and injects ONLY the safe Keyveil proxy URL and `kvp_...` token into the child process memory:

```bash
keyveil run \
  --url http://localhost:4040 \
  --token kvp_your_openai_agent_token \
  --route openai \
  --provider openai \
  -- pnpm run evals
```

---

## Phase 6: Verification, Key Rotation & Cutover

1. **Verify server & environment health:**
   ```bash
   keyveil doctor --url http://localhost:4040
   ```
2. **Smoke-test every migrated route:**
   ```bash
   keyveil whoami --url http://localhost:4040 --token kvp_...
   keyveil proxy-test --url http://localhost:4040 --token kvp_... --route openai --path /v1/models
   keyveil proxy-test --url http://localhost:4040 --token kvp_... --route github --path /user
   ```
3. **Confirm zero raw secrets remain on disk:**
   ```bash
   keyveil lens .
   # Expected: PASS: No likely raw secrets found in .env* files.
   ```
4. **Rotate old raw keys at each upstream provider** (OpenAI, Anthropic, Stripe, GitHub, Resend) and update each rotated value inside Keyveil Vault (**Rotate Secret**). Because your old keys previously lived in `.env` files, rotating them guarantees zero residual exposure.
5. **Delete legacy `.env` files** and mark each app as **`migrated`** in Keyveil's **Migration Planner**!
