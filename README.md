<div align="center">

<a href="https://keyveil.zhuk.app">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/keyveil-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/keyveil-banner-light.svg" />
    <img alt="Keyveil — Access without possession. Self-hosted zero-exposure secrets vault &amp; credential-injecting proxy for humans, apps, and AI agents." src="docs/assets/keyveil-banner-dark.svg" width="100%" />
  </picture>
</a>

<br /><br />

**Self-hosted zero-exposure secrets vault &amp; credential-injecting proxy for humans, apps, and AI agents — open-source (MIT) by [ZHUK](https://github.com/zhukapp/keyveil).**

<p>
  <a href="https://keyveil.zhuk.app"><img src="https://img.shields.io/badge/Website-keyveil.zhuk.app-10b981?style=flat-square&labelColor=0f172a" alt="Website: keyveil.zhuk.app" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-06b6d4?style=flat-square&labelColor=0f172a" alt="License: MIT" /></a>
  <a href="https://github.com/zhukapp/keyveil/pkgs/container/keyveil"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Fzhukapp%2Fkeyveil-2496ED?style=flat-square&labelColor=0f172a&logo=docker&logoColor=white" alt="Container Image: ghcr.io/zhukapp/keyveil" /></a>
  <a href="https://nodejs.org"><img src="https://img.shields.io/badge/Node.js-%3E%3D24.0.0-339933?style=flat-square&labelColor=0f172a&logo=node.js&logoColor=white" alt="Node.js >= 24.0.0" /></a>
  <a href="https://github.com/zhukapp/keyveil/releases/latest"><img src="https://img.shields.io/badge/macOS%20App-Download%20v1.1.0%20.dmg-6366f1?style=flat-square&labelColor=0f172a&logo=apple&logoColor=white" alt="macOS App: Download v1.1.0 .dmg" /></a>
</p>

<p>
  <a href="https://keyveil.zhuk.app">Website</a> ·
  <a href="#-60-second-quick-start">60s Quick Start</a> ·
  <a href="#-why-keyveil">Why Keyveil</a> ·
  <a href="#-architecture">Architecture</a> ·
  <a href="#-native-macos-desktop-app">macOS App</a> ·
  <a href="#-drop-in-sdk--mcp-integration">SDK &amp; MCP</a> ·
  <a href="#-admin--dev-cli">CLI</a> ·
  <a href="#-how-keyveil-compares">Compare</a>
</p>

</div>

---

## 🛡️ Why Keyveil?

> **Access without possession.** Store API keys, OAuth tokens, and cookies once in a write-only encrypted vault organized by **Organizations -> Projects -> Environments -> Keys**. Your apps, developers, CI runners, and AI agents (Claude Code, Cursor, custom agents) only ever hold revocable, least-privilege proxy tokens (`kvp_...`) — **never raw credentials**.

### Raw `.env` Keys vs. Keyveil

| Risk Surface | Raw `.env` Keys | With Keyveil (`kvp_...`) |
|---|---|---|
| **Credential exposure** | Plaintext API keys live on disk, in shell history, CI logs, and AI agent context windows. | **Write-only AES-256-GCM vault** — zero secret readback APIs. Agents only hold scoped `kvp_...` tokens. |
| **Blast radius on compromise** | A leaked `sk-...` or Stripe key grants full provider access until rotated across every service. | **1-click grant revocation** or **Global Emergency Kill Switch** — upstream keys never leave the vault. |
| **Endpoint & spend guardrails** | Any caller can hit any endpoint, HTTP verb, or destructive route unchecked. | **Pre-decrypt policy engine** enforces `allowedHosts`, `allowedMethods`, `allowedPathGlobs`, `allowedLocations`, and RPM limits. |
| **High-risk mutations** | Autonomous agents can trigger refunds, deletes, or prod deploys silently. | **Human-in-the-Loop (HITL)** 1-time & timed JIT approvals cryptographically bound to the request body SHA-256. |
| **Secret reflection & SSRF** | Upstream echo endpoints leak injected keys; HTTP redirects hijack auth headers or pivot to internal metadata IPs. | **Streaming Anti-Reflection Scrubber** (raw/URL/Base64 across SSE chunks) + **Post-DNS IPv4/IPv6 SSRF guard** + `redirect: 'manual'`. |
| **Detection & compliance** | Silent exfiltration with no tamper-evident trail. | **Honey Tokens (`kvp_honey_...`)** trip instant alerts + **SHA-256 hash-chained audit log** with JSONL/CSV export. |

### Built for Zero-Exposure Operations

<table>
  <tr>
    <td width="33.3%" valign="top">
      <strong>🔒 Write-Only 3-Tier Envelope Vault</strong><br />
      Master Key Ring -> HKDF-SHA256 per-project KEK -> AES-256-GCM wrapped DEK &amp; row-bound AAD. Immutable secret versions, 1-click rollback, and zero-downtime key rewrap.
    </td>
    <td width="33.3%" valign="top">
      <strong>🔀 Drop-In Proxy &amp; Explicit Gateway</strong><br />
      Zero-rewrite <code>/r/:slug/*</code> reverse proxy (<code>OPENAI_BASE_URL</code>, <code>ANTHROPIC_BASE_URL</code>, zero OS CA certs) plus hardened <code>/v1/proxy</code> with all 7 auth types &amp; <code>{{vault:&lt;alias&gt;}}</code>.
    </td>
    <td width="33.3%" valign="top">
      <strong>🧹 SSRF Guard &amp; Streaming Scrubber</strong><br />
      Post-DNS IPv4/IPv6 private &amp; metadata IP blocking, strict <code>redirect: 'manual'</code>, and anti-reflection response scrubbing across raw, URL-encoded, Base64, and SSE streams.
    </td>
  </tr>
  <tr>
    <td width="33.3%" valign="top">
      <strong>✋ HITL, Honey Tokens &amp; Kill Switch</strong><br />
      Require human approval for sensitive mutations (1-time or JIT window), deploy <code>kvp_honey_...</code> canary tokens, and trip per-agent or global kill switches — all MIT free.
    </td>
    <td width="33.3%" valign="top">
      <strong>📦 Single Hardened Container</strong><br />
      Multi-arch <code>ghcr.io/zhukapp/keyveil</code> (<code>amd64</code>/<code>arm64</code>) backed by SQLite WAL — zero external DB, read-only rootfs, non-root UID 1001, <code>cap_drop: ALL</code>, SBOM &amp; provenance.
    </td>
    <td width="33.3%" valign="top">
      <strong>🖥️ Native macOS App, CLI, SDK &amp; MCP</strong><br />
      Tauri 2 desktop console with OS Keychain <code>kvo_...</code> storage &amp; Menu Bar Kill Switch, full Admin + Dev CLI, zero-dep TypeScript SDK, and data-plane-only MCP server.
    </td>
  </tr>
</table>

---

## ⚡ 60-Second Quick Start

### 1-Command `docker run` (`ghcr.io/zhukapp/keyveil:latest`)

Multi-arch images (`linux/amd64`, `linux/arm64`) with SBOM and provenance attestations are published automatically to GitHub Container Registry — **zero git clone required**:

```bash
docker run -d \
  --name keyveil \
  --restart unless-stopped \
  -p 127.0.0.1:4040:4040 \
  -e KEYVEIL_MASTER_KEY="v1:$(openssl rand -hex 32)" \
  -v keyveil_data:/data \
  --read-only \
  --tmpfs /tmp:noexec,nosuid,size=64m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  ghcr.io/zhukapp/keyveil:latest
```

> [!IMPORTANT]
> Back up your generated `KEYVEIL_MASTER_KEY` in a password manager or KMS! Without it, secrets encrypted in `keyveil_data` are cryptographically unrecoverable.

### Zero-Clone Production Stack (`docker-compose.release.yml`)

```bash
# 1. Download the official release compose file
curl -fsSLO https://raw.githubusercontent.com/zhukapp/keyveil/main/docker-compose.release.yml

# 2. Generate a cryptographically random 256-bit Master Key
echo "KEYVEIL_MASTER_KEY=v1:$(openssl rand -hex 32)" > .env

# 3. Start Keyveil (hardened non-root container, persistent /data volume, port 4040)
docker compose -f docker-compose.release.yml up -d

# 4. Verify health
curl -s http://localhost:4040/health
```

Open **`http://localhost:4040`** to complete the one-time Admin Setup wizard (creating your initial Organization, Project, and Admin user). For HTTPS in production, uncomment the built-in Caddy TLS block inside [`docker-compose.release.yml`](docker-compose.release.yml).

<details>
<summary><strong>Local Development (Node >= 24 + pnpm)</strong></summary>

```bash
git clone https://github.com/zhukapp/keyveil.git
cd keyveil
pnpm install --frozen-lockfile
pnpm build

export KEYVEIL_MASTER_KEY="$(pnpm -s keygen)"
export KEYVEIL_DB_PATH="./data/keyveil.db"
pnpm start
```

</details>

---

## 🔐 Vault Hierarchy & Hard Token Split

Keyveil organizes secrets cleanly across multi-team or personal workspaces:

```text
Organization (e.g. ZHUK, Personal, Client-A)
  └── Project (e.g. core-api, ai-agents, billing)
        └── Environment (dev | staging | prod)
              ├── Secrets (write-only, versioned, 7 auth types)
              ├── Proxy Routes (/r/:slug/*, host/method/path/location policies, HITL)
              └── Agent Identities & Scoped Grants (kvp_... proxy tokens)
```

Keyveil enforces a **hard cryptographic split** between its two token classes:

| Token Prefix | Plane | Purpose | Enforced Isolation |
|---|---|---|---|
| **`kvo_...`** | **Control Plane** (`/api/v1/*`) | Authenticates human operators in the **Native macOS App** and **Admin CLI** (`keyveil login`). Optionally scoped to specific `allowedOrgIds`. | Strictly rejected (`403`) on Data Plane (`/r/*`, `/v1/proxy`). Never returns secret plaintext. |
| **`kvp_...`** *(or `kvp_honey_...`)* | **Data Plane** (`/r/:slug/*`, `/v1/proxy`, `/v1/agent/whoami`) | Authenticates apps, SDKs, CI jobs, and AI agents to call specific upstream APIs through Keyveil. | Strictly rejected (`403`) on Control Plane (`/api/v1/*`) and refused locally by `keyveil login`. |

---

## 🏗️ Architecture

```mermaid
flowchart LR
  subgraph Callers["Humans, Apps & AI Agents (Zero Raw Secrets)"]
    SDK["Apps / SDKs\n(OpenAI, Anthropic, @keyveil/sdk)"]
    CLI["Admin + Dev CLI\n(keyveil login/orgs/secrets/run)"]
    MCP["Coding Agents\n(Claude Code / Cursor via @keyveil/mcp)"]
    MAC["Native Desktop App\n(Tauri 2 • Obsidian UI + Menu Bar)"]
    WEB["Web Dashboard\n(Browser Session + CSRF)"]
  end

  subgraph Keyveil["Self-Hosted Keyveil Server (:4040)"]
    direction TB
    CP["Control Plane (/api/v1/*)\nSession Cookie+CSRF OR Bearer kvo_...\nOrgs • Projects • Write-Only Vault • HITL • Audit"]
    DP["Data Plane (kvp_... only)\n/r/:routeSlug/* (Drop-In Reverse Proxy)\n/v1/proxy (Hardened Explicit Gateway)\n/v1/agent/whoami"]
    POL["Pre-Decrypt Policy Engine\nKill Switch → Token Hash → Honey Token\nHost/Method/Path/Location → Rate Limit\nPost-DNS SSRF Guard → HITL Approval"]
    VAULT["3-Tier Envelope Vault (SQLite WAL)\nMaster Key Ring → HKDF KEK → Project DEK\nAES-256-GCM + Row AAD\nSHA-256 Hash-Chained Audit Log"]
    SCRUB["Anti-Reflection Response Scrubber\nStrips set-cookie & spoofed headers\nScrubs raw / URL / Base64 across SSE streams"]
  end

  subgraph Upstream["Upstream APIs"]
    API["api.openai.com • api.anthropic.com\napi.stripe.com • api.github.com • Custom APIs"]
  end

  WEB -->|"Cookie + X-Keyveil-CSRF"| CP
  MAC & CLI -->|"Bearer kvo_..."| CP
  CP --> VAULT
  SDK & CLI & MCP -->|"kvp_... token only (403 on /api/v1/*)"| DP
  DP --> POL
  POL -->|"Authorized → Decrypt in memory"| VAULT
  POL -->|"redirect: manual + injected secret"| API
  API --> SCRUB
  SCRUB -->|"[REDACTED_BY_KEYVEIL] + X-Keyveil-*"| SDK & CLI & MCP
```

---

## 🖥️ Native macOS Desktop App

Keyveil ships a native **Tauri 2** desktop client (`apps/desktop` — `Keyveil.app` / `.dmg` for macOS, cross-platform for Windows/Linux) built around the Obsidian Console (`packages/web`).

> **Direct Download:** Grab **`Keyveil_1.1.0_aarch64.dmg`** (Apple Silicon) from the [Latest GitHub Release](https://github.com/zhukapp/keyveil/releases/latest), or build from source below.

- **Obsidian Dual-Rail Org Bar** — Dedicated left workspace rail for instant switching across Organizations, Projects, Environments, and multi-server profiles (local dev, staging, production).
- **Configurable `⌘1`–`⌘9` Shortcuts** — Rapid keyboard navigation across organizations & workspaces, plus `⌘,` Settings, `⌘R` telemetry refresh, and `⌘⇧K` Emergency Kill Switch.
- **Contextual Settings** — Focused workspace & system settings view for server connections, RBAC, operator access tokens (`kvo_...`), webhooks, and keyboard preferences without sidebar clutter.
- **macOS Keychain `kvo_...` Storage** — Operator tokens live strictly in native OS Keychain (`com.zhuk.keyveil.desktop`) and flow through a zero-CORS Rust HTTP bridge (`redirect::Policy::none()`, origin-pinned, strict CSP) so tokens never enter WebView JS or `localStorage`.
- **Native Menu Bar Tray & Kill Switch** — Live connection status, pending HITL approvals count, instant Console focus, and one-click **Emergency Kill Switch**.

```bash
# Run in live dev mode
pnpm --filter @keyveil/desktop dev

# Build native macOS .app and .dmg bundles
pnpm --filter @keyveil/desktop build

# Launch the built macOS app
open apps/desktop/src-tauri/target/release/bundle/macos/Keyveil.app
```

In the app's **Connections** screen, add one or more Keyveil servers (`Server URL` like `http://localhost:4040` or `https://vault.example.com` + an **Operator Access Token `kvo_...`** minted from the Web UI). See [`apps/desktop/README.md`](apps/desktop/README.md) for architecture & Rust test details.

---

## 🧩 Drop-In SDK & MCP Integration

### Zero-Rewrite Official SDKs (`@keyveil/sdk`)

```ts
import OpenAI from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import { KeyveilClient } from '@keyveil/sdk';

const kv = new KeyveilClient({
  baseUrl: process.env.KEYVEIL_URL!,     // e.g. http://localhost:4040
  token: process.env.KEYVEIL_TOKEN!,     // kvp_... (NEVER a raw sk-... key)
});

const openai = new OpenAI(kv.openAIConfig('openai'));
const anthropic = new Anthropic(kv.anthropicConfig('anthropic'));
```

Or without importing `@keyveil/sdk`, set two environment variables:

```bash
export OPENAI_BASE_URL="http://localhost:4040/r/openai/v1"
export OPENAI_API_KEY="kvp_your_scoped_agent_token"

export ANTHROPIC_BASE_URL="http://localhost:4040/r/anthropic"
export ANTHROPIC_API_KEY="kvp_your_scoped_agent_token"
```

### Direct `@keyveil/sdk` Usage

```ts
import { KeyveilClient, KeyveilProxyError } from '@keyveil/sdk';

const kv = new KeyveilClient({
  baseUrl: 'http://localhost:4040',
  token: process.env.KEYVEIL_TOKEN!,
  defaultTimeoutMs: 15_000,
});

// 1. Inspect active grant scope (zero secret exposure)
const scope = await kv.whoami();

// 2. Scoped Reverse Proxy client (`kv.route(...)` or alias `kv.for(...)`)
const repo = await kv.for('github').get('/repos/zhukapp/keyveil');
console.log(repo.requestId, repo.decision, repo.redactionsCount, await repo.json());

// 3. Hardened Explicit Gateway (`/v1/proxy`) with HITL justification
try {
  const res = await kv.proxy('https://api.stripe.com/v1/refunds', {
    method: 'POST',
    json: { charge: 'ch_123', amount: 1000 },
    justification: 'Customer requested partial refund on ticket #4812',
  });
  console.log(await res.json());
} catch (err) {
  if (err instanceof KeyveilProxyError && err.isApprovalRequired) {
    console.log(`Waiting for human approval: ${err.approvalId} (req ${err.requestId})`);
  } else {
    throw err;
  }
}

// 4. Spawn child processes safely (unconditionally strips KEYVEIL_MASTER_KEY & raw secrets)
const safeEnv = kv.buildChildEnv(
  [{ provider: 'openai', routeSlug: 'openai' }],
  { baseEnv: process.env },
);
```

### Data-Plane-Only MCP Server (`@keyveil/mcp`)

Keyveil ships a zero-dependency stdio MCP server (`keyveil-mcp`) exposing **ONLY 2 safe data-plane tools** and **ZERO admin or vault-mutation tools**:

- **`keyveil_whoami`** — inspects active agent identity & grant scope.
- **`keyveil_proxy_request`** — calls upstream APIs through Keyveil Reverse Proxy (`route` + `path`) or Explicit Gateway (`targetUrl`), with automatic secret scrubbing.

**Claude Code / Cursor / Claude Desktop Configuration:**

```json
{
  "mcpServers": {
    "keyveil": {
      "command": "node",
      "args": ["/absolute/path/to/keyveil/packages/mcp/dist/index.js"],
      "env": {
        "KEYVEIL_URL": "http://localhost:4040",
        "KEYVEIL_TOKEN": "kvp_default_agent_token",
        "KEYVEIL_TOKENS": "{\"github\":\"kvp_github_readonly\",\"stripe\":\"kvp_stripe_hitl\",\"openai\":\"kvp_openai_prod\"}"
      }
    }
  }
}
```

---

## ⌨️ Admin + Dev CLI

Run via `keyveil` (installed bin), `docker exec keyveil keyveil ...`, or `node packages/cli/dist/index.js`.

### Authenticate & Run in Seconds

Mint an Operator Access Token (`kvo_...`) in the Web UI (**Settings & RBAC -> Operator Access Tokens**), then log in once (stored at `~/.keyveil/config.json` with strict `0700`/`0600` permissions; refuses `kvp_...` agent tokens):

```bash
# Authenticate CLI with an Operator Access Token (CI override: KEYVEIL_SERVER_URL + KEYVEIL_OPERATOR_TOKEN)
keyveil login --url http://localhost:4040 --token kvo_... --profile default

# Discover raw secrets across .env* files (STRICTLY masked — never prints raw values!)
keyveil lens .

# Push a local .env straight to Keyveil AND write a zero-secret .env.keyveil locally
keyveil import-env .env --push --project <projectId> --env prod --create-routes --out .env.keyveil

# Run any app or agent with safe proxy env vars ONLY (strips raw secrets & KEYVEIL_MASTER_KEY)
keyveil run --url http://localhost:4040 --token kvp_... \
  --route openai --provider openai -- node my-agent.js
```

<details>
<summary><strong>Control Plane Commands — Organizations, Projects, Write-Only Secrets &amp; Routes</strong></summary>

```bash
# Session management
keyveil login --url http://localhost:4040 --token kvo_... --profile default
keyveil logout --profile default

# Organizations & Projects
keyveil orgs ls
keyveil orgs create "ZHUK" --slug zhuk --description "Core engineering org"
keyveil projects ls --org zhuk
keyveil projects create "AI Platform" --org zhuk --slug ai-platform

# Write-Only Secrets (use --stdin so values never enter shell history!)
keyveil secrets ls --project <projectId> --env prod
printf '%s' "$RAW_KEY" | keyveil secrets add \
  --project <projectId> --env prod --name "OpenAI Prod" \
  --provider openai --auth-type bearer --host api.openai.com \
  --stdin --create-route
printf '%s' "$NEW_KEY" | keyveil secrets rotate <secretId> --stdin --note "Quarterly rotation"

# Push a local .env straight to Keyveil AND write a zero-secret .env.keyveil locally
keyveil import-env .env --push --project <projectId> --env prod --create-routes --out .env.keyveil

# Proxy Routes
keyveil routes ls --project <projectId>
```

</details>

<details>
<summary><strong>Governance Commands — Agents, Scoped Grants, HITL Approvals &amp; Kill Switch</strong></summary>

```bash
# Agents & Scoped Grants
keyveil agents ls --project <projectId>
keyveil agents create claude-code --project <projectId> --kind ai_agent
keyveil grants ls --agent <agentId>
keyveil grants mint --agent <agentId> --secret <secretId> --route <routeId> --rpm 60 --require-approval
keyveil grants revoke <grantId>

# Human-in-the-Loop (HITL) Approvals
keyveil approvals ls --status pending
keyveil approvals approve <approvalId> --duration 30 --note "Approved for release window"
keyveil approvals deny <approvalId> --note "Unexpected refund request"

# Emergency Kill Switch
keyveil kill-switch status
keyveil kill-switch on
keyveil kill-switch off
```

</details>

<details>
<summary><strong>Developer, Migration &amp; Data-Plane Commands — keygen, doctor, lens, import-env, whoami, proxy-test, run</strong></summary>

```bash
# Generate a 256-bit KEYVEIL_MASTER_KEY (v1:<64-hex>)
keyveil keygen

# Diagnose Node >= 24, KEYVEIL_MASTER_KEY format, /health, and kill switch state
keyveil doctor --url http://localhost:4040

# Recursively discover raw secrets in .env* files (STRICTLY masked — never prints raw values!)
keyveil lens .

# Generate a local zero-secret .env.keyveil template (offline mode)
keyveil import-env .env --out .env.keyveil --proxy-url http://localhost:4040

# Inspect active Data Plane grant scope & smoke-test a route
keyveil whoami --url http://localhost:4040 --token kvp_...
keyveil proxy-test --url http://localhost:4040 --token kvp_... --route openai --path /v1/models

# Run any command with safe proxy env vars injected in child process ONLY (strips raw secrets & KEYVEIL_MASTER_KEY)
keyveil run --url http://localhost:4040 --token kvp_... \
  --route openai --provider openai -- node my-agent.js
```

</details>

---

## ⚖️ How Keyveil Compares

| Capability | Keyveil (Self-Hosted) | Passport (Postman) | AgentKeys | Infisical |
|---|---|---|---|---|
| **Self-hosted single container (SQLite WAL, zero external DB)** | **Yes (`ghcr.io/zhukapp/keyveil`)** | Hybrid SaaS control plane | Yes | Complex multi-service stack |
| **Organizations -> Projects -> Envs + Write-Only Vault** | **Strict write-only** | Yes | Single workspace | Readback by default |
| **Drop-in Reverse Proxy (`/r/:slug/*`, zero OS CA certs)** | **Yes (`OPENAI_BASE_URL`, etc.)** | Forward MITM daemon + CA | Explicit gateway only | No |
| **Hardened Explicit Gateway (`/v1/proxy` + `X-Target-Url`)** | **Yes + mandatory `allowedHosts`** | CLI escape hatch | Yes | No |
| **Post-DNS SSRF blocking & `redirect: 'manual'`** | **Built-in (IPv4 + IPv6)** | Relies on VPC NetworkPolicy | Partial | N/A |
| **Streaming Response Secret Scrubbing (raw/URL/Base64/SSE)** | **Built-in (`X-Keyveil-Redactions`)** | No | No | No |
| **`{{vault:<alias>}}` + `allowedLocations` header pinning** | **Built-in** | Built-in | No | No |
| **7 Auth Types (Bearer, Basic, Header, Query, Cookie, JSON Body, OAuth2)** | **All 7 built-in** | Partial | 6 types | Static KV / dynamic DB |
| **HITL Approvals (1-time & JIT) + Honey Tokens + Kill Switch** | **Built-in free (MIT)** | Paid | Partial | Paid enterprise |
| **Native Tauri 2 Desktop App + Menu Bar Tray (`kvo_...` in OS Keychain)** | **Included** | Daemon tray only | No | No |
| **Admin + Dev CLI & Data-Plane-Only MCP Server** | **Included** | CLI + daemon | Basic | CLI (injects raw secrets) |

---

## 📚 Documentation & Community

- **[keyveil.zhuk.app](https://keyveil.zhuk.app)** — Official homepage, interactive architecture overview, and release links.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — System design, Control Plane & Data Plane HTTP contracts, and security invariants.
- **[SECURITY.md](SECURITY.md)** — Threat model, 3-tier envelope encryption, SSRF/redirect/response-scrubbing guarantees, master key rotation (`POST /api/v1/system/rewrap-keys`), and break-glass incident response.
- **[MIGRATION_GUIDE.md](MIGRATION_GUIDE.md)** — Step-by-step playbook for migrating existing apps & AI coding agents off raw `.env` files.
- **[CHANGELOG.md](CHANGELOG.md)** — Release history.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Local development setup, security invariants, and PR guide.
- **[apps/desktop/README.md](apps/desktop/README.md)** — Native macOS / Tauri 2 desktop client build & Rust security guide.
- **[LICENSE](LICENSE)** — MIT License (`Copyright (c) 2026 ZHUK`).

---

<div align="center">
  <br />
  Built with ❤️ by <a href="https://github.com/zhukapp"><strong>ZHUK</strong></a> · <a href="https://keyveil.zhuk.app">keyveil.zhuk.app</a> · <a href="LICENSE">MIT License</a>
</div>
