# Changelog

All notable changes to **Keyveil** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-04

### Added
- **Zero-Exposure Write-Only Vault (`@keyveil/core`, `@keyveil/server`)**:
  - 3-tier envelope encryption (`KEYVEIL_MASTER_KEY` key ring -> HKDF-SHA256 per-project KEK -> AES-256-GCM wrapped project DEK -> AES-256-GCM secret payload with row-bound AAD `projectId|secretId|version|environment`).
  - Zero-downtime master key rotation (`POST /api/v1/system/rewrap-keys` and comma-separated versioned key ring `v2:<hex>,v1:<hex>`).
  - Immutable secret version history with 1-click rollback and passive 401/403 health auto-detection.
  - Support for all 7 credential injection auth types (`bearer`, `basic`, `custom_header`, `query_param`, `cookie` with DevTools Cookie Paste-All parser, `body_json`, and `oauth2` with locked concurrent refresh).
- **Organizations -> Projects -> Environments -> Keys Hierarchy**:
  - Multi-organization vault management (`GET/POST/PATCH/DELETE /api/v1/organizations`) with automatic live SQLite migration from pre-organization schemas.
  - Scoped **Operator Access Tokens (`kvo_...`)** for the native Tauri 2 desktop app and Admin CLI, strictly separated from Data Plane agent proxy tokens (`kvp_...`).
- **Dual-Mode Credential-Injecting Proxy**:
  - **Drop-In Reverse Proxy (`/r/:routeSlug/*`)** for zero-rewrite SDK migration (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `RESEND_BASE_URL`, Octokit `baseUrl`, Gemini `x-goog-api-key`).
  - **Hardened Explicit Gateway (`/v1/proxy` + `X-Target-Url`)** with mandatory `allowedHosts`, `allowedMethods`, `allowedPathGlobs`, and `allowedLocations` header pinning.
  - Pre-decrypt policy engine, post-DNS SSRF defense (IPv4 + full IPv6 private/metadata/transition blocking), `redirect: 'manual'`, and streaming **Anti-Reflection Response Scrubber** (raw, URL-encoded, Base64, URL-safe Base64 across SSE chunks).
- **Governance, Approvals & Tamper-Evident Audit**:
  - Human-in-the-Loop (HITL) approvals (1-time & timed JIT windows bound to request body SHA-256), Honey Tokens (`kvp_honey_...`), per-agent & Global Emergency Kill Switches, HMAC-SHA256 signed webhooks, and SHA-256 hash-chained audit logs with JSONL/CSV export.
- **Operator Web Dashboard (`@keyveil/web`)**:
  - React 19 + Vite + Tailwind CSS v4 console featuring Organization/Project/Environment switcher, Bulk `.env` Importer, Paste `cURL` Route Importer, HITL Approval Queue, Operator Access Token (`kvo_...`) manager, and Migration Planner.
- **Developer & AI Agent Ecosystem (`@keyveil/sdk`, `@keyveil/cli`, `@keyveil/mcp`)**:
  - Zero-dependency TypeScript SDK (`KeyveilClient`, `ScopedRouteClient`, `openAIConfig`, `anthropicConfig`, hardened `buildChildEnv`).
  - Complete Admin + Dev CLI (`login`, `logout`, `orgs`, `projects`, `secrets`, `import-env --push`, `routes`, `agents`, `grants`, `approvals`, `kill-switch`, `keygen`, `doctor`, `lens`, `whoami`, `proxy-test`, `run`).
  - Data-Plane-Only stdio MCP server (`keyveil_whoami`, `keyveil_proxy_request` — zero admin/mutation tools).
- **Native Desktop App (`apps/desktop` — Tauri 2)**:
  - Reuses the exact Obsidian Web Console UI (`@keyveil/web`) inside a native Tauri 2 macOS `.app` / `.dmg` bundle with OS Keychain storage for `kvo_...` tokens, a zero-CORS Rust HTTP bridge (tokens never enter JS/`localStorage`), multi-server switcher, and native Menu Bar tray with Emergency Kill Switch.
- **Public Open-Source & Multi-Arch Docker Release (`ZHUK` / MIT)**:
  - Automated GitHub Actions CI and multi-arch (`linux/amd64`, `linux/arm64`) OCI image publishing to `ghcr.io/zhukapp/keyveil` with SBOM & provenance attestations.
  - Zero-clone `docker-compose.release.yml` with read-only rootfs, non-root UID 1001, `cap_drop: [ALL]`, and optional Caddy TLS reverse proxy.
