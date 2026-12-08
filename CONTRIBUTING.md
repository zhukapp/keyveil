# Contributing to Keyveil

Thank you for your interest in contributing to **Keyveil** (maintained by **ZHUK** under the MIT License)!

---

## Development Setup

### Prerequisites
- **Node.js >= 24.0.0** (Keyveil uses Node 24's built-in `node:sqlite` and `node:crypto` — zero native C++ addons)
- **pnpm >= 11.24.0** (`corepack enable && corepack prepare pnpm@11.24.0 --activate`)
- *(Optional, for macOS client)* **macOS 14+ & Swift 6 / Xcode 16+**

### Getting Started

```bash
git clone https://github.com/zhukapp/keyveil.git
cd keyveil
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
pnpm test
```

### Monorepo Layout

| Package / App | Purpose |
|---|---|
| `packages/shared` | Shared TypeScript types, header constants, provider templates & detector |
| `packages/core` | 3-tier envelope crypto, SQLite WAL store, policy engine, SSRF guard, response scrubber, parsers |
| `packages/server` | Hono HTTP server (Control Plane `/api/v1/*`, Reverse Proxy `/r/:slug/*`, Explicit Gateway `/v1/proxy`) |
| `packages/web` | React 19 + Vite + Tailwind CSS v4 Operator Dashboard |
| `packages/sdk` | Zero-dependency TypeScript SDK (`@keyveil/sdk`) |
| `packages/cli` | Zero-dependency Admin + Dev CLI (`@keyveil/cli`) |
| `packages/mcp` | Data-Plane-Only stdio MCP server (`@keyveil/mcp`) |
| `apps/macos` | Native SwiftUI macOS Admin Console & Menu Bar companion |

---

## Non-Negotiable Security Invariants

Every pull request must preserve Keyveil's core security invariants (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SECURITY.md](SECURITY.md)):

1. **Zero Plaintext Readback:** Never return decrypted secret values from any Control Plane endpoint, Data Plane endpoint, CLI command, MCP tool, or UI view.
2. **Strict Control-Plane / Data-Plane Split:**
   - Agent proxy tokens (`kvp_...` / `kvp_honey_...`) are ALWAYS rejected (`403`) on `/api/v1/*` and by `keyveil login`.
   - Operator Access Tokens (`kvo_...`) are ALWAYS rejected (`403`) on Data Plane routes (`/r/*`, `/v1/proxy`).
   - `@keyveil/mcp` exposes ONLY safe data-plane tools — never add admin or vault-mutation MCP tools.
3. **Authorize Before Decrypt:** All kill-switch, token, RBAC/org-scope, policy, rate-limit, SSRF, and HITL checks MUST execute before unwrapping DEKs or decrypting secrets.
4. **Zero Secret Leaks in Tests & Logs:** Never commit real credentials, `.env` files, or `.db` files. Always assert that secret values do not appear in CLI output, logs, or generated templates.
5. **Minimal Runtime Dependencies:** Keep `@keyveil/core`, `@keyveil/sdk`, `@keyveil/cli`, and `@keyveil/mcp` free of external runtime dependencies (Node 24 built-ins + workspace packages only).

---

## Pull Request Checklist

- [ ] `pnpm build` succeeds cleanly across all workspace packages
- [ ] `pnpm typecheck` passes with zero TypeScript errors
- [ ] `pnpm test` passes 100%, including unit tests covering your changes
- [ ] Security-sensitive changes include regression tests verifying fail-closed behavior
- [ ] Docs (`README.md`, `SECURITY.md`, `MIGRATION_GUIDE.md`, `CHANGELOG.md`) are updated if behavior or CLI flags changed

---

## Reporting Security Vulnerabilities

Please **do not** open public issues for security vulnerabilities. Follow the private disclosure guidance in [SECURITY.md](SECURITY.md).
