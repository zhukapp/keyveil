# Keyveil Desktop

Native macOS desktop client for Keyveil built with **Tauri 2**, wrapping the `@keyveil/web` Obsidian Console with:

- **Native OS Keychain Storage** — Operator tokens (`kvo_...`) are stored exclusively in the native OS Keychain (`com.zhuk.keyveil.desktop`) via Rust `keyring` and never touch `localStorage`, cookies, WebView storage, or `profiles.json`.
- **Zero-CORS Rust HTTP Bridge** — All API calls flow through Tauri IPC (`keyveil_request`) to a Rust `reqwest` (`rustls-tls`) client with `redirect::Policy::none()`, strict path origin pinning, and automatic `Authorization: Bearer kvo_...` injection.
- **Native macOS Menu Bar Tray** — Live connection state, pending approvals count, quick Console focus, and one-click Emergency Kill Switch trigger (`keyveil://toggle-kill-switch`).
- **Multi-Server Profiles** — Switch seamlessly between local dev, staging, and production Keyveil deployments.

---

## Prerequisites

- **Node.js 20+** and **pnpm 9+**
- **Rust toolchain** (`rustc` + `cargo`, stable 1.80+)
- **macOS 13.0+** with Xcode Command Line Tools (`xcode-select --install`) for `.app` and `.dmg` bundles

---

## Development

Start a Keyveil server (default `http://localhost:4040`), then run the desktop app in live-reload dev mode from the repository root:

```bash
pnpm --filter @keyveil/desktop dev
```

This starts Vite (`pnpm --filter @keyveil/web dev` on `http://localhost:5173`) and launches the native Tauri 2 shell against it.

---

## Building `.app` & `.dmg` Bundles

Build the production macOS application bundle and disk image:

```bash
# Build both .app and .dmg
pnpm --filter @keyveil/desktop build

# Or build only .app / explicit .app + .dmg targets
pnpm --filter @keyveil/desktop build:app
pnpm --filter @keyveil/desktop build:dmg
```

Tauri automatically compiles `@keyveil/shared` and `@keyveil/web` (`packages/web/dist`) before packaging. Outputs are written to:

- `apps/desktop/src-tauri/target/release/bundle/macos/Keyveil.app`
- `apps/desktop/src-tauri/target/release/bundle/dmg/Keyveil_1.1.0_*.dmg`

---

## Testing the Rust Backend

Run the full Rust unit & integration test suite (uses an isolated `InMemoryTokenStore` and loopback HTTP server — never touches your real macOS Keychain):

```bash
pnpm --filter @keyveil/desktop test:rust
# or directly:
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

---

## Security Architecture & Keychain Guarantees

1. **Zero Token Exposure to WebView JS**: `kvo_...` operator tokens are accepted over IPC during profile creation/rotation, validated in Rust, and immediately persisted in the OS Keychain (`service = "com.zhuk.keyveil.desktop"`, `account = <profile_id>`). No IPC command ever returns a token back to JavaScript.
2. **Strict Token Type Enforcement**: Agent proxy tokens (`kvp_...`) and honeypot tokens (`kvp_honey_...`) are hard-rejected at validation time. Only Operator tokens (`kvo_...`, >= 12 chars) are accepted.
3. **Hardened Local Metadata**: Non-secret profile metadata (`id`, `name`, `serverUrl`, `lastConnectedAt`) is written atomically to `<app_data_dir>/profiles.json` with `0700` directory and `0600` file permissions on Unix.
4. **Origin-Pinned, No-Redirect HTTP Bridge**: Server URLs reject non-HTTP(S) schemes and embedded credentials (`user:pass@host`). Request paths must start with `/`, cannot start with `//`, and are verified against the profile's origin before dispatch. Redirects are disabled (`redirect::Policy::none()`) so `Bearer` headers can never leak across hosts.
5. **Strict Content Security Policy**: WebView `connect-src` is locked down to `'self' ipc: http://ipc.localhost` — forcing all network traffic through the Rust bridge.
