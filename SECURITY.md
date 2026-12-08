# Security Architecture & Operations Guide

Keyveil is engineered around one non-negotiable invariant: **humans, applications, and AI agents get scoped API access without ever possessing raw secrets.**

---

## 1. Threat Model

Keyveil is designed to defend against the following real-world threat scenarios:

| Threat | Attack Vector | Keyveil Mitigation |
|---|---|---|
| **Prompt Injection / Compromised AI Agent** | Malicious prompt tricks an agent into printing `process.env`, reading `.env`, or calling an attacker webhook with API keys in the request body or query string. | Raw keys do not exist in the agent's filesystem or env. `allowedHosts` prevents calls to attacker domains. `allowedLocations` locks LLM/API secrets to headers only so `{{vault:...}}` cannot be expanded inside prompt bodies or URLs. |
| **Echo / Reflection Exfiltration** | Agent calls a benign-looking echo endpoint or triggers an upstream error that echoes back the injected `Authorization` header in the response body or headers. | Streaming **Anti-Reflection Response Scrubber** strips `set-cookie` and spoofed `x-keyveil-*` headers and scrubs every occurrence of injected secret values (raw, `encodeURIComponent`, `encodeURI`, Base64, URL-safe Base64) across headers, JSON, and chunked SSE streams, replacing with `[REDACTED_BY_KEYVEIL]`. |
| **HTTP Redirect Credential Leakage** | Upstream server responds with `302 Location: https://attacker.tld/steal`, hoping the HTTP client replays the `Authorization` header. | Every upstream fetch enforces `redirect: 'manual'`. Keyveil NEVER automatically follows redirects with injected credentials. |
| **SSRF & Cloud Metadata Theft** | Agent passes `X-Target-Url: http://169.254.169.254/latest/meta-data` or uses DNS rebinding to reach `127.0.0.1` / RFC1918 internal services. | Mandatory host allowlist (`allowedHosts`) PLUS **Post-DNS SSRF Guard**: DNS is resolved prior to fetch and rejected if any IP falls inside loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), or IPv6 ULA (`fc00::/7`) unless explicitly overridden by an admin (`allowPrivateUpstream`). |
| **Insider / Operator Plaintext Theft** | Admin or developer logs into the dashboard or calls `/api/v1/secrets/:id` to exfiltrate production keys. | **Strict Write-Only Vault**: no UI view, Control Plane endpoint, or Data Plane endpoint ever returns decrypted secret values. Secrets return masked fingerprints (`sk-p••••9f2a`) only. |
| **Data-Plane Privilege Escalation** | Agent attempts to use its `kvp_...` proxy token against `/api/v1/*` control-plane endpoints or admin MCP tools. | **Hard Control-Plane / Data-Plane Split**: `kvp_...` tokens are unconditionally rejected (`403`) on all `/api/v1/*` routes. `@keyveil/mcp` exposes ONLY `keyveil_whoami` and `keyveil_proxy_request`. |
| **Database Exfiltration / Row-Swapping** | Attacker steals `keyveil.db` from disk or swaps ciphertext blobs between projects/environments. | 3-tier envelope encryption (Master Key stays outside SQLite) + AES-256-GCM **AAD** bound to `(projectId\|secretId\|version\|environment)`. Swapping any row's ciphertext fails authentication tag verification. |
| **Audit Log Tampering** | Compromised host attempts to edit or delete historical audit rows to hide exfiltration. | Every audit entry stores `entryHash = SHA-256(prevHash + canonicalJson)` inside an atomic SQLite transaction. Any deletion or modification breaks chain verification (`/api/v1/audit/verify`). |
| **Stolen Proxy Token / Canary Detection** | A `kvp_...` token is leaked from CI or an agent workspace. | Instant 0ms revocation via SHA-256 token lookup in SQLite WAL, optional `maxUses` / `expiresAt` / `trustedCidrs`, **Honey Tokens** (`kvp_honey_...`) that trip high-severity alerts & webhooks immediately, and per-agent + global **Emergency Kill Switches**. |

---

## 2. Cryptographic Design (3-Tier Envelope Encryption)

```text
KEYVEIL_MASTER_KEY (env var / external KMS secret, NEVER stored in SQLite)
  │   Format: v1:<64-hex>  or rotating ring: v2:<64-hex>,v1:<64-hex>
  │
  ├──► HKDF-SHA256(ikm=masterKey[v], salt=projectSalt, info="keyveil:kek:v1:<projectId>:<v>", len=32)
  │       └──► Project KEK (256-bit, derived in memory)
  │              │
  │              └──► AES-256-GCM wraps per-project random 256-bit DEK (stored wrapped in `projects`)
  │
  └──► Secret Payload Encryption (per secret version in `secret_versions`):
          Cipher:  AES-256-GCM (random 96-bit IV + 128-bit auth tag)
          Key:     Unwrapped Project DEK
          AAD:     UTF-8(`${projectId}|${secretId}|${version}|${environment}`)
```

Additional cryptographic primitives (all Node 24 built-in `node:crypto` — zero third-party crypto packages):

- **Operator Passwords:** `crypto.scryptSync` with random 16-byte per-user salt, verified using `crypto.timingSafeEqual`.
- **Agent Proxy Tokens (`kvp_...` / `kvp_honey_...`):** 32 bytes of `crypto.randomBytes`, shown **once** upon grant creation; only the non-secret prefix and **SHA-256 digest** are persisted in SQLite.
- **Session Auth & CSRF:** `HttpOnly; SameSite=Lax` cookie (`keyveil_session`, `Secure` when `KEYVEIL_COOKIE_SECURE=true`) paired with mandatory `X-Keyveil-CSRF` header on state-changing `/api/v1/*` requests.
- **Webhooks:** Outgoing alerts signed with `HMAC-SHA256` over `<timestamp>.<body>` in `X-Keyveil-Signature`.

---

## 3. Pre-Decrypt Authorization Pipeline

Keyveil enforces **Authorize Before Decrypt** on every request to `/r/:routeSlug/*` and `/v1/proxy`. Plaintext is NEVER decrypted unless ALL checks pass in order:

1. **Global Kill Switch** — immediate `503` denial if active.
2. **Caller Token Resolution** — SHA-256 lookup (`X-Keyveil-Token` → `Authorization: Bearer` → `x-api-key` → `x-goog-api-key` → `apikey`).
3. **Honey Token Detection** — if `isHoneyToken` is true, log `honey_token`, fire `security.honey_token` webhook, deny `403`.
4. **Agent & Grant Liveness** — agent enabled, per-agent `killSwitch == false`, grant enabled, not revoked, not expired, `useCount < maxUses`.
5. **Network Identity** — client IP checked against `agent.trustedCidrs`.
6. **Destination & Action Policy** — `allowedHosts`, `allowedMethods`, `allowedPathGlobs` (after path traversal `..` normalization), and `allowedLocations`.
7. **Rate Limiting** — sliding-window RPM and daily request caps.
8. **Post-DNS SSRF Check** — DNS resolution validated against private/loopback/metadata IP ranges.
9. **HITL Approval Gate** — if route or grant requires approval for this method, creates/reuses pending approval request and returns **`403 Forbidden`** (`application/problem+json` with `code: "approval_required"`) and `X-Keyveil-Approval-Id` header.
10. **Decrypt & Inject** — only now does Keyveil unwrap the DEK, decrypt the payload (verifying AAD), inject the credential, strip the caller's `kvp_...` token, fetch upstream with `redirect: 'manual'`, scrub the response stream, record passive 401/403 health, and append to the hash-chained audit log.

---

## 4. Zero-Downtime Master Key Rotation

Keyveil supports a versioned comma-separated master key ring so you can rotate `KEYVEIL_MASTER_KEY` without downtime or re-entering secrets:

1. **Generate a new key version** (e.g. `v2`):
   ```bash
   keyveil keygen --version v2
   # Output: v2:<64-hex>
   ```
2. **Prepend the new key to `KEYVEIL_MASTER_KEY`** (first entry is the active encryption key; remaining entries remain available for decryption):
   ```bash
   KEYVEIL_MASTER_KEY="v2:<new-64-hex>,v1:<old-64-hex>"
   ```
3. **Restart Keyveil** (`docker compose up -d` or `systemctl restart keyveil`). Verify with `keyveil doctor` that both `v2` and `v1` appear in the key ring.
4. **Re-wrap project DEKs onto `v2`** by calling **`POST /api/v1/system/rewrap-keys`** (admin session + `X-Keyveil-CSRF`) or clicking **"Re-wrap All DEKs to Active Key"** under **Settings & RBAC → Master Key Ring** in the Web UI. All existing secrets remain readable seamlessly because DEKs (and encrypted webhook signing secrets) are re-wrapped atomically under the new active KEK.
5. **Verify** that all projects show `dek_key_version = v2` and test critical routes with `keyveil proxy-test`.
6. **Retire `v1`** by updating `KEYVEIL_MASTER_KEY="v2:<new-64-hex>"` and restarting Keyveil. Securely destroy backups of `v1` according to your retention policy.

> [!CAUTION]
> Back up your `KEYVEIL_MASTER_KEY` in an offline password manager or hardware KMS before retiring an old key version. If `KEYVEIL_MASTER_KEY` is lost, secrets encrypted inside `keyveil.db` are cryptographically unrecoverable.

---

## 5. Break-Glass Incident Response

If you suspect an agent, laptop, CI runner, or proxy token has been compromised:

### Step 1: Stop the Bleeding Immediately (0ms)
- **Single token:** Open **Agents & Tokens** → click **Revoke** on the grant (takes effect immediately; no JWT TTL window).
- **Single compromised agent:** Toggle the agent's **Kill Switch** (`PATCH /api/v1/agents/:id` with `{ "killSwitch": true }`).
- **Site-wide emergency:** Toggle the **Global Kill Switch** in the dashboard top bar (`PATCH /api/v1/system` with `{ "globalKillSwitch": true }`). Every proxy call across all agents immediately fails closed.

### Step 2: Verify Forensic Audit Integrity
- Open **Audit & Webhooks** → click **Verify Hash Chain** (or `GET /api/v1/audit/verify`).
- Confirm `{ "valid": true, "brokenAtSeq": null }` across all entries.
- Export immutable evidence via `GET /api/v1/audit/export?format=jsonl` (or `csv`).
- Inspect `decision: honey_token`, `decision: redacted`, and `decision: deny` events along with `sourceIp`, `targetHost`, `targetPath`, and `requestId`.

### Step 3: Rotate & Recover
- Note that even if a `kvp_...` proxy token leaked, the **raw upstream API key was never exposed** to the attacker.
- If the attacker made unauthorized calls using the leaked `kvp_...` token before revocation, rotate the upstream provider key and update it in Keyveil via **Secrets Vault → Rotate Secret** (previous versions are retained for rollback if needed).
- Re-enable unaffected agents or disable the Global Kill Switch once verified.

---

## 6. Hardened Self-Hosting Checklist

- Run behind HTTPS TLS termination (see commented Caddy block in `docker-compose.yml`) with `KEYVEIL_COOKIE_SECURE=true` and `KEYVEIL_TRUST_PROXY=true`.
- Keep the Keyveil container non-root (`uid 1001`), read-only rootfs, `cap_drop: [ALL]`, and `no-new-privileges: true` (configured by default in `docker-compose.yml`).
- Bind Keyveil to `127.0.0.1` or a private VPN/Tailscale/VPC interface rather than exposing the Control Plane dashboard to the public internet.
- Configure `trustedCidrs` on high-privilege CI and production service agents.
- Enable **HITL Approvals** on destructive methods (`DELETE`, Stripe refunds, DNS/Cloudflare mutations, GitHub force/delete endpoints).
- Configure HMAC-signed webhooks (`security.honey_token`, `security.redaction`, `security.ssrf_blocked`, `secret.degraded`, `approval.requested`) to alert Slack/PagerDuty/SIEM.
- Perform encrypted periodic backups of `/data/keyveil.db` (separately from `KEYVEIL_MASTER_KEY`).

---

## 7. Reporting a Vulnerability

If you discover a security vulnerability in Keyveil, please **do not** open a public GitHub issue with exploit details. Report it privately to your security maintainers with reproduction steps, affected package(s), and impact assessment so a patched release can be coordinated before public disclosure.
