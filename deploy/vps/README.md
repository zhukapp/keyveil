# Deploying Keyveil on a Production VPS (Caddy Auto-HTTPS + GHCR)

Keyveil runs as a single lightweight Node 24 container (`ghcr.io/zhukapp/keyveil:latest`) supporting both **`linux/amd64`** and **`linux/arm64`**, fronted by **Caddy** for automatic Let's Encrypt TLS and zero-buffering SSE streaming.

---

## 1. Pick & Provision a VPS

Keyveil uses ~60–120 MB of RAM at rest and needs almost no CPU. Recommended starter tiers:

| Provider | Plan | Specs | Est. Cost |
|---|---|---|---|
| **Hetzner Cloud** | `CAX11` (ARM64) or `CX22` (x86) | 2 vCPU, 4 GB RAM, 40 GB NVMe | ~\$4–5 / mo |
| **DigitalOcean** | Basic Regular Droplet | 1–2 vCPU, 2 GB RAM, 50 GB SSD | \$12–18 / mo |
| **Vultr / Linode** | Regular Cloud Compute | 1–2 vCPU, 2 GB RAM | \$10–12 / mo |

- **OS:** Ubuntu 24.04 / 26.04 LTS (or Debian 12+)
- **SSH Auth:** Add your SSH public key during VPS creation (disable password SSH login).

---

## 2. Point Your Domain DNS to the VPS

Create an **`A`** record in your DNS provider:

```text
Type: A
Name: vault               (or whatever subdomain you want, e.g. secrets.yourdomain.com)
Value: <YOUR_VPS_IPv4>
TTL: Auto / 300
```

> **Cloudflare DNS users:** Set Proxy Status to **DNS Only (grey cloud)** so Caddy can complete Let's Encrypt HTTP-01/TLS-ALPN-01 issuance directly and handle long-lived SSE streams cleanly. (Or switch to Full Strict once Caddy has its cert.)

---

## 3. Run the 1-Line Bootstrap Installer on Your VPS

SSH into your VPS (`ssh root@<YOUR_VPS_IPv4>`) and run:

```bash
curl -fsSL https://raw.githubusercontent.com/zhukapp/keyveil/main/deploy/vps/bootstrap-vps.sh \
  | sudo KEYVEIL_DOMAIN=vault.yourdomain.com bash
```

This automatically:
1. Installs Docker Engine + Docker Compose plugin, `ufw`, `fail2ban`, and `unattended-upgrades`.
2. Locks down `ufw` to allow ONLY SSH (`22/tcp`) and Caddy HTTPS/HTTP (`80/tcp`, `443/tcp`, `443/udp`).
3. Generates a fresh 256-bit `KEYVEIL_MASTER_KEY` (`v1:<64-hex>`) in `/opt/keyveil/.env` (`chmod 600`).
4. Pulls `ghcr.io/zhukapp/keyveil:latest` and starts Keyveil (isolated on a private Docker network, read-only rootfs, `cap_drop: ALL`) behind Caddy auto-HTTPS.

> **CRITICAL:** Copy the `KEYVEIL_MASTER_KEY` printed at the end into **1Password / Bitwarden / offline backup**. If your VPS disk fails, you need BOTH the backup DB and `KEYVEIL_MASTER_KEY` to restore.

---

## 4. First-Run Setup & Connect Your Desktop App + CLI

1. Open `https://vault.yourdomain.com` in your browser and complete the **Setup Wizard** (create your Admin account & initial Organization, e.g. `ZHUK`).
2. Go to **Settings & RBAC → Operator Access Tokens (`kvo_...`)** and click **Create Operator Token**.
3. Connect the **Keyveil Tauri 2 macOS App**:
   - Open `Keyveil.app` → **Add Server** → URL: `https://vault.yourdomain.com` + paste your `kvo_...` token → **Test Connection** → **Save & Connect**.
4. Connect the **Admin CLI**:
   ```bash
   keyveil login --url https://vault.yourdomain.com --token kvo_YOUR_TOKEN
   keyveil doctor --url https://vault.yourdomain.com
   ```

---

## 5. Day-2 Operations (Updates & Backups)

```bash
# Pull latest GHCR release and restart cleanly
sudo bash /opt/keyveil/update.sh

# Create an atomic online WAL-safe SQLite backup (/opt/keyveil/backups/*.db.gz)
sudo bash /opt/keyveil/backup.sh

# Schedule nightly 3:00 AM UTC backups
(sudo crontab -l 2>/dev/null; echo '0 3 * * * /opt/keyveil/backup.sh') | sudo crontab -

# Inspect logs
sudo docker compose -f /opt/keyveil/docker-compose.yml logs -f keyveil caddy
```

*(Recommended: sync `/opt/keyveil/backups/` off-box to S3/R2/Backblaze via `rclone` — remember the SQLite DB is already AES-256-GCM envelope-encrypted, and NEVER upload `.env` / `KEYVEIL_MASTER_KEY` to the same bucket.)*
