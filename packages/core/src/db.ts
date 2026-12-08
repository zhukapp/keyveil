import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const transactionDepths = new WeakMap<DatabaseSync, number>();

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS system_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  initialized INTEGER NOT NULL DEFAULT 0,
  global_kill_switch INTEGER NOT NULL DEFAULT 0,
  strict_write_only INTEGER NOT NULL DEFAULT 1,
  max_body_bytes INTEGER NOT NULL DEFAULT 10485760,
  default_rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  environments_json TEXT NOT NULL DEFAULT '["dev","staging","prod"]',
  wrapped_dek TEXT NOT NULL,
  dek_key_version TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operator_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  allowed_org_ids_json TEXT,
  expires_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  environment TEXT NOT NULL,
  folder TEXT NOT NULL DEFAULT '/',
  name TEXT NOT NULL,
  alias TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'custom',
  auth_type TEXT NOT NULL,
  masked_preview TEXT NOT NULL,
  allowed_hosts_json TEXT NOT NULL,
  allowed_locations_json TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  current_version INTEGER NOT NULL DEFAULT 1,
  health_status TEXT NOT NULL DEFAULT 'unknown',
  last_error TEXT,
  last_used_at TEXT,
  expires_at TEXT,
  rotation_interval_days INTEGER,
  is_honey_token INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(project_id, environment, alias)
);

CREATE TABLE IF NOT EXISTS secret_versions (
  id TEXT PRIMARY KEY,
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  auth_tag TEXT NOT NULL,
  masked_preview TEXT NOT NULL,
  key_version TEXT NOT NULL,
  note TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(secret_id, version)
);

CREATE TABLE IF NOT EXISTS proxy_routes (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  environment TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  upstream_base_url TEXT NOT NULL,
  allowed_hosts_json TEXT NOT NULL,
  allowed_methods_json TEXT NOT NULL,
  allowed_path_globs_json TEXT NOT NULL,
  allowed_locations_json TEXT NOT NULL,
  strip_request_headers_json TEXT NOT NULL DEFAULT '[]',
  inject_headers_json TEXT NOT NULL DEFAULT '{}',
  allow_private_upstream INTEGER NOT NULL DEFAULT 0,
  require_approval INTEGER NOT NULL DEFAULT 0,
  approval_methods_json TEXT NOT NULL DEFAULT '["POST","PUT","PATCH","DELETE"]',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'ai_agent',
  enabled INTEGER NOT NULL DEFAULT 1,
  kill_switch INTEGER NOT NULL DEFAULT 0,
  rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
  daily_request_limit INTEGER,
  trusted_cidrs_json TEXT NOT NULL DEFAULT '[]',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_grants (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  route_id TEXT REFERENCES proxy_routes(id) ON DELETE SET NULL,
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  token_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  allowed_methods_json TEXT,
  allowed_path_globs_json TEXT,
  rate_limit_rpm INTEGER,
  max_uses INTEGER,
  use_count INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  require_approval INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  is_honey_token INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  agent_name TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES agent_grants(id) ON DELETE CASCADE,
  route_id TEXT REFERENCES proxy_routes(id) ON DELETE SET NULL,
  route_slug TEXT,
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  secret_name TEXT NOT NULL,
  method TEXT NOT NULL,
  target_url TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  justification TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  grant_duration_minutes INTEGER,
  decided_by TEXT,
  decision_note TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  decided_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  timestamp TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_label TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  method TEXT,
  target_host TEXT,
  target_path TEXT,
  status_code INTEGER,
  decision TEXT NOT NULL,
  reason TEXT,
  duration_ms INTEGER,
  request_id TEXT,
  redactions_count INTEGER NOT NULL DEFAULT 0,
  tokens_used INTEGER,
  source_ip TEXT,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  events_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  signing_secret_encrypted TEXT NOT NULL,
  signing_secret_key_version TEXT NOT NULL,
  signing_secret_preview TEXT NOT NULL,
  last_delivered_at TEXT,
  last_status INTEGER,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS migration_apps (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  repo_or_path TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT 'prod',
  status TEXT NOT NULL DEFAULT 'not_started',
  proxy_mode TEXT NOT NULL DEFAULT 'reverse_proxy',
  assigned_secret_ids_json TEXT NOT NULL DEFAULT '[]',
  agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_secrets_project_env ON secrets(project_id, environment);
CREATE INDEX IF NOT EXISTS idx_secret_versions_secret_ver ON secret_versions(secret_id, version);
CREATE INDEX IF NOT EXISTS idx_routes_slug ON proxy_routes(slug);
CREATE INDEX IF NOT EXISTS idx_routes_secret ON proxy_routes(secret_id);
CREATE INDEX IF NOT EXISTS idx_grants_token_hash ON agent_grants(token_hash);
CREATE INDEX IF NOT EXISTS idx_grants_agent ON agent_grants(agent_id);
CREATE INDEX IF NOT EXISTS idx_approvals_lookup ON approvals(agent_id, grant_id, request_fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_logs(decision);
CREATE INDEX IF NOT EXISTS idx_migrations_project ON migration_apps(project_id);
CREATE INDEX IF NOT EXISTS idx_operator_tokens_hash ON operator_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_operator_tokens_user ON operator_tokens(user_id);
`;

function migrateLegacyProjectsToOrganizations(db: DatabaseSync, now: string): void {
  const columns = db.prepare('PRAGMA table_info(projects)').all() as unknown as Array<{
    name: string;
  }>;
  const hasOrgId = columns.some((c) => c.name === 'organization_id');

  if (!hasOrgId) {
    runInTransaction(db, () => {
      let defaultOrg = db
        .prepare(`SELECT id FROM organizations WHERE slug = 'default' LIMIT 1`)
        .get() as unknown as { id: string } | undefined;

      if (!defaultOrg) {
        const orgId = randomUUID();
        db.prepare(
          `INSERT INTO organizations (id, slug, name, description, created_at, updated_at)
           VALUES (?, 'default', 'Default Organization', 'Migrated default Keyveil organization', ?, ?)`,
        ).run(orgId, now, now);
        defaultOrg = { id: orgId };
      }

      db.exec(
        'ALTER TABLE projects ADD COLUMN organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE;',
      );
      db.prepare(`UPDATE projects SET organization_id = ? WHERE organization_id IS NULL`).run(
        defaultOrg.id,
      );
    });
  } else {
    // Ensure any null organization_id rows (if any) are backfilled safely
    const orphanCount = db
      .prepare(`SELECT COUNT(*) AS cnt FROM projects WHERE organization_id IS NULL`)
      .get() as unknown as { cnt: number };
    if (Number(orphanCount?.cnt ?? 0) > 0) {
      runInTransaction(db, () => {
        let defaultOrg = db
          .prepare(`SELECT id FROM organizations WHERE slug = 'default' LIMIT 1`)
          .get() as unknown as { id: string } | undefined;
        if (!defaultOrg) {
          const orgId = randomUUID();
          db.prepare(
            `INSERT INTO organizations (id, slug, name, description, created_at, updated_at)
             VALUES (?, 'default', 'Default Organization', 'Default Keyveil organization', ?, ?)`,
          ).run(orgId, now, now);
          defaultOrg = { id: orgId };
        }
        db.prepare(`UPDATE projects SET organization_id = ? WHERE organization_id IS NULL`).run(
          defaultOrg.id,
        );
      });
    }
  }

  db.exec('CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(organization_id);');
}

/** Open SQLite database via `node:sqlite`, creating parent directory if needed, applying WAL pragmas and schema. */
export function openDatabase(dbPath: string): DatabaseSync {
  const isMemory = dbPath === ':memory:' || dbPath.startsWith('file::memory:');
  if (!isMemory && !dbPath.startsWith('file:')) {
    const parentDir = path.dirname(path.resolve(dbPath));
    fs.mkdirSync(parentDir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA synchronous = NORMAL;');
  db.exec(SCHEMA_SQL);

  const now = new Date().toISOString();
  migrateLegacyProjectsToOrganizations(db, now);

  db.prepare(
    `INSERT OR IGNORE INTO system_settings
      (id, initialized, global_kill_switch, strict_write_only, max_body_bytes, default_rate_limit_rpm, updated_at)
     VALUES (1, 0, 0, 1, 10485760, 120, ?)`,
  ).run(now);

  return db;
}

/** Execute a synchronous callback inside an atomic SQLite transaction (supporting nested savepoints). */
export function runInTransaction<T>(db: DatabaseSync, fn: () => T): T {
  const depth = transactionDepths.get(db) ?? 0;
  const savepoint = `kv_sp_${depth}`;

  if (depth === 0) {
    db.exec('BEGIN IMMEDIATE');
  } else {
    db.exec(`SAVEPOINT ${savepoint}`);
  }
  transactionDepths.set(db, depth + 1);

  try {
    const result = fn();
    if (depth === 0) {
      db.exec('COMMIT');
    } else {
      db.exec(`RELEASE SAVEPOINT ${savepoint}`);
    }
    return result;
  } catch (err) {
    try {
      if (depth === 0) {
        db.exec('ROLLBACK');
      } else {
        db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}`);
        db.exec(`RELEASE SAVEPOINT ${savepoint}`);
      }
    } catch {
      // Ignore secondary rollback error
    }
    throw err;
  } finally {
    if (depth === 0) {
      transactionDepths.delete(db);
    } else {
      transactionDepths.set(db, depth);
    }
  }
}
