import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  encryptSecretPayload,
  generateMasterKey,
  generateProjectDek,
  parseMasterKeyRing,
  wrapProjectDek,
} from '../crypto.js';
import { KeyveilError } from '../ssrf.js';
import { KeyveilStore } from '../vault-store.js';

const openStores: KeyveilStore[] = [];
const tempDirs: string[] = [];

function createTestStore(masterKey = generateMasterKey('v1'), dbPath = ':memory:'): KeyveilStore {
  const store = new KeyveilStore({ dbPath, masterKey });
  openStores.push(store);
  return store;
}

afterEach(() => {
  while (openStores.length > 0) {
    try {
      openStores.pop()!.close();
    } catch {
      // already closed
    }
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Organizations CRUD, setup, and last-organization guard', () => {
  it('creates initial organization on setupInitialAdmin and manages full org lifecycle', () => {
    const store = createTestStore();
    const setup = store.setupInitialAdmin({
      email: 'owner@zhuk.dev',
      name: 'Owner',
      password: 'super-secure-password',
      organizationName: 'ZHUK Labs',
    });

    expect(setup.organization.name).toBe('ZHUK Labs');
    expect(setup.organization.slug).toBe('zhuk-labs');
    expect(setup.organization.projectsCount).toBe(1);
    expect(setup.project.organizationId).toBe(setup.organization.id);
    expect(setup.project.organizationName).toBe('ZHUK Labs');
    expect(setup.project.organizationSlug).toBe('zhuk-labs');

    // Lookup by id and slug
    expect(store.getOrganization(setup.organization.id)?.name).toBe('ZHUK Labs');
    expect(store.getOrganization('zhuk-labs')?.id).toBe(setup.organization.id);

    // Reject dot/traversal slugs and duplicate slugs
    expect(() => store.createOrganization({ name: 'Bad', slug: '.' })).toThrow(/traversal/);
    expect(() => store.createOrganization({ name: 'Bad', slug: '..' })).toThrow(/traversal/);
    expect(() =>
      store.createOrganization({ name: 'Duplicate', slug: 'zhuk-labs' }),
    ).toThrow(/already exists/);

    // Cannot delete the last remaining organization
    try {
      store.deleteOrganization(setup.organization.id);
      expect.unreachable('should have thrown LAST_ORGANIZATION_REQUIRED');
    } catch (err) {
      expect(err).toBeInstanceOf(KeyveilError);
      expect((err as KeyveilError).statusCode).toBe(400);
      expect((err as KeyveilError).code).toBe('LAST_ORGANIZATION_REQUIRED');
    }

    // Create second org, update it, verify projectsCount, then delete it cleanly
    const org2 = store.createOrganization({
      name: 'Client Workspace',
      description: 'External engagements',
    });
    expect(org2.slug).toBe('client-workspace');
    expect(org2.projectsCount).toBe(0);

    const updated = store.updateOrganization(org2.id, {
      name: 'Client Workspace Updated',
      description: 'Updated description',
    });
    expect(updated.name).toBe('Client Workspace Updated');
    expect(updated.description).toBe('Updated description');

    const proj2 = store.createProject({
      organizationId: org2.id,
      name: 'Client API',
    });
    expect(proj2.organizationId).toBe(org2.id);
    expect(proj2.organizationName).toBe('Client Workspace Updated');
    expect(store.getOrganization(org2.id)?.projectsCount).toBe(1);

    // Non-existent organizationId on createProject throws 404
    expect(() =>
      store.createProject({ organizationId: 'non-existent-org', name: 'Ghost' }),
    ).toThrow(/not found/);

    // Delete second org cascades its project while keeping first org intact
    store.deleteOrganization(org2.id);
    expect(store.getOrganization(org2.id)).toBeNull();
    expect(store.getProject(proj2.id)).toBeNull();
    expect(store.listOrganizations().length).toBe(1);
  });
});

describe('Backwards-compatible DB migration from pre-organization schema', () => {
  it('auto-migrates legacy projects table without organization_id and preserves encrypted secrets', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyveil-org-migration-'));
    tempDirs.push(tmpDir);
    const dbPath = path.join(tmpDir, 'legacy.db');

    const masterKey = generateMasterKey('v1');
    const keyRing = parseMasterKeyRing(masterKey);
    const now = new Date().toISOString();
    const legacyProjId = 'proj-legacy-1';
    const legacySecretId = 'sec-legacy-1';
    const dek = generateProjectDek();
    const wrapped = wrapProjectDek(dek, keyRing, legacyProjId);
    const encrypted = encryptSecretPayload(
      { type: 'bearer', token: 'sk-proj-legacy-secret-value-1234567890' },
      dek,
      { projectId: legacyProjId, secretId: legacySecretId, version: 1, environment: 'prod' },
    );

    // Seed a pre-org SQLite database WITHOUT organizations table or projects.organization_id
    const legacyDb = new DatabaseSync(dbPath);
    legacyDb.exec(`
      CREATE TABLE system_settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        initialized INTEGER NOT NULL DEFAULT 0,
        global_kill_switch INTEGER NOT NULL DEFAULT 0,
        strict_write_only INTEGER NOT NULL DEFAULT 1,
        max_body_bytes INTEGER NOT NULL DEFAULT 10485760,
        default_rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE projects (
        id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        environments_json TEXT NOT NULL DEFAULT '["dev","staging","prod"]',
        wrapped_dek TEXT NOT NULL,
        dek_key_version TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE secrets (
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
      CREATE TABLE secret_versions (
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
    `);
    legacyDb
      .prepare(
        `INSERT INTO system_settings VALUES (1, 1, 0, 1, 10485760, 120, ?)`,
      )
      .run(now);
    legacyDb
      .prepare(
        `INSERT INTO projects (id, slug, name, description, environments_json, wrapped_dek, dek_key_version, created_at, updated_at)
         VALUES (?, 'legacy-proj', 'Legacy Project', '', '["prod"]', ?, ?, ?, ?)`,
      )
      .run(legacyProjId, wrapped.wrappedDek, wrapped.keyVersion, now, now);
    legacyDb
      .prepare(
        `INSERT INTO secrets (id, project_id, environment, folder, name, alias, provider, auth_type, masked_preview, allowed_hosts_json, allowed_locations_json, tags_json, metadata_json, current_version, health_status, is_honey_token, created_by, created_at, updated_at)
         VALUES (?, ?, 'prod', '/', 'Legacy OpenAI', 'legacy-openai', 'openai', 'bearer', 'sk-p••••7890', '["api.openai.com"]', '{"headers":["authorization"],"allowBody":false}', '[]', '{}', 1, 'healthy', 0, 'legacy-admin', ?, ?)`,
      )
      .run(legacySecretId, legacyProjId, now, now);
    legacyDb
      .prepare(
        `INSERT INTO secret_versions (id, secret_id, version, ciphertext, iv, auth_tag, masked_preview, key_version, note, created_by, created_at)
         VALUES ('sv-1', ?, 1, ?, ?, ?, 'sk-p••••7890', ?, 'Legacy v1', 'legacy-admin', ?)`,
      )
      .run(
        legacySecretId,
        encrypted.ciphertext,
        encrypted.iv,
        encrypted.authTag,
        wrapped.keyVersion,
        now,
      );
    legacyDb.close();

    // Open with KeyveilStore -> live migration backfills Default Organization & index
    const migrated = createTestStore(masterKey, dbPath);
    const orgs = migrated.listOrganizations();
    expect(orgs.length).toBe(1);
    expect(orgs[0].slug).toBe('default');
    expect(orgs[0].name).toBe('Default Organization');
    expect(orgs[0].projectsCount).toBe(1);

    const projects = migrated.listProjects();
    expect(projects.length).toBe(1);
    expect(projects[0].id).toBe(legacyProjId);
    expect(projects[0].organizationId).toBe(orgs[0].id);

    // Index idx_projects_org exists
    const idx = migrated.db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_projects_org'`)
      .get() as { name: string } | undefined;
    expect(idx?.name).toBe('idx_projects_org');

    // Legacy encrypted secret decrypts with zero data loss
    expect(migrated.decryptSecretForProxy(legacySecretId).payload).toEqual({
      type: 'bearer',
      token: 'sk-proj-legacy-secret-value-1234567890',
    });
  });
});

describe('Organization-scoped filtering across resources and overview', () => {
  it('isolates projects, secrets, routes, agents, grants, migrations, and overview counts by organization', () => {
    const store = createTestStore();
    const { organization: orgA, project: projA } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
      organizationName: 'Org Alpha',
    });

    const orgB = store.createOrganization({ name: 'Org Beta' });
    const projB = store.createProject({ organizationId: orgB.id, name: 'Beta App' });

    const { secret: secA, route: routeA } = store.createSecret(
      {
        projectId: projA.id,
        environment: 'prod',
        name: 'Alpha OpenAI',
        provider: 'openai',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk-proj-alpha-0123456789abcdef0123' },
        allowedHosts: ['api.openai.com'],
        createDefaultRoute: true,
      },
      'admin',
    );
    store.updateSecretHealth(secA.id, 'degraded', '401 Unauthorized');

    const { secret: secB, route: routeB } = store.createSecret(
      {
        projectId: projB.id,
        environment: 'prod',
        name: 'Beta Stripe',
        provider: 'stripe',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk_live_beta_0123456789abcdef0123' },
        allowedHosts: ['api.stripe.com'],
        createDefaultRoute: true,
      },
      'admin',
    );

    const agentA = store.createAgent({ projectId: projA.id, name: 'alpha-agent' });
    const agentB = store.createAgent({ projectId: projB.id, name: 'beta-agent' });
    const grantA = store.createGrant({ agentId: agentA.id, routeId: routeA!.id, secretId: secA.id });
    const grantB = store.createGrant({ agentId: agentB.id, routeId: routeB!.id, secretId: secB.id });

    store.createOrGetPendingApproval({
      agentId: agentA.id,
      grantId: grantA.grant.id,
      routeId: routeA!.id,
      secretId: secA.id,
      method: 'POST',
      targetUrl: 'https://api.openai.com/v1/chat/completions',
    });

    store.createMigrationApp({ projectId: projA.id, name: 'alpha-web', status: 'migrated' });
    store.createMigrationApp({ projectId: projB.id, name: 'beta-worker', status: 'in_progress' });

    // Org lookup helpers
    expect(store.getProjectOrganizationId(projA.id)).toBe(orgA.id);
    expect(store.getProjectOrganizationId(projB.id)).toBe(orgB.id);
    expect(store.getProjectOrganizationId('missing')).toBeNull();
    expect(store.getSecretOrganizationId(secA.id)).toBe(orgA.id);
    expect(store.getSecretOrganizationId(secB.id)).toBe(orgB.id);
    expect(store.getSecretOrganizationId('missing')).toBeNull();
    expect(store.getRouteOrganizationId(routeA!.id)).toBe(orgA.id);
    expect(store.getAgentOrganizationId(agentB.id)).toBe(orgB.id);

    // Filter by organizationId = orgA
    expect(store.listProjects({ organizationId: orgA.id }).map((p) => p.id)).toEqual([projA.id]);
    expect(store.listProjects(orgB.id).map((p) => p.id)).toEqual([projB.id]);
    expect(store.listSecrets({ organizationId: orgA.id }).map((s) => s.id)).toEqual([secA.id]);
    expect(store.listRoutes({ organizationId: orgB.id }).map((r) => r.id)).toEqual([routeB!.id]);
    expect(store.listAgents({ organizationId: orgA.id }).map((a) => a.id)).toEqual([agentA.id]);
    expect(store.listGrants({ organizationId: orgB.id }).map((g) => g.id)).toEqual([grantB.grant.id]);
    expect(store.listGrants({ projectId: projA.id }).map((g) => g.id)).toEqual([grantA.grant.id]);
    expect(store.listGrants({ projectId: projB.id }).map((g) => g.id)).toEqual([grantB.grant.id]);
    expect(store.listMigrationApps({ organizationId: orgA.id }).map((m) => m.name)).toEqual([
      'alpha-web',
    ]);

    // Filter by allowedOrgIds + disjoint organizationId fails closed
    expect(store.listOrganizations([orgB.id]).map((o) => o.id)).toEqual([orgB.id]);
    expect(store.listOrganizations([])).toEqual([]);
    expect(store.listSecrets({ organizationId: orgA.id, allowedOrgIds: [orgB.id] })).toEqual([]);
    expect(store.listProjects({ organizationId: orgA.id, allowedOrgIds: [orgB.id] })).toEqual([]);

    // Overview counts scoped per org vs global
    const globalOverview = store.getDashboardOverview();
    expect(globalOverview.counts.organizations).toBe(2);
    expect(globalOverview.counts.projects).toBe(2);
    expect(globalOverview.counts.secrets).toBe(2);
    expect(globalOverview.counts.pendingApprovals).toBe(1);

    const alphaOverview = store.getDashboardOverview({ organizationId: orgA.id });
    expect(alphaOverview.counts.organizations).toBe(1);
    expect(alphaOverview.counts.projects).toBe(1);
    expect(alphaOverview.counts.secrets).toBe(1);
    expect(alphaOverview.counts.routes).toBe(1);
    expect(alphaOverview.counts.agents).toBe(1);
    expect(alphaOverview.counts.activeGrants).toBe(1);
    expect(alphaOverview.counts.pendingApprovals).toBe(1);
    expect(alphaOverview.counts.migrationAppsTotal).toBe(1);
    expect(alphaOverview.counts.migrationAppsCompleted).toBe(1);
    expect(alphaOverview.alerts.degradedSecrets.map((s) => s.id)).toEqual([secA.id]);

    const betaOverview = store.getDashboardOverview({ allowedOrgIds: [orgB.id] });
    expect(betaOverview.counts.organizations).toBe(1);
    expect(betaOverview.counts.pendingApprovals).toBe(0);
    expect(betaOverview.counts.migrationAppsCompleted).toBe(0);
    expect(betaOverview.alerts.degradedSecrets).toEqual([]);

    // Disjoint org scope yields empty overview
    const disjointOverview = store.getDashboardOverview({
      organizationId: orgA.id,
      allowedOrgIds: [orgB.id],
    });
    expect(disjointOverview.counts.organizations).toBe(0);
    expect(disjointOverview.counts.secrets).toBe(0);
    expect(disjointOverview.alerts.degradedSecrets).toEqual([]);
  });
});

describe('Operator Access Tokens (`kvo_...`) lifecycle', () => {
  it('creates, validates, org-scopes, expires, and instantly revokes kvo_ tokens without persisting plaintext', () => {
    const store = createTestStore();
    const { user, organization, project } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Vault Admin',
      password: 'password1234',
      organizationName: 'Main Org',
    });

    // Reject unknown allowedOrgIds
    expect(() =>
      store.createOperatorToken(user.id, {
        name: 'Bad Scope Token',
        allowedOrgIds: ['does-not-exist'],
      }),
    ).toThrow(/not found/);

    // Create org-scoped operator token
    const created = store.createOperatorToken(user.id, {
      name: 'MacBook Pro — Keyveil App',
      allowedOrgIds: [organization.id],
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
    });

    expect(created.token).toMatch(/^kvo_[0-9a-f]{48}$/);
    expect(created.operatorToken.tokenPrefix).toBe(created.token.slice(0, 12));
    expect(created.operatorToken.allowedOrgIds).toEqual([organization.id]);
    expect(created.operatorToken.userName).toBe('Vault Admin');
    expect(created.operatorToken.userEmail).toBe('admin@keyveil.local');
    expect(created.operatorToken.userRole).toBe('admin');

    // Plaintext token MUST NEVER appear in SQLite operator_tokens table
    const rawDbRow = store.db
      .prepare(`SELECT * FROM operator_tokens WHERE id = ?`)
      .get(created.operatorToken.id);
    expect(JSON.stringify(rawDbRow)).not.toContain(created.token);

    // Lookup active kvo_ token succeeds and updates lastUsedAt
    const active = store.findActiveOperatorToken(created.token);
    expect(active).not.toBeNull();
    expect(active?.user.id).toBe(user.id);
    expect(active?.operatorToken.lastUsedAt).not.toBeNull();
    expect(active?.operatorToken.allowedOrgIds).toEqual([organization.id]);

    // Strictly rejects kvp_ agent proxy tokens on findActiveOperatorToken
    const { secret } = store.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        name: 'OpenAI',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk-proj-0123456789abcdef0123456789' },
        allowedHosts: ['api.openai.com'],
      },
      user.id,
    );
    const agent = store.createAgent({ projectId: project.id, name: 'agent' });
    const grant = store.createGrant({ agentId: agent.id, secretId: secret.id });
    expect(store.findActiveOperatorToken(grant.token)).toBeNull();

    // Expired token is rejected
    const expired = store.createOperatorToken(user.id, {
      name: 'Expired CLI Token',
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    expect(store.findActiveOperatorToken(expired.token)).toBeNull();

    // List tokens filtered by userId
    expect(store.listOperatorTokens({ userId: user.id }).length).toBe(2);

    // 0ms instant revocation
    const revoked = store.revokeOperatorToken(created.operatorToken.id);
    expect(revoked.revokedAt).not.toBeNull();
    expect(store.findActiveOperatorToken(created.token)).toBeNull();

    // Revoking non-existent token throws 404
    expect(() => store.revokeOperatorToken('non-existent')).toThrow(/not found/);
  });
});
