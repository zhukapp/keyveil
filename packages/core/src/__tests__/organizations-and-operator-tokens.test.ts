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

  it('strictly isolates project-scoped getDashboardOverview across sibling projects in the same organization while preserving globalCounts', () => {
    const store = createTestStore();
    const { organization: orgA, project: shopVault } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
      organizationName: 'Acme Corp',
    });
    const fuelVault = store.createProject({
      organizationId: orgA.id,
      name: 'FuelVault',
      slug: 'fuelvault',
    });
    const orgB = store.createOrganization({ name: 'Beta Org', slug: 'beta-org' });
    const betaProj = store.createProject({
      organizationId: orgB.id,
      name: 'Beta Project',
      slug: 'beta-project',
    });

    const soonIso = new Date(Date.now() + 3 * 24 * 60 * 60 * 1000).toISOString();
    const oldDateIso = new Date(Date.now() - 45 * 24 * 60 * 60 * 1000).toISOString();

    // ShopVault: 2 secrets (1 degraded+expiring, 1 stale), 2 routes, 1 agent, 1 active grant, 1 pending approval, 2 migration apps (1 migrated)
    const { secret: shopSec1, route: shopRoute1 } = store.createSecret(
      {
        projectId: shopVault.id,
        environment: 'prod',
        name: 'Shop OpenAI',
        provider: 'openai',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk-shop-openai-0123456789abcdef0123' },
        allowedHosts: ['api.openai.com'],
        expiresAt: soonIso,
        createDefaultRoute: true,
      },
      'admin',
    );
    store.updateSecretHealth(shopSec1.id, 'degraded', 'HTTP 401');

    const { secret: shopSec2 } = store.createSecret(
      {
        projectId: shopVault.id,
        environment: 'prod',
        name: 'Shop Stripe',
        provider: 'stripe',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk_live_shop_0123456789abcdef0123' },
        allowedHosts: ['api.stripe.com'],
        rotationIntervalDays: 30,
        createDefaultRoute: true,
      },
      'admin',
    );
    // Backdate updated_at so shopSec2 is flagged as stale
    store.db.prepare(`UPDATE secrets SET updated_at = ? WHERE id = ?`).run(oldDateIso, shopSec2.id);

    const shopAgent = store.createAgent({ projectId: shopVault.id, name: 'shop-agent' });
    const shopGrant = store.createGrant({
      agentId: shopAgent.id,
      routeId: shopRoute1!.id,
      secretId: shopSec1.id,
    });
    const shopApproval = store.createOrGetPendingApproval({
      agentId: shopAgent.id,
      grantId: shopGrant.grant.id,
      routeId: shopRoute1!.id,
      secretId: shopSec1.id,
      method: 'POST',
      targetUrl: 'https://api.openai.com/v1/chat/completions',
    });
    const shopApp1 = store.createMigrationApp({
      projectId: shopVault.id,
      name: 'shop-checkout',
      status: 'migrated',
    });
    store.createMigrationApp({
      projectId: shopVault.id,
      name: 'shop-admin',
      status: 'in_progress',
    });

    // FuelVault (sibling in SAME orgA): 1 healthy secret, 1 route, 1 agent, 1 active grant, 0 pending approvals, 1 migration app (not_started)
    const { secret: fuelSec, route: fuelRoute } = store.createSecret(
      {
        projectId: fuelVault.id,
        environment: 'prod',
        name: 'Fuel GitHub',
        provider: 'github',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'ghp_fuel_0123456789abcdef0123456789' },
        allowedHosts: ['api.github.com'],
        createDefaultRoute: true,
      },
      'admin',
    );
    const fuelAgent = store.createAgent({ projectId: fuelVault.id, name: 'fuel-agent' });
    const fuelGrant = store.createGrant({
      agentId: fuelAgent.id,
      routeId: fuelRoute!.id,
      secretId: fuelSec.id,
    });
    store.createMigrationApp({
      projectId: fuelVault.id,
      name: 'fuel-cli',
      status: 'not_started',
    });

    // Beta Org project: 1 secret, 1 route, 1 agent, 1 active grant, 1 pending approval
    const { secret: betaSec, route: betaRoute } = store.createSecret(
      {
        projectId: betaProj.id,
        environment: 'prod',
        name: 'Beta Anthropic',
        provider: 'anthropic',
        authType: 'custom_header',
        payload: {
          type: 'custom_header',
          headers: [{ name: 'x-api-key', value: 'sk-ant-beta-0123456789abcdef0123' }],
        },
        allowedHosts: ['api.anthropic.com'],
        createDefaultRoute: true,
      },
      'admin',
    );
    const betaAgent = store.createAgent({ projectId: betaProj.id, name: 'beta-agent' });
    const betaGrant = store.createGrant({
      agentId: betaAgent.id,
      routeId: betaRoute!.id,
      secretId: betaSec.id,
    });
    store.createOrGetPendingApproval({
      agentId: betaAgent.id,
      grantId: betaGrant.grant.id,
      routeId: betaRoute!.id,
      secretId: betaSec.id,
      method: 'POST',
      targetUrl: 'https://api.anthropic.com/v1/messages',
    });

    // Global webhook
    store.createWebhook({
      name: 'Security Alerts',
      url: 'https://hooks.example.com/keyveil',
      events: ['security.honey_token'],
    });

    // Audit entries across ShopVault, FuelVault, and Beta Project
    const shopProxyOk = store.appendAuditLog({
      actorType: 'agent',
      actorId: shopAgent.id,
      actorLabel: shopAgent.name,
      action: 'proxy.reverse',
      resourceType: 'route',
      resourceId: shopRoute1!.id,
      statusCode: 200,
      decision: 'redacted',
      redactionsCount: 2,
      tokensUsed: 350,
    });
    const shopProxyDenied = store.appendAuditLog({
      actorType: 'agent',
      actorId: shopAgent.id,
      actorLabel: shopAgent.name,
      action: 'proxy.reverse',
      resourceType: 'approval',
      resourceId: shopApproval.id,
      statusCode: 403,
      decision: 'approval_required',
    });
    const shopHumanSecret = store.appendAuditLog({
      actorType: 'human',
      actorId: 'admin',
      actorLabel: 'admin@keyveil.local',
      action: 'secret.create',
      resourceType: 'secret',
      resourceId: shopSec1.id,
      statusCode: 201,
      decision: 'allow',
    });
    const shopHumanApp = store.appendAuditLog({
      actorType: 'human',
      actorId: 'admin',
      actorLabel: 'admin@keyveil.local',
      action: 'migration.create',
      resourceType: 'migration_app',
      resourceId: shopApp1.id,
      statusCode: 201,
      decision: 'allow',
    });
    const shopHumanProject = store.appendAuditLog({
      actorType: 'human',
      actorId: 'admin',
      actorLabel: 'admin@keyveil.local',
      action: 'project.update',
      resourceType: 'project',
      resourceId: shopVault.id,
      statusCode: 200,
      decision: 'allow',
    });

    const fuelProxyHoney = store.appendAuditLog({
      actorType: 'agent',
      actorId: fuelAgent.id,
      actorLabel: fuelAgent.name,
      action: 'proxy.explicit',
      resourceType: 'grant',
      resourceId: fuelGrant.grant.id,
      statusCode: 403,
      decision: 'honey_token',
    });
    const fuelHumanAgent = store.appendAuditLog({
      actorType: 'human',
      actorId: 'admin',
      actorLabel: 'admin@keyveil.local',
      action: 'agent.create',
      resourceType: 'agent',
      resourceId: fuelAgent.id,
      statusCode: 201,
      decision: 'allow',
    });

    const betaProxyAllow = store.appendAuditLog({
      actorType: 'agent',
      actorId: betaAgent.id,
      actorLabel: betaAgent.name,
      action: 'proxy.reverse',
      resourceType: 'route',
      resourceId: betaRoute!.id,
      statusCode: 200,
      decision: 'allow',
      tokensUsed: 900,
    });

    // 1. ShopVault project-scoped overview
    const shopOverview = store.getDashboardOverview({
      organizationId: orgA.id,
      projectId: shopVault.id,
    });
    expect(shopOverview.scope).toEqual({
      organizationId: orgA.id,
      projectId: shopVault.id,
      projectName: shopVault.name,
    });
    expect(shopOverview.counts).toEqual({
      organizations: 1,
      projects: 1,
      secrets: 2,
      routes: 2,
      agents: 1,
      activeGrants: 1,
      pendingApprovals: 1,
      migrationAppsTotal: 2,
      migrationAppsCompleted: 1,
    });
    expect(shopOverview.traffic24h).toEqual({
      totalRequests: 2,
      allowed: 1,
      denied: 1,
      redactions: 2,
      honeyTokenHits: 0,
      tokensUsed: 350,
    });
    expect(shopOverview.alerts.degradedSecrets.map((s) => s.id)).toEqual([shopSec1.id]);
    expect(shopOverview.alerts.expiringSecrets.map((s) => s.id)).toEqual([shopSec1.id]);
    expect(shopOverview.alerts.staleSecrets.map((s) => s.id)).toEqual([shopSec2.id]);
    expect(shopOverview.recentAudit.map((e) => e.id).sort()).toEqual(
      [
        shopProxyOk.id,
        shopProxyDenied.id,
        shopHumanSecret.id,
        shopHumanApp.id,
        shopHumanProject.id,
      ].sort(),
    );
    expect(shopOverview.globalCounts).toEqual({
      organizations: 2,
      projects: 3,
      pendingApprovals: 2,
      auditEntries: 8,
      webhooks: 1,
    });

    // 2. FuelVault sibling project overview — strictly zero leakage from ShopVault or Beta!
    const fuelOverview = store.getDashboardOverview({
      organizationId: orgA.id,
      projectId: fuelVault.id,
    });
    expect(fuelOverview.scope).toEqual({
      organizationId: orgA.id,
      projectId: fuelVault.id,
      projectName: 'FuelVault',
    });
    expect(fuelOverview.counts).toEqual({
      organizations: 1,
      projects: 1,
      secrets: 1,
      routes: 1,
      agents: 1,
      activeGrants: 1,
      pendingApprovals: 0,
      migrationAppsTotal: 1,
      migrationAppsCompleted: 0,
    });
    expect(fuelOverview.traffic24h).toEqual({
      totalRequests: 1,
      allowed: 0,
      denied: 1,
      redactions: 0,
      honeyTokenHits: 1,
      tokensUsed: 0,
    });
    expect(fuelOverview.alerts.degradedSecrets).toEqual([]);
    expect(fuelOverview.alerts.expiringSecrets).toEqual([]);
    expect(fuelOverview.alerts.staleSecrets).toEqual([]);
    expect(fuelOverview.recentAudit.map((e) => e.id).sort()).toEqual(
      [fuelProxyHoney.id, fuelHumanAgent.id].sort(),
    );
    expect(fuelOverview.globalCounts).toEqual({
      organizations: 2,
      projects: 3,
      pendingApprovals: 2,
      auditEntries: 8,
      webhooks: 1,
    });

    // 3. Org-level overview (orgA without projectId) combines ShopVault + FuelVault and excludes Beta
    const orgAOverview = store.getDashboardOverview({ organizationId: orgA.id });
    expect(orgAOverview.scope).toEqual({
      organizationId: orgA.id,
      projectId: null,
      projectName: null,
    });
    expect(orgAOverview.counts.projects).toBe(2);
    expect(orgAOverview.counts.secrets).toBe(3);
    expect(orgAOverview.traffic24h).toEqual({
      totalRequests: 3,
      allowed: 1,
      denied: 2,
      redactions: 2,
      honeyTokenHits: 1,
      tokensUsed: 350,
    });
    expect(orgAOverview.recentAudit.map((e) => e.id)).not.toContain(betaProxyAllow.id);
    expect(orgAOverview.globalCounts?.organizations).toBe(2);
    expect(orgAOverview.globalCounts?.projects).toBe(3);
    expect(orgAOverview.globalCounts?.pendingApprovals).toBe(2);

    // 4. Mismatched org/project or disallowed org fails closed with zeroed metrics & scoped globalCounts
    const mismatched = store.getDashboardOverview({
      organizationId: orgA.id,
      projectId: betaProj.id,
    });
    expect(mismatched.counts.projects).toBe(0);
    expect(mismatched.counts.secrets).toBe(0);
    expect(mismatched.traffic24h.totalRequests).toBe(0);
    expect(mismatched.recentAudit).toEqual([]);
    expect(mismatched.scope?.projectName).toBeNull();

    const forbiddenByToken = store.getDashboardOverview({
      projectId: shopVault.id,
      allowedOrgIds: [orgB.id],
    });
    expect(forbiddenByToken.counts.secrets).toBe(0);
    expect(forbiddenByToken.traffic24h.totalRequests).toBe(0);
    expect(forbiddenByToken.recentAudit).toEqual([]);
    expect(forbiddenByToken.scope?.projectName).toBeNull();
    expect(forbiddenByToken.globalCounts).toEqual({
      organizations: 1,
      projects: 1,
      pendingApprovals: 1,
      auditEntries: 8,
      webhooks: 1,
    });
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
