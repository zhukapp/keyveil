import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateMasterKey, hashToken } from '../crypto.js';
import { KeyveilStore, computeRequestFingerprint } from '../vault-store.js';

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

describe('KeyveilStore: auth, RBAC, and system state', () => {
  it('completes initial admin setup once, manages sessions, users, and system kill switch', async () => {
    const store = createTestStore();
    expect(store.isInitialized()).toBe(false);

    const setup = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Vault Admin',
      password: 'super-secure-password',
    });
    expect(store.isInitialized()).toBe(true);
    expect(setup.user.role).toBe('admin');
    expect(setup.project.slug).toBe('default');

    // Second setup fails 409
    expect(() =>
      store.setupInitialAdmin({
        email: 'other@keyveil.local',
        name: 'Other',
        password: 'another-password',
      }),
    ).toThrow(/already been initialized/);

    // Session verification + logout
    const sess = store.getSession(setup.sessionId);
    expect(sess?.user.email).toBe('admin@keyveil.local');
    expect(sess?.csrfToken).toBe(setup.csrfToken);
    store.deleteSession(setup.sessionId);
    expect(store.getSession(setup.sessionId)).toBeNull();

    // Password authentication (sync + async with timing-safe unknown email check)
    expect(store.authenticateUser('admin@keyveil.local', 'wrong')).toBeNull();
    const authed = store.authenticateUser('ADMIN@keyveil.local', 'super-secure-password');
    expect(authed?.id).toBe(setup.user.id);

    const asyncAuthed = await store.authenticateUserAsync(
      'ADMIN@keyveil.local',
      'super-secure-password',
    );
    expect(asyncAuthed?.id).toBe(setup.user.id);
    expect(await store.authenticateUserAsync('admin@keyveil.local', 'wrong')).toBeNull();
    expect(await store.authenticateUserAsync('nobody@keyveil.local', 'any-password')).toBeNull();

    // RBAC users + last admin protection
    expect(() => store.deleteUser(setup.user.id)).toThrow(/last remaining admin/);
    const auditor = store.createUser({
      email: 'auditor@keyveil.local',
      name: 'Sec Auditor',
      password: 'auditor-password-123',
      role: 'auditor',
    });
    expect(store.listUsers().length).toBe(2);
    expect(store.deleteUser(auditor.id)).toBe(true);

    // System state kill switch
    const toggled = store.updateSystemState({ globalKillSwitch: true, defaultRateLimitRpm: 300 });
    expect(toggled.globalKillSwitch).toBe(true);
    expect(toggled.defaultRateLimitRpm).toBe(300);
  });
});

describe('KeyveilStore: write-only vault, versioning, AAD tamper resistance, and key rotation', () => {
  it('stores secrets write-only, rotates, rolls back, and blocks AAD row-swapping', () => {
    const store = createTestStore();
    const { project } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
    });

    const rawSecretV1 = 'sk-proj-version1-ultra-secret-abcd';
    const rawSecretV2 = 'sk-proj-version2-rotated-secret-wxyz';

    const { secret, route } = store.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        folder: '/llm',
        name: 'OpenAI Prod',
        alias: 'openai-prod',
        provider: 'openai',
        authType: 'bearer',
        payload: { type: 'bearer', token: rawSecretV1 },
        allowedHosts: ['api.openai.com'],
        tags: ['llm', 'tier1'],
        createDefaultRoute: true,
      },
      'admin-1',
    );

    expect(route).toBeDefined();
    expect(route?.slug).toBe('openai');
    expect(secret.maskedPreview).toBe('sk-p••••abcd');

    // Write-only guarantee: metadata APIs NEVER contain plaintext or ciphertext
    const serializedMeta = JSON.stringify({
      list: store.listSecrets({ projectId: project.id, tag: 'tier1', q: 'openai' }),
      detail: store.getSecretWithVersions(secret.id),
      byAlias: store.getSecretByAlias(project.id, 'prod', 'openai-prod'),
    });
    expect(serializedMeta).not.toContain(rawSecretV1);

    // Data plane decryption works
    expect(store.decryptSecretForProxy(secret.id).payload).toEqual({
      type: 'bearer',
      token: rawSecretV1,
    });

    // Rotate -> v2
    const rotated = store.rotateSecret(
      secret.id,
      { payload: { type: 'bearer', token: rawSecretV2 }, note: 'Quarterly rotation' },
      'admin-1',
    );
    expect(rotated.currentVersion).toBe(2);
    expect(rotated.maskedPreview).toBe('sk-p••••wxyz');
    expect(store.decryptSecretForProxy(secret.id).payload).toEqual({
      type: 'bearer',
      token: rawSecretV2,
    });

    // Rollback to v1 -> creates immutable v3 with v1 payload
    const rolledBack = store.rollbackSecret(secret.id, 1, 'admin-1');
    expect(rolledBack.currentVersion).toBe(3);
    expect(store.decryptSecretForProxy(secret.id).payload).toEqual({
      type: 'bearer',
      token: rawSecretV1,
    });
    expect(store.getSecretWithVersions(secret.id)?.versions.map((v) => v.version)).toEqual([
      3, 2, 1,
    ]);

    // AAD row-swapping defense: tamper environment column directly in SQLite -> decryption MUST fail!
    store.db.prepare(`UPDATE secrets SET environment = 'dev' WHERE id = ?`).run(secret.id);
    expect(() => store.decryptSecretForProxy(secret.id)).toThrow();
  });

  it('supports zero-downtime master key rotation across persistent SQLite file DB', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyveil-core-test-'));
    tempDirs.push(tmpDir);
    const dbPath = path.join(tmpDir, 'nested', 'vault.db');

    const k1 = generateMasterKey('v1');
    const k2 = generateMasterKey('v2');

    // Phase 1: create vault & webhook under v1
    const s1 = new KeyveilStore({ dbPath, masterKey: k1 });
    const { project } = s1.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
    });
    const { secret } = s1.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        name: 'Stripe Key',
        provider: 'stripe',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk_live_rotation_test_9988' },
        allowedHosts: ['api.stripe.com'],
      },
      'admin',
    );
    const { webhook, signingSecret } = s1.createWebhook({
      name: 'SecOps',
      url: 'https://hooks.example.com/keyveil',
      events: ['secret.rotated'],
    });
    s1.close();

    // Phase 2: boot with dual key ring (v2,v1) and rewrap all DEKs + webhook secrets to v2
    const s2 = new KeyveilStore({ dbPath, masterKey: `${k2},${k1}` });
    const rewrapRes = s2.rewrapProjectDeks('v2');
    expect(rewrapRes.rewrappedCount).toBe(1);
    expect(rewrapRes.rewrappedWebhooks).toBe(1);
    s2.close();

    // Phase 3: retire v1 completely, boot with ONLY v2 — everything decrypts cleanly!
    const s3 = createTestStore(k2, dbPath);
    expect(s3.decryptSecretForProxy(secret.id).payload).toEqual({
      type: 'bearer',
      token: 'sk_live_rotation_test_9988',
    });
    expect(s3.getWebhookWithSecret(webhook.id)?.signingSecret).toBe(signingSecret);
  });
});

describe('KeyveilStore: grants, instant revocation, HITL approvals, audit chain & overview', () => {
  it('enforces 0ms grant revocation, atomic maxUses, and HITL one-time vs timed approvals', () => {
    const store = createTestStore();
    const { project } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
    });
    const { secret, route } = store.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        name: 'Stripe Live',
        provider: 'stripe',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk_live_abcdef1234567890' },
        allowedHosts: ['api.stripe.com'],
        createDefaultRoute: true,
      },
      'admin',
    );

    const agent = store.createAgent({
      projectId: project.id,
      name: 'billing-agent',
      kind: 'ai_agent',
      rateLimitRpm: 30,
    });

    const created = store.createGrant(
      {
        agentId: agent.id,
        routeId: route!.id,
        secretId: secret.id,
        maxUses: 2,
        requireApproval: true,
      },
      'https://proxy.example.com',
    );

    expect(created.token.startsWith('kvp_')).toBe(true);
    expect(created.snippets.reverseProxyUrl).toBe(`https://proxy.example.com/r/${route!.slug}`);
    expect(created.snippets.vaultRef).toBe(`{{vault:${secret.alias}}}`);

    // Active token lookup works
    const resolved = store.findActiveGrantByToken(created.token);
    expect(resolved?.agent.id).toBe(agent.id);
    expect(resolved?.secret.id).toBe(secret.id);
    expect(resolved?.route?.id).toBe(route!.id);

    // Atomic maxUses enforcement
    expect(store.consumeGrantUse(created.grant.id)).toEqual({
      allowed: true,
      useCount: 1,
      maxUses: 2,
    });
    expect(store.consumeGrantUse(created.grant.id)).toEqual({
      allowed: true,
      useCount: 2,
      maxUses: 2,
    });
    expect(store.consumeGrantUse(created.grant.id)).toEqual({
      allowed: false,
      useCount: 2,
      maxUses: 2,
    });

    // HITL one-time approval lifecycle
    const targetUrl = 'https://api.stripe.com/v1/refunds';
    const pending1 = store.createOrGetPendingApproval({
      agentId: agent.id,
      grantId: created.grant.id,
      routeId: route!.id,
      secretId: secret.id,
      method: 'POST',
      targetUrl,
      justification: 'Customer refund #42',
    });
    // Deduplicates identical pending request
    const pending2 = store.createOrGetPendingApproval({
      agentId: agent.id,
      grantId: created.grant.id,
      routeId: route!.id,
      secretId: secret.id,
      method: 'POST',
      targetUrl,
    });
    expect(pending2.id).toBe(pending1.id);
    expect(store.findValidApproval(agent.id, created.grant.id, 'POST', targetUrl)).toBeNull();

    const approved = store.approveRequest(pending1.id, 'admin@keyveil.local', null, 'LGTM');
    expect(approved?.status).toBe('approved');
    const valid = store.findValidApproval(agent.id, created.grant.id, 'POST', targetUrl);
    expect(valid?.id).toBe(pending1.id);
    expect(store.consumeOneTimeApproval(pending1.id)).toBe(true);
    expect(store.consumeOneTimeApproval(pending1.id)).toBe(false); // already consumed
    expect(store.findValidApproval(agent.id, created.grant.id, 'POST', targetUrl)).toBeNull();

    // Timed JIT approval stays valid without being consumed
    const jitReq = store.createOrGetPendingApproval({
      agentId: agent.id,
      grantId: created.grant.id,
      routeId: route!.id,
      secretId: secret.id,
      method: 'GET',
      targetUrl: 'https://api.stripe.com/v1/charges',
    });
    store.approveRequest(jitReq.id, 'admin@keyveil.local', 15, '15 min window');
    expect(store.consumeOneTimeApproval(jitReq.id)).toBe(false);
    expect(
      store.findValidApproval(agent.id, created.grant.id, 'GET', 'https://api.stripe.com/v1/charges'),
    ).not.toBeNull();

    // 0ms instant revocation
    store.revokeGrant(created.grant.id);
    expect(store.findActiveGrantByToken(created.token)).toBeNull();
    expect(store.findGrantByToken(created.token)?.grant.revokedAt).not.toBeNull();
  });

  it('maintains a tamper-evident SHA-256 audit hash chain, exports JSONL/CSV, and computes overview', () => {
    const store = createTestStore();
    const { project } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
    });

    const { secret } = store.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        name: 'Degraded Key',
        provider: 'openai',
        authType: 'bearer',
        payload: { type: 'bearer', token: 'sk-proj-degraded-123456789' },
        allowedHosts: ['api.openai.com'],
        expiresAt: new Date(Date.now() + 3 * 24 * 60 * 60 * 1000).toISOString(),
      },
      'admin',
    );
    store.updateSecretHealth(secret.id, 'degraded', 'Upstream returned 401 Unauthorized');

    store.createMigrationApp({
      projectId: project.id,
      name: 'checkout-service',
      status: 'migrated',
      assignedSecretIds: [secret.id],
    });
    store.createMigrationApp({
      projectId: project.id,
      name: 'worker-bot',
      status: 'in_progress',
    });

    const e1 = store.appendAuditLog({
      actorType: 'agent',
      actorId: 'agent-1',
      actorLabel: 'coding-agent',
      action: 'proxy.reverse',
      resourceType: 'route',
      resourceId: 'route-1',
      method: 'POST',
      targetHost: 'api.openai.com',
      targetPath: '/v1/chat/completions',
      statusCode: 200,
      decision: 'redacted',
      redactionsCount: 2,
      tokensUsed: 450,
    });
    const e2 = store.appendAuditLog({
      actorType: 'agent',
      actorId: 'agent-1',
      actorLabel: 'coding-agent',
      action: 'proxy.explicit',
      resourceType: 'grant',
      decision: 'honey_token',
      reason: 'Canary token used',
      statusCode: 403,
    });
    expect(e2.prevHash).toBe(e1.entryHash);

    expect(store.verifyAuditChain()).toEqual({
      valid: true,
      checkedEntries: 2,
      brokenAtSeq: null,
      latestHash: e2.entryHash,
    });

    // Export JSONL & CSV
    const jsonl = store.exportAuditLogs('jsonl');
    expect(jsonl.split('\n').length).toBe(2);
    const csv = store.exportAuditLogs('csv');
    expect(csv.split('\n').length).toBe(3);
    expect(csv).toContain('Canary token used');

    // Overview metrics
    const overview = store.getDashboardOverview();
    expect(overview.counts.projects).toBe(1);
    expect(overview.counts.secrets).toBe(1);
    expect(overview.counts.migrationAppsTotal).toBe(2);
    expect(overview.counts.migrationAppsCompleted).toBe(1);
    expect(overview.traffic24h.totalRequests).toBe(2);
    expect(overview.traffic24h.allowed).toBe(1);
    expect(overview.traffic24h.denied).toBe(1);
    expect(overview.traffic24h.redactions).toBe(2);
    expect(overview.traffic24h.honeyTokenHits).toBe(1);
    expect(overview.traffic24h.tokensUsed).toBe(450);
    expect(overview.alerts.degradedSecrets.length).toBe(1);
    expect(overview.alerts.expiringSecrets.length).toBe(1);
    expect(overview.chainStatus.valid).toBe(true);

    // Tamper with audit row #1 directly in SQLite -> verifyAuditChain catches exact seq!
    store.db.prepare(`UPDATE audit_logs SET reason = 'TAMPERED' WHERE seq = ?`).run(e1.seq);
    const tampered = store.verifyAuditChain();
    expect(tampered.valid).toBe(false);
    expect(tampered.brokenAtSeq).toBe(e1.seq);
  });

  it('supports routes CRUD, webhooks matching & delivery recording, OAuth2 token updates, approval denials, and migration apps CRUD', () => {
    const store = createTestStore();
    const { project } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Admin',
      password: 'password1234',
    });

    const { secret } = store.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        name: 'Google OAuth2',
        provider: 'custom',
        authType: 'oauth2',
        payload: {
          type: 'oauth2',
          accessToken: 'initial-access-token-123456',
          refreshToken: 'initial-refresh-token-654321',
          tokenUrl: 'https://oauth2.googleapis.com/token',
          clientId: 'client-id-123',
          clientSecret: 'client-secret-abcdef',
        },
        allowedHosts: ['www.googleapis.com'],
      },
      'admin',
    );

    // OAuth2 token refresh persistence
    const refreshed = store.updateOAuth2Tokens(secret.id, {
      accessToken: 'refreshed-access-token-999999',
      expiresAt: '2027-01-01T00:00:00.000Z',
    });
    expect(refreshed.currentVersion).toBe(2);
    const decrypted = store.decryptSecretForProxy(secret.id);
    expect(decrypted.payload.type).toBe('oauth2');
    if (decrypted.payload.type === 'oauth2') {
      expect(decrypted.payload.accessToken).toBe('refreshed-access-token-999999');
      expect(decrypted.payload.refreshToken).toBe('initial-refresh-token-654321');
    }

    // Route CRUD
    const route = store.createRoute({
      projectId: project.id,
      environment: 'prod',
      slug: 'gapi',
      name: 'Google APIs',
      secretId: secret.id,
      upstreamBaseUrl: 'https://www.googleapis.com',
      allowedMethods: ['GET'],
      allowedPathGlobs: ['/drive/v3/**'],
    });
    expect(store.getRouteBySlug('gapi')?.secretAlias).toBe(secret.alias);
    const updatedRoute = store.updateRoute(route.id, {
      allowedMethods: ['GET', 'POST'],
      requireApproval: true,
    });
    expect(updatedRoute?.allowedMethods).toEqual(['GET', 'POST']);
    expect(updatedRoute?.requireApproval).toBe(true);

    // Webhooks CRUD & event filtering
    const { webhook, signingSecret } = store.createWebhook({
      name: 'PagerDuty Alerts',
      url: 'https://events.example.com/hook',
      events: ['security.honey_token', 'secret.degraded'],
    });
    expect(signingSecret.startsWith('whsec_')).toBe(true);
    expect(store.listWebhooks()[0].signingSecretPreview).toContain('••••');
    expect(store.getWebhooksWithSecretsForEvent('security.honey_token').length).toBe(1);
    expect(store.getWebhooksWithSecretsForEvent('secret.rotated').length).toBe(0);
    store.recordWebhookDelivery(webhook.id, 200);
    expect(store.listWebhooks()[0].lastStatus).toBe(200);
    store.updateWebhook(webhook.id, { enabled: false });
    expect(store.getWebhooksWithSecretsForEvent('security.honey_token').length).toBe(0);
    expect(store.deleteWebhook(webhook.id)).toBe(true);

    // Approval denial
    const agent = store.createAgent({ projectId: project.id, name: 'drive-bot' });
    const grant = store.createGrant({ agentId: agent.id, routeId: route.id, secretId: secret.id });
    const req = store.createOrGetPendingApproval({
      agentId: agent.id,
      grantId: grant.grant.id,
      routeId: route.id,
      secretId: secret.id,
      method: 'POST',
      targetUrl: 'https://www.googleapis.com/drive/v3/files',
    });
    const denied = store.denyRequest(req.id, 'admin@keyveil.local', 'Not authorized');
    expect(denied?.status).toBe('denied');
    expect(denied?.decisionNote).toBe('Not authorized');

    // Migration Apps update & delete
    const app = store.createMigrationApp({
      projectId: project.id,
      name: 'docs-sync',
      repoOrPath: 'github.com/org/docs-sync',
    });
    const updatedApp = store.updateMigrationApp(app.id, {
      status: 'migrated',
      proxyMode: 'cli_run',
      notes: 'Switched to keyveil run',
    });
    expect(updatedApp?.status).toBe('migrated');
    expect(updatedApp?.proxyMode).toBe('cli_run');
    expect(store.deleteMigrationApp(app.id)).toBe(true);
    expect(store.deleteRoute(route.id)).toBe(true);
    expect(store.deleteAgent(agent.id)).toBe(true);
    expect(store.deleteSecret(secret.id)).toBe(true);
  });

  it('binds HITL approvals to request bodySha256, rejects dot slugs, resolves version creator labels, and caches audit chain verification', () => {
    const store = createTestStore();
    const { user: adminUser, project } = store.setupInitialAdmin({
      email: 'admin@keyveil.local',
      name: 'Vault Admin',
      password: 'password1234',
    });

    // Reject '.' and '..' as project and route slugs
    expect(() => store.createProject({ name: 'Dot Proj', slug: '.' })).toThrow(/INVALID_SLUG|traversal/);
    expect(() => store.createProject({ name: 'DotDot Proj', slug: '..' })).toThrow(/traversal/);
    expect(() => store.createProject({ name: 'Trav Proj', slug: 'foo..bar' })).toThrow(/traversal/);

    const writer = store.createUser({
      email: 'writer@keyveil.local',
      name: 'Secret Writer',
      password: 'password1234',
      role: 'secret_writer',
    });

    const { secret, route } = store.createSecret(
      {
        projectId: project.id,
        environment: 'prod',
        name: 'Stripe Live',
        provider: 'stripe',
        authType: 'bearer',
        payload: { type: 'bearer', token: ['sk', 'live', '0123456789abcdef0123456789abcdef'].join('_') },
        allowedHosts: ['api.stripe.com'],
        createDefaultRoute: true,
      },
      adminUser.id,
    );

    // Reject '.' and '..' as route slugs
    expect(() =>
      store.createRoute({
        projectId: project.id,
        environment: 'prod',
        slug: '.',
        name: 'Bad Route',
        secretId: secret.id,
        upstreamBaseUrl: 'https://api.stripe.com',
      }),
    ).toThrow(/traversal/);
    expect(() =>
      store.createRoute({
        projectId: project.id,
        environment: 'prod',
        slug: '..',
        name: 'Bad Route 2',
        secretId: secret.id,
        upstreamBaseUrl: 'https://api.stripe.com',
      }),
    ).toThrow(/traversal/);

    // Rotate by writer, then delete writer -> admin resolves to "Name <email>", deleted writer falls back to UUID
    store.rotateSecret(
      secret.id,
      { payload: { type: 'bearer', token: ['sk', 'live', 'fedcba9876543210fedcba9876543210'].join('_') } },
      writer.id,
    );
    const beforeDelete = store.getSecretWithVersions(secret.id)!;
    expect(beforeDelete.versions[0].createdBy).toBe('Secret Writer <writer@keyveil.local>');
    expect(beforeDelete.versions[1].createdBy).toBe('Vault Admin <admin@keyveil.local>');

    store.deleteUser(writer.id);
    const afterDelete = store.getSecretWithVersions(secret.id)!;
    expect(afterDelete.versions[0].createdBy).toBe(writer.id);
    expect(afterDelete.versions[1].createdBy).toBe('Vault Admin <admin@keyveil.local>');

    // Body-bound HITL approvals: approving bodyA must NOT allow bodyB!
    const agent = store.createAgent({ projectId: project.id, name: 'refund-bot' });
    const grant = store.createGrant({
      agentId: agent.id,
      routeId: route!.id,
      secretId: secret.id,
      requireApproval: true,
    });
    const url = 'https://api.stripe.com/v1/refunds';
    const bodyHashA = hashToken(JSON.stringify({ amount: 100 }));
    const bodyHashB = hashToken(JSON.stringify({ amount: 999999 }));
    expect(computeRequestFingerprint(agent.id, grant.grant.id, 'POST', url, bodyHashA)).not.toBe(
      computeRequestFingerprint(agent.id, grant.grant.id, 'POST', url, bodyHashB),
    );

    const approvalA = store.createOrGetPendingApproval({
      agentId: agent.id,
      grantId: grant.grant.id,
      routeId: route!.id,
      secretId: secret.id,
      method: 'POST',
      targetUrl: url,
      bodySha256: bodyHashA,
    });
    store.approveRequest(approvalA.id, 'Vault Admin', null, 'Approved $1 refund');

    expect(store.findValidApproval(agent.id, grant.grant.id, 'POST', url, bodyHashB)).toBeNull();
    expect(store.findValidApproval(agent.id, grant.grant.id, 'POST', url, '')).toBeNull();
    expect(store.findValidApproval(agent.id, grant.grant.id, 'POST', url, bodyHashA)?.id).toBe(
      approvalA.id,
    );

    // Cached audit chain verification invalidates on appendAuditLog
    const e1 = store.appendAuditLog({
      actorType: 'human',
      actorId: adminUser.id,
      actorLabel: adminUser.email,
      action: 'secret.create',
      resourceType: 'secret',
      resourceId: secret.id,
      decision: 'allow',
    });
    const c1 = store.getCachedOrVerifyAuditChain();
    expect(c1).toEqual({
      valid: true,
      checkedEntries: 1,
      brokenAtSeq: null,
      latestHash: e1.entryHash,
    });
    // Repeated call returns cached result matching same state
    expect(store.getCachedOrVerifyAuditChain()).toEqual(c1);

    // Appending a new entry invalidates cache and updates checkedEntries + latestHash
    const e2 = store.appendAuditLog({
      actorType: 'human',
      actorId: adminUser.id,
      actorLabel: adminUser.email,
      action: 'secret.rotate',
      resourceType: 'secret',
      resourceId: secret.id,
      decision: 'allow',
    });
    const c2 = store.getCachedOrVerifyAuditChain();
    expect(c2).toEqual({
      valid: true,
      checkedEntries: 2,
      brokenAtSeq: null,
      latestHash: e2.entryHash,
    });
  });
});
