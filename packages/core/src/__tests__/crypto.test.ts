import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { SecretPayload } from '@keyveil/shared';
import {
  buildSecretAad,
  canonicalJson,
  decryptSecretPayload,
  decryptSystemSecret,
  encryptSecretPayload,
  encryptSystemSecret,
  extractSecretValues,
  generateMasterKey,
  generateOperatorToken,
  generateProjectDek,
  generateProxyToken,
  hashPassword,
  hashPasswordAsync,
  hashToken,
  maskSecretPayload,
  maskSecretValue,
  parseMasterKeyRing,
  rewrapProjectDek,
  signWebhookPayload,
  unwrapProjectDek,
  verifyPassword,
  verifyPasswordAsync,
  verifyWebhookSignature,
  wrapProjectDek,
} from '../crypto.js';

describe('crypto: master key ring parsing', () => {
  it('parses a single 64-char hex key as v1', () => {
    const hex = randomBytes(32).toString('hex');
    const ring = parseMasterKeyRing(hex);
    expect(ring.activeVersion).toBe('v1');
    expect(ring.versions).toEqual(['v1']);
    expect(ring.getKey('v1').toString('hex')).toBe(hex);
  });

  it('parses a single base64 and base64url key as v1', () => {
    const raw = randomBytes(32);
    const ringB64 = parseMasterKeyRing(raw.toString('base64'));
    expect(ringB64.getActiveKey().key.equals(raw)).toBe(true);

    const ringB64Url = parseMasterKeyRing(raw.toString('base64url'));
    expect(ringB64Url.getActiveKey().key.equals(raw)).toBe(true);
  });

  it('parses versioned comma-separated key rings with first key active', () => {
    const k1 = generateMasterKey('v1');
    const k2 = generateMasterKey('v2');
    const ring = parseMasterKeyRing(` ${k2} , ${k1} `);

    expect(ring.activeVersion).toBe('v2');
    expect(ring.versions).toEqual(['v2', 'v1']);
    expect(ring.getKey('v1').length).toBe(32);
    expect(ring.getKey('v2').length).toBe(32);
  });

  it('rejects malformed, short, empty, duplicate-version, and all-zero master keys', () => {
    expect(() => parseMasterKeyRing('')).toThrow();
    expect(() => parseMasterKeyRing('short')).toThrow();
    const k1 = generateMasterKey('v1');
    expect(() => parseMasterKeyRing(`${k1},${k1}`)).toThrow(/Duplicate/);
    expect(() => parseMasterKeyRing('bad ver:' + randomBytes(32).toString('hex'))).toThrow();

    // All-zero 32-byte keys must be rejected (hex, base64, and versioned)
    const zeroHex = '00'.repeat(32);
    const zeroB64 = Buffer.alloc(32, 0).toString('base64');
    expect(() => parseMasterKeyRing(zeroHex)).toThrow(/keyveil keygen/i);
    expect(() => parseMasterKeyRing(zeroB64)).toThrow(/keyveil keygen/i);
    expect(() => parseMasterKeyRing(`v1:${zeroHex}`)).toThrow(/keyveil keygen/i);
  });
});

describe('crypto: 3-tier envelope encryption & AAD binding', () => {
  it('wraps, unwraps, and rewraps project DEKs across master key versions', () => {
    const k1 = generateMasterKey('v1');
    const k2 = generateMasterKey('v2');
    const ringV1 = parseMasterKeyRing(k1);
    const ringV2AndV1 = parseMasterKeyRing(`${k2},${k1}`);
    const ringV2Only = parseMasterKeyRing(k2);

    const dek = generateProjectDek();
    const wrappedV1 = wrapProjectDek(dek, ringV1, 'proj-1');
    expect(wrappedV1.keyVersion).toBe('v1');

    // Same project unwraps cleanly
    expect(unwrapProjectDek(wrappedV1.wrappedDek, ringV2AndV1, 'proj-1').equals(dek)).toBe(true);

    // Cross-project unwrap MUST fail (HKDF info + AAD bound to projectId)
    expect(() => unwrapProjectDek(wrappedV1.wrappedDek, ringV2AndV1, 'proj-2')).toThrow();

    // Removing v1 before rewrap fails
    expect(() => unwrapProjectDek(wrappedV1.wrappedDek, ringV2Only, 'proj-1')).toThrow();

    // Rewrap to v2 succeeds and then decrypts cleanly with v2-only key ring
    const rewrapped = rewrapProjectDek(wrappedV1.wrappedDek, ringV2AndV1, 'proj-1', 'v2');
    expect(rewrapped.keyVersion).toBe('v2');
    expect(unwrapProjectDek(rewrapped.wrappedDek, ringV2Only, 'proj-1').equals(dek)).toBe(true);
  });

  it('encrypts/decrypts secret payloads and rejects row-swapped AAD or tampered ciphertext', () => {
    const dek = generateProjectDek();
    const payload: SecretPayload = { type: 'bearer', token: 'sk-proj-super-secret-value-9f2a' };
    const ctx = {
      projectId: 'proj-alpha',
      secretId: 'sec-123',
      version: 1,
      environment: 'prod',
    };

    expect(buildSecretAad(ctx).toString('utf8')).toBe('proj-alpha|sec-123|1|prod');

    const encrypted = encryptSecretPayload(payload, dek, ctx);
    expect(decryptSecretPayload(encrypted, dek, ctx)).toEqual(payload);

    // Row-swapping ANY AAD component must fail GCM authentication
    expect(() =>
      decryptSecretPayload(encrypted, dek, { ...ctx, projectId: 'proj-beta' }),
    ).toThrow();
    expect(() =>
      decryptSecretPayload(encrypted, dek, { ...ctx, secretId: 'sec-999' }),
    ).toThrow();
    expect(() => decryptSecretPayload(encrypted, dek, { ...ctx, version: 2 })).toThrow();
    expect(() =>
      decryptSecretPayload(encrypted, dek, { ...ctx, environment: 'dev' }),
    ).toThrow();

    // Bit-flip in ciphertext must fail
    const badCt = Buffer.from(encrypted.ciphertext, 'base64');
    badCt[0] ^= 0xff;
    expect(() =>
      decryptSecretPayload({ ...encrypted, ciphertext: badCt.toString('base64') }, dek, ctx),
    ).toThrow();
  });

  it('encrypts and decrypts system secrets bound to purposeId', () => {
    const ring = parseMasterKeyRing(generateMasterKey('v1'));
    const enc = encryptSystemSecret('whsec_secret_123456', ring, 'webhook-1');
    expect(decryptSystemSecret(enc.encrypted, ring, 'webhook-1')).toBe('whsec_secret_123456');
    expect(() => decryptSystemSecret(enc.encrypted, ring, 'webhook-2')).toThrow();
  });

  it('enforces exact 12-byte IV and 16-byte authTag lengths before AES-256-GCM decryption', () => {
    const ring = parseMasterKeyRing(generateMasterKey('v1'));
    const dek = generateProjectDek();
    const ctx = { projectId: 'p1', secretId: 's1', version: 1, environment: 'prod' };
    const encrypted = encryptSecretPayload({ type: 'bearer', token: 'sk-proj-test-123456' }, dek, ctx);

    // Wrong IV length (16 bytes instead of 12)
    expect(() =>
      decryptSecretPayload(
        { ...encrypted, iv: randomBytes(16).toString('base64') },
        dek,
        ctx,
      ),
    ).toThrow(/IV length/);

    // Truncated authTag (12 bytes instead of 16)
    expect(() =>
      decryptSecretPayload(
        { ...encrypted, authTag: randomBytes(12).toString('base64') },
        dek,
        ctx,
      ),
    ).toThrow(/authTag length/);

    // Wrapped DEK bad IV/authTag length
    const wrapped = wrapProjectDek(dek, ring, 'p1');
    const parts = wrapped.wrappedDek.split(':');
    const badIvWrapped = [...parts];
    badIvWrapped[3] = randomBytes(8).toString('base64');
    expect(() => unwrapProjectDek(badIvWrapped.join(':'), ring, 'p1')).toThrow(/IV length/);

    const badTagWrapped = [...parts];
    badTagWrapped[4] = randomBytes(8).toString('base64');
    expect(() => unwrapProjectDek(badTagWrapped.join(':'), ring, 'p1')).toThrow(/authTag length/);

    // System secret bad IV/authTag length
    const sys = encryptSystemSecret('whsec_secret_abcdef', ring, 'wh-1');
    const sysParts = sys.encrypted.split(':');
    sysParts[4] = randomBytes(10).toString('base64');
    expect(() => decryptSystemSecret(sysParts.join(':'), ring, 'wh-1')).toThrow(/authTag length/);
  });
});

describe('crypto: passwords, tokens, webhooks, masking & extraction', () => {
  it('hashes and verifies passwords with sync and async scrypt + timingSafeEqual', async () => {
    const h1 = hashPassword('correct-horse-battery-staple');
    const h2 = await hashPasswordAsync('correct-horse-battery-staple');
    expect(h1).not.toBe(h2); // random salt
    expect(verifyPassword('correct-horse-battery-staple', h1)).toBe(true);
    expect(verifyPassword('correct-horse-battery-staple', h2)).toBe(true);
    expect(await verifyPasswordAsync('correct-horse-battery-staple', h1)).toBe(true);
    expect(await verifyPasswordAsync('correct-horse-battery-staple', h2)).toBe(true);
    expect(verifyPassword('wrong-password', h1)).toBe(false);
    expect(await verifyPasswordAsync('wrong-password', h2)).toBe(false);
    expect(verifyPassword('anything', 'malformed-hash')).toBe(false);
    expect(await verifyPasswordAsync('anything', 'malformed-hash')).toBe(false);
  });

  it('generates normal and honey proxy tokens with SHA-256 hashes', () => {
    const normal = generateProxyToken(false);
    expect(normal.token.startsWith('kvp_')).toBe(true);
    expect(normal.token.startsWith('kvp_honey_')).toBe(false);
    expect(normal.prefix.startsWith('kvp_')).toBe(true);
    expect(normal.hash).toBe(hashToken(normal.token));

    const honey = generateProxyToken(true);
    expect(honey.token.startsWith('kvp_honey_')).toBe(true);
    expect(honey.prefix.startsWith('kvp_honey_')).toBe(true);
    expect(honey.hash).toBe(hashToken(honey.token));

    const op1 = generateOperatorToken();
    const op2 = generateOperatorToken();
    expect(op1.token).toMatch(/^kvo_[0-9a-f]{48}$/);
    expect(op1.prefix).toMatch(/^kvo_[0-9a-f]{8}$/);
    expect(op1.token.startsWith(op1.prefix)).toBe(true);
    expect(op1.hash).toBe(hashToken(op1.token));
    expect(op1.token).not.toBe(op2.token);
  });

  it('signs and verifies webhook payloads with replay tolerance', () => {
    const secret = 'whsec_test_signing_key_123456';
    const ts = 1_700_000_000;
    const body = JSON.stringify({ event: 'secret.rotated', id: 'sec-1' });
    const sig = signWebhookPayload(secret, ts, body);

    expect(sig).toMatch(/^t=1700000000,v1=[0-9a-f]{64}$/);
    expect(verifyWebhookSignature(secret, sig, body, 300, ts + 60)).toBe(true);
    expect(verifyWebhookSignature(secret, sig, body + ' ', 300, ts + 60)).toBe(false);
    expect(verifyWebhookSignature('wrong-secret', sig, body, 300, ts + 60)).toBe(false);
    // Expired timestamp outside 300s replay window
    expect(verifyWebhookSignature(secret, sig, body, 300, ts + 600)).toBe(false);
  });

  it('masks all 7 secret payload types safely and never reveals >25% of any secret', () => {
    // < 16 chars always returns ••••
    expect(maskSecretValue('short')).toBe('••••');
    expect(maskSecretValue('123456789012345')).toBe('••••');
    // 16..23 chars -> 2 + •••• + 2 (<= 25%)
    expect(maskSecretValue('sk-proj-abcdef12349f2a')).toBe('sk••••2a');
    // 24..31 chars -> 3 + •••• + 3 (<= 25%)
    expect(maskSecretValue('sk-proj-1234567890abcdef')).toBe('sk-••••def');
    // >= 32 chars -> 4 + •••• + 4 (<= 25%)
    expect(maskSecretValue('sk-proj-0123456789abcdef01239f2a')).toBe('sk-p••••9f2a');

    // Verify <= 25% revealed invariant across every length from 1 to 64
    for (let len = 1; len <= 64; len++) {
      const sample = 'A'.repeat(len);
      const masked = maskSecretValue(sample);
      const revealedChars = masked.replace(/•/g, '').length;
      expect(revealedChars).toBeLessThanOrEqual(Math.floor(len * 0.25));
    }

    const payloads: SecretPayload[] = [
      { type: 'bearer', token: 'sk-proj-very-secret-token-9f2a' },
      { type: 'basic', username: 'service_account_user', password: 'super_secret_password_99' },
      {
        type: 'custom_header',
        headers: [{ name: 'x-api-key', value: 'sk-ant-api03-verysecret-abcd' }],
      },
      {
        type: 'query_param',
        params: [{ name: 'api_key', value: 'AIzaSyD-secret-key-xyz9' }],
      },
      {
        type: 'cookie',
        cookies: [{ name: 'session_id', value: 'sess_1234567890abcdef' }],
      },
      {
        type: 'body_json',
        fields: { apiKey: 'body_secret_key_123456' },
      },
      {
        type: 'oauth2',
        accessToken: 'ya29.a0AfH6SMB_secret_access_token',
        refreshToken: '1//0g_secret_refresh_token',
        tokenUrl: 'https://oauth2.googleapis.com/token',
        clientId: 'client-123',
        clientSecret: 'GOCSPX-secret-client-secret',
      },
    ];

    for (const p of payloads) {
      const preview = maskSecretPayload(p);
      expect(preview).toContain('••••');
      for (const raw of extractSecretValues(p)) {
        expect(preview).not.toContain(raw);
      }
    }
  });

  it('extracts sensitive values >= 6 chars including Basic auth base64 and OAuth2 secrets', () => {
    const basicVals = extractSecretValues({
      type: 'basic',
      username: 'usr',
      password: 'secret-password',
    });
    expect(basicVals).toContain('secret-password');
    expect(basicVals).toContain(Buffer.from('usr:secret-password').toString('base64'));
    expect(basicVals).not.toContain('usr'); // < 6 chars

    const oauthVals = extractSecretValues({
      type: 'oauth2',
      accessToken: 'access-token-12345',
      refreshToken: 'refresh-token-67890',
      tokenUrl: 'https://auth.example.com/token',
      clientId: 'cid',
      clientSecret: 'client-secret-abcde',
    });
    expect(oauthVals).toContain('access-token-12345');
    expect(oauthVals).toContain('refresh-token-67890');
    expect(oauthVals).toContain('client-secret-abcde');

    // Scheme-prefixed custom_header & bearer values extract BOTH full value and bare token
    const customVals = extractSecretValues({
      type: 'custom_header',
      headers: [
        { name: 'Authorization', value: 'Token ghp_1234567890abcdef' },
        { name: 'X-Custom', value: 'Basic dXNlcjpwYXNz' },
      ],
    });
    expect(customVals).toContain('Token ghp_1234567890abcdef');
    expect(customVals).toContain('ghp_1234567890abcdef');
    expect(customVals).toContain('Basic dXNlcjpwYXNz');
    expect(customVals).toContain('dXNlcjpwYXNz');

    const bearerPrefixed = extractSecretValues({
      type: 'bearer',
      token: 'Bearer sk-proj-embedded-prefix-9988',
    });
    expect(bearerPrefixed).toContain('Bearer sk-proj-embedded-prefix-9988');
    expect(bearerPrefixed).toContain('sk-proj-embedded-prefix-9988');
  });

  it('produces deterministic canonical JSON regardless of key order', () => {
    expect(canonicalJson({ b: 1, a: { d: 4, c: 3 } })).toBe(
      canonicalJson({ a: { c: 3, d: 4 }, b: 1 }),
    );
  });
});
