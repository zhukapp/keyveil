import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  scrypt,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto';
import {
  HONEY_TOKEN_PREFIX,
  OPERATOR_TOKEN_PREFIX,
  TOKEN_PREFIX,
  type SecretPayload,
} from '@keyveil/shared';

const KEY_BYTE_LENGTH = 32;
const IV_BYTE_LENGTH = 12;
const SALT_BYTE_LENGTH = 16;
const AUTH_TAG_BYTE_LENGTH = 16;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const VERSION_NAME_REGEX = /^[a-zA-Z0-9._-]+$/;

export class KeyRing {
  public readonly activeVersion: string;
  public readonly keys: ReadonlyMap<string, Buffer>;
  public readonly versions: readonly string[];

  constructor(activeVersion: string, keys: Map<string, Buffer>) {
    if (!keys.has(activeVersion)) {
      throw new Error(`Active master key version "${activeVersion}" not found in key ring`);
    }
    this.activeVersion = activeVersion;
    this.keys = new Map(
      Array.from(keys.entries()).map(([ver, buf]) => [ver, Buffer.from(buf)]),
    );
    this.versions = Array.from(this.keys.keys());
  }

  getKey(version: string): Buffer {
    const key = this.keys.get(version);
    if (!key) {
      throw new Error(`Master key version "${version}" is not present in KEYVEIL_MASTER_KEY`);
    }
    return key;
  }

  getActiveKey(): { version: string; key: Buffer } {
    return {
      version: this.activeVersion,
      key: this.getKey(this.activeVersion),
    };
  }

  hasVersion(version: string): boolean {
    return this.keys.has(version);
  }
}

function assertNonZeroMasterKey(buf: Buffer, label: string): Buffer {
  if (buf.every((byte) => byte === 0)) {
    throw new Error(
      `Master key for ${label} cannot be all zeros. Generate a cryptographically random key with "keyveil keygen".`,
    );
  }
  return buf;
}

function decodeMasterKeyBytes(rawKey: string, label: string): Buffer {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new Error(`Empty master key material for ${label}`);
  }

  // 64-char hex => 32 bytes
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return assertNonZeroMasterKey(Buffer.from(trimmed, 'hex'), label);
  }

  // Try standard base64 or base64url (43-44 chars for 32 bytes)
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) {
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    const decoded = Buffer.from(padded, 'base64');
    if (decoded.length === KEY_BYTE_LENGTH) {
      // Ensure round-trip canonical encoding so non-base64 garbage isn't accepted
      const reEncoded = decoded.toString('base64').replace(/=+$/, '');
      if (reEncoded === normalized.replace(/=+$/, '')) {
        return assertNonZeroMasterKey(decoded, label);
      }
    }
  }

  throw new Error(
    `Invalid master key format for ${label}: expected 64-char hex or 32-byte base64/base64url`,
  );
}

/**
 * Parse KEYVEIL_MASTER_KEY supporting either:
 * - single key: `<64hex>` or `<base64>` (assigned version `v1`)
 * - versioned comma-separated ring: `v2:<64hex>,v1:<64hex>` (first entry is active)
 */
export function parseMasterKeyRing(raw: string): KeyRing {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('KEYVEIL_MASTER_KEY is required and cannot be empty');
  }

  const trimmed = raw.trim();
  const segments = trimmed
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  if (segments.length === 0) {
    throw new Error('KEYVEIL_MASTER_KEY contains no key entries');
  }

  // Single unversioned key
  if (segments.length === 1 && !segments[0].includes(':')) {
    const keyBytes = decodeMasterKeyBytes(segments[0], 'v1');
    return new KeyRing('v1', new Map([['v1', keyBytes]]));
  }

  const keys = new Map<string, Buffer>();
  let activeVersion: string | null = null;

  for (const segment of segments) {
    const colonIdx = segment.indexOf(':');
    if (colonIdx <= 0) {
      throw new Error(
        `Invalid versioned key entry "${segment.slice(0, 12)}...": expected "<version>:<key>"`,
      );
    }

    const version = segment.slice(0, colonIdx).trim();
    const material = segment.slice(colonIdx + 1).trim();

    if (!VERSION_NAME_REGEX.test(version)) {
      throw new Error(`Invalid master key version identifier "${version}"`);
    }
    if (keys.has(version)) {
      throw new Error(`Duplicate master key version "${version}" in KEYVEIL_MASTER_KEY`);
    }

    const keyBytes = decodeMasterKeyBytes(material, version);
    keys.set(version, keyBytes);
    if (activeVersion === null) {
      activeVersion = version;
    }
  }

  return new KeyRing(activeVersion!, keys);
}

/** Generate a fresh 256-bit versioned master key string (`v1:<64hex>`). */
export function generateMasterKey(version = 'v1'): string {
  if (!VERSION_NAME_REGEX.test(version)) {
    throw new Error(`Invalid master key version "${version}"`);
  }
  return `${version}:${randomBytes(KEY_BYTE_LENGTH).toString('hex')}`;
}

/** Generate a fresh 32-byte per-project Data Encryption Key (DEK). */
export function generateProjectDek(): Buffer {
  return randomBytes(KEY_BYTE_LENGTH);
}

/** Derive a 32-byte Key Encryption Key (KEK) for a project using HKDF-SHA256. */
export function deriveProjectKek(
  masterKeyBytes: Buffer,
  salt: Buffer,
  projectId: string,
  keyVersion: string,
): Buffer {
  const info = `keyveil:kek:v1:${projectId}:${keyVersion}`;
  const derived = hkdfSync('sha256', masterKeyBytes, salt, info, KEY_BYTE_LENGTH);
  return Buffer.from(derived);
}

export interface WrappedDekResult {
  wrappedDek: string;
  keyVersion: string;
}

/** Wrap a 32-byte project DEK using HKDF-SHA256 KEK + AES-256-GCM. */
export function wrapProjectDek(
  dek: Buffer,
  keyRing: KeyRing,
  projectId: string,
  targetVersion?: string,
): WrappedDekResult {
  if (dek.length !== KEY_BYTE_LENGTH) {
    throw new Error(`Project DEK must be ${KEY_BYTE_LENGTH} bytes`);
  }
  const keyVersion = targetVersion ?? keyRing.activeVersion;
  const masterKey = keyRing.getKey(keyVersion);
  const salt = randomBytes(SALT_BYTE_LENGTH);
  const iv = randomBytes(IV_BYTE_LENGTH);
  const kek = deriveProjectKek(masterKey, salt, projectId, keyVersion);
  const aad = Buffer.from(`keyveil:dek:v1:${projectId}:${keyVersion}`, 'utf8');

  const cipher = createCipheriv('aes-256-gcm', kek, iv, {
    authTagLength: AUTH_TAG_BYTE_LENGTH,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(dek), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const wrappedDek = [
    'enc1',
    keyVersion,
    salt.toString('base64'),
    iv.toString('base64'),
    authTag.toString('base64'),
    ciphertext.toString('base64'),
  ].join(':');

  return { wrappedDek, keyVersion };
}

/** Unwrap a previously wrapped 32-byte project DEK. */
export function unwrapProjectDek(
  wrappedDek: string,
  keyRing: KeyRing,
  projectId: string,
  expectedKeyVersion?: string,
): Buffer {
  const parts = wrappedDek.split(':');
  if (parts.length !== 6 || parts[0] !== 'enc1') {
    throw new Error('Malformed wrapped project DEK');
  }
  const [, keyVersion, saltB64, ivB64, tagB64, ctB64] = parts;
  if (expectedKeyVersion && keyVersion !== expectedKeyVersion) {
    throw new Error(
      `Wrapped DEK version mismatch: expected "${expectedKeyVersion}", got "${keyVersion}"`,
    );
  }

  const masterKey = keyRing.getKey(keyVersion);
  const salt = Buffer.from(saltB64, 'base64');
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(tagB64, 'base64');
  const ciphertext = Buffer.from(ctB64, 'base64');

  if (salt.length !== SALT_BYTE_LENGTH) {
    throw new Error(`Invalid wrapped DEK salt length: expected ${SALT_BYTE_LENGTH} bytes`);
  }
  if (iv.length !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM IV length: expected ${IV_BYTE_LENGTH} bytes`);
  }
  if (authTag.length !== AUTH_TAG_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM authTag length: expected ${AUTH_TAG_BYTE_LENGTH} bytes`);
  }

  const kek = deriveProjectKek(masterKey, salt, projectId, keyVersion);
  const aad = Buffer.from(`keyveil:dek:v1:${projectId}:${keyVersion}`, 'utf8');

  const decipher = createDecipheriv('aes-256-gcm', kek, iv, {
    authTagLength: AUTH_TAG_BYTE_LENGTH,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  const dek = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  if (dek.length !== KEY_BYTE_LENGTH) {
    throw new Error('Unwrapped project DEK has unexpected length');
  }
  return dek;
}

/** Re-wrap an existing project DEK under a target (or active) master key version. */
export function rewrapProjectDek(
  wrappedDek: string,
  keyRing: KeyRing,
  projectId: string,
  targetVersion?: string,
): WrappedDekResult {
  const dek = unwrapProjectDek(wrappedDek, keyRing, projectId);
  return wrapProjectDek(dek, keyRing, projectId, targetVersion);
}

export interface SecretEncryptionContext {
  projectId: string;
  secretId: string;
  version: number;
  environment: string;
}

export interface EncryptedSecretBlob {
  ciphertext: string;
  iv: string;
  authTag: string;
}

export function buildSecretAad(ctx: SecretEncryptionContext): Buffer {
  return Buffer.from(
    `${ctx.projectId}|${ctx.secretId}|${ctx.version}|${ctx.environment}`,
    'utf8',
  );
}

/** Encrypt a SecretPayload with the project DEK using AES-256-GCM + row-bound AAD. */
export function encryptSecretPayload(
  payload: SecretPayload,
  dek: Buffer,
  ctx: SecretEncryptionContext,
): EncryptedSecretBlob {
  if (dek.length !== KEY_BYTE_LENGTH) {
    throw new Error(`Project DEK must be ${KEY_BYTE_LENGTH} bytes`);
  }
  const iv = randomBytes(IV_BYTE_LENGTH);
  const aad = buildSecretAad(ctx);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');

  const cipher = createCipheriv('aes-256-gcm', dek, iv, {
    authTagLength: AUTH_TAG_BYTE_LENGTH,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ciphertext: ciphertext.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

/** Decrypt a SecretPayload with the project DEK and verify row-bound AAD. */
export function decryptSecretPayload(
  encrypted: EncryptedSecretBlob,
  dek: Buffer,
  ctx: SecretEncryptionContext,
): SecretPayload {
  if (dek.length !== KEY_BYTE_LENGTH) {
    throw new Error(`Project DEK must be ${KEY_BYTE_LENGTH} bytes`);
  }
  const iv = Buffer.from(encrypted.iv, 'base64');
  const authTag = Buffer.from(encrypted.authTag, 'base64');
  const ciphertext = Buffer.from(encrypted.ciphertext, 'base64');
  if (iv.length !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM IV length: expected ${IV_BYTE_LENGTH} bytes`);
  }
  if (authTag.length !== AUTH_TAG_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM authTag length: expected ${AUTH_TAG_BYTE_LENGTH} bytes`);
  }
  const aad = buildSecretAad(ctx);

  const decipher = createDecipheriv('aes-256-gcm', dek, iv, {
    authTagLength: AUTH_TAG_BYTE_LENGTH,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8')) as SecretPayload;
}

/** Encrypt an internal system secret (such as a webhook signing secret) under the master key ring. */
export function encryptSystemSecret(
  plaintext: string,
  keyRing: KeyRing,
  purposeId: string,
  targetVersion?: string,
): { encrypted: string; keyVersion: string } {
  const keyVersion = targetVersion ?? keyRing.activeVersion;
  const masterKey = keyRing.getKey(keyVersion);
  const salt = randomBytes(SALT_BYTE_LENGTH);
  const iv = randomBytes(IV_BYTE_LENGTH);
  const info = `keyveil:sys:v1:${purposeId}:${keyVersion}`;
  const kek = Buffer.from(hkdfSync('sha256', masterKey, salt, info, KEY_BYTE_LENGTH));
  const aad = Buffer.from(info, 'utf8');

  const cipher = createCipheriv('aes-256-gcm', kek, iv, {
    authTagLength: AUTH_TAG_BYTE_LENGTH,
  });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const encrypted = [
    'sys1',
    keyVersion,
    salt.toString('base64'),
    iv.toString('base64'),
    tag.toString('base64'),
    ct.toString('base64'),
  ].join(':');

  return { encrypted, keyVersion };
}

/** Decrypt an internal system secret encrypted by encryptSystemSecret. */
export function decryptSystemSecret(
  encrypted: string,
  keyRing: KeyRing,
  purposeId: string,
): string {
  const parts = encrypted.split(':');
  if (parts.length !== 6 || parts[0] !== 'sys1') {
    throw new Error('Malformed encrypted system secret');
  }
  const [, keyVersion, saltB64, ivB64, tagB64, ctB64] = parts;
  const masterKey = keyRing.getKey(keyVersion);
  const salt = Buffer.from(saltB64, 'base64');
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(tagB64, 'base64');
  const ciphertext = Buffer.from(ctB64, 'base64');

  if (salt.length !== SALT_BYTE_LENGTH) {
    throw new Error(`Invalid system secret salt length: expected ${SALT_BYTE_LENGTH} bytes`);
  }
  if (iv.length !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM IV length: expected ${IV_BYTE_LENGTH} bytes`);
  }
  if (authTag.length !== AUTH_TAG_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM authTag length: expected ${AUTH_TAG_BYTE_LENGTH} bytes`);
  }

  const info = `keyveil:sys:v1:${purposeId}:${keyVersion}`;
  const kek = Buffer.from(hkdfSync('sha256', masterKey, salt, info, KEY_BYTE_LENGTH));
  const aad = Buffer.from(info, 'utf8');

  const decipher = createDecipheriv('aes-256-gcm', kek, iv, {
    authTagLength: AUTH_TAG_BYTE_LENGTH,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/** Hash a user password using scrypt with a random 16-byte salt. */
export function hashPassword(password: string): string {
  const salt = randomBytes(SALT_BYTE_LENGTH);
  const derived = scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/** Verify a password against a stored scrypt hash in constant time. */
export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) {
    return false;
  }

  try {
    const salt = Buffer.from(parts[4], 'hex');
    const expected = Buffer.from(parts[5], 'hex');
    if (salt.length === 0 || expected.length === 0) {
      return false;
    }
    const derived = scryptSync(password, salt, expected.length, { N, r, p });
    if (derived.length !== expected.length) {
      return false;
    }
    return timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function scryptAsync(
  password: string,
  salt: Buffer,
  keylen: number,
  options: { N: number; r: number; p: number },
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keylen, options, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

/** Hash a user password asynchronously using non-blocking `crypto.scrypt` with a random 16-byte salt. */
export async function hashPasswordAsync(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTE_LENGTH);
  const derived = await scryptAsync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/** Verify a password asynchronously using non-blocking `crypto.scrypt` + `timingSafeEqual`. */
export async function verifyPasswordAsync(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) {
    return false;
  }

  try {
    const salt = Buffer.from(parts[4], 'hex');
    const expected = Buffer.from(parts[5], 'hex');
    if (salt.length === 0 || expected.length === 0) {
      return false;
    }
    const derived = await scryptAsync(password, salt, expected.length, { N, r, p });
    if (derived.length !== expected.length) {
      return false;
    }
    return timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

/** Generate a URL-safe cryptographically random token. */
export function generateRandomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

/** Compute SHA-256 hex digest of a string. */
export function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

export interface GeneratedProxyToken {
  token: string;
  prefix: string;
  hash: string;
}

/** Generate a scoped agent proxy token (`kvp_...` or `kvp_honey_...`). */
export function generateProxyToken(isHoney = false): GeneratedProxyToken {
  const kindPrefix = isHoney ? HONEY_TOKEN_PREFIX : TOKEN_PREFIX;
  const body = generateRandomToken(32);
  const token = `${kindPrefix}${body}`;
  const prefix = `${kindPrefix}${body.slice(0, 8)}`;
  const hash = hashToken(token);
  return { token, prefix, hash };
}

export interface GeneratedOperatorToken {
  token: string;
  prefix: string;
  hash: string;
}

/** Generate a Control Plane operator access token (`kvo_<48 hex>`, prefix `kvo_<8 hex>`, SHA-256 hash). */
export function generateOperatorToken(): GeneratedOperatorToken {
  const bodyHex = randomBytes(24).toString('hex');
  const token = `${OPERATOR_TOKEN_PREFIX}${bodyHex}`;
  const prefix = `${OPERATOR_TOKEN_PREFIX}${bodyHex.slice(0, 8)}`;
  const hash = hashToken(token);
  return { token, prefix, hash };
}

/** Sign a webhook payload body using HMAC-SHA256 with timestamp binding (`t=<ts>,v1=<hex>`). */
export function signWebhookPayload(
  secret: string,
  timestamp: number | string,
  body: string,
): string {
  const ts = String(timestamp);
  const mac = createHmac('sha256', secret).update(`${ts}.${body}`, 'utf8').digest('hex');
  return `t=${ts},v1=${mac}`;
}

/** Verify a Keyveil webhook signature header (`t=<ts>,v1=<hex>`) in constant time. */
export function verifyWebhookSignature(
  secret: string,
  signatureHeader: string,
  body: string,
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
): boolean {
  if (!secret || !signatureHeader) {
    return false;
  }
  const fields = new Map<string, string>();
  for (const part of signatureHeader.split(',')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    fields.set(part.slice(0, eqIdx).trim(), part.slice(eqIdx + 1).trim());
  }

  const tsRaw = fields.get('t');
  const providedSig = fields.get('v1');
  if (!tsRaw || !providedSig || !/^[0-9a-fA-F]{64}$/.test(providedSig)) {
    return false;
  }

  const tsNum = Number(tsRaw);
  if (!Number.isFinite(tsNum)) {
    return false;
  }
  if (toleranceSeconds > 0 && Math.abs(nowSeconds - tsNum) > toleranceSeconds) {
    return false;
  }

  const expectedSig = createHmac('sha256', secret)
    .update(`${tsRaw}.${body}`, 'utf8')
    .digest('hex');

  const providedBuf = Buffer.from(providedSig.toLowerCase(), 'hex');
  const expectedBuf = Buffer.from(expectedSig, 'hex');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return timingSafeEqual(providedBuf, expectedBuf);
}

/**
 * Safely mask an individual secret string, never revealing more than 25% of its length.
 * - `< 16` chars: returns `••••`
 * - `16..23` chars: reveals first 2 + `••••` + last 2
 * - `24..31` chars: reveals first 3 + `••••` + last 3
 * - `>= 32` chars: reveals first 4 + `••••` + last 4
 */
export function maskSecretValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length < 16) {
    return '••••';
  }
  const visible = Math.min(4, Math.floor(trimmed.length / 8));
  return `${trimmed.slice(0, visible)}••••${trimmed.slice(-visible)}`;
}

/** Produce a safe masked preview for any SecretPayload. Never exposes raw values. */
export function maskSecretPayload(payload: SecretPayload): string {
  switch (payload.type) {
    case 'bearer':
      return maskSecretValue(payload.token);
    case 'basic':
      return `basic(${maskSecretValue(payload.username)}:${maskSecretValue(payload.password)})`;
    case 'custom_header':
      if (payload.headers.length === 0) return '••••';
      return payload.headers
        .map((h) => `${h.name}=${maskSecretValue(h.value)}`)
        .join(', ');
    case 'query_param':
      if (payload.params.length === 0) return '••••';
      return payload.params
        .map((p) => `${p.name}=${maskSecretValue(p.value)}`)
        .join(', ');
    case 'cookie':
      if (payload.cookies.length === 0) return '••••';
      return payload.cookies
        .map((c) => `${c.name}=${maskSecretValue(c.value)}`)
        .join('; ');
    case 'body_json': {
      const entries = Object.entries(payload.fields);
      if (entries.length === 0) return '••••';
      return entries.map(([k, v]) => `${k}=${maskSecretValue(v)}`).join(', ');
    }
    case 'oauth2':
      return `oauth2(${maskSecretValue(payload.accessToken)}${payload.refreshToken ? ', refresh' : ''})`;
  }
}

/**
 * Extract all sensitive string values (>= 6 chars) from a SecretPayload.
 * Intended ONLY for Data Plane response scrubbing.
 */
export function extractSecretValues(payload: SecretPayload): string[] {
  const candidates: string[] = [];

  const push = (val?: string) => {
    if (typeof val !== 'string') return;
    if (val.length >= 6) {
      candidates.push(val);
    }
    const trimmed = val.trim();
    if (trimmed !== val && trimmed.length >= 6) {
      candidates.push(trimmed);
    }
  };

  /** Push full value plus bare token after auth scheme prefixes (e.g. `Token ghp_xxx`, `Bearer sk_xxx`, `Basic xxx`). */
  const pushWithSchemeSplit = (val?: string) => {
    push(val);
    if (typeof val !== 'string') return;
    const trimmed = val.trim();
    const schemeMatch = trimmed.match(/^[A-Za-z0-9._-]+\s+(.+)$/);
    if (schemeMatch) {
      const bare = schemeMatch[1].trim();
      if (bare.length >= 6) {
        candidates.push(bare);
      }
    }
  };

  switch (payload.type) {
    case 'bearer':
      pushWithSchemeSplit(payload.token);
      break;
    case 'basic': {
      push(payload.password);
      push(payload.username);
      const basicEncoded = Buffer.from(`${payload.username}:${payload.password}`, 'utf8').toString(
        'base64',
      );
      push(basicEncoded);
      break;
    }
    case 'custom_header':
      for (const h of payload.headers) {
        pushWithSchemeSplit(h.value);
      }
      break;
    case 'query_param':
      for (const p of payload.params) {
        push(p.value);
      }
      break;
    case 'cookie':
      for (const c of payload.cookies) {
        push(c.value);
      }
      break;
    case 'body_json':
      for (const v of Object.values(payload.fields)) {
        push(v);
      }
      break;
    case 'oauth2':
      push(payload.accessToken);
      push(payload.refreshToken);
      push(payload.clientSecret);
      break;
  }

  return Array.from(new Set(candidates));
}

/** Canonical deterministic JSON serialization with sorted object keys (for hash chains). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const pairs = keys
    .filter((k) => record[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
  return `{${pairs.join(',')}}`;
}
