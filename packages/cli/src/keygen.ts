import { randomBytes } from 'node:crypto';

export interface MasterKeyValidationResult {
  valid: boolean;
  versions: string[];
  activeVersion: string | null;
  errors: string[];
}

const VERSION_LABEL_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

/** Generate a cryptographically random `v1:<64-hex>` KEYVEIL_MASTER_KEY (256-bit). */
export function generateMasterKey(version = 'v1'): string {
  const cleanVersion = version.trim() || 'v1';
  if (!VERSION_LABEL_RE.test(cleanVersion)) {
    throw new Error(
      `Invalid key version "${version}". Use 1-32 alphanumeric/dot/dash/underscore characters (e.g. "v1").`,
    );
  }
  return `${cleanVersion}:${randomBytes(32).toString('hex')}`;
}

function isValidKeyMaterial(raw: string): boolean {
  if (HEX_64_RE.test(raw)) {
    return true;
  }
  // Support 32-byte base64 / base64url encoded key material as well
  try {
    const normalized = raw.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(normalized, 'base64');
    return decoded.length === 32 && decoded.toString('base64').replace(/=+$/, '') === normalized.replace(/=+$/, '');
  } catch {
    return false;
  }
}

/**
 * Validate `KEYVEIL_MASTER_KEY` supporting either:
 * - Single versioned key: `v1:<64-hex>` (or 32-byte base64)
 * - Comma-separated key ring: `v2:<64-hex>,v1:<64-hex>`
 * - Legacy unversioned 64-hex / 32-byte base64 key (mapped to `v1`)
 */
export function validateMasterKeyFormat(raw: string | undefined): MasterKeyValidationResult {
  if (!raw || !raw.trim()) {
    return {
      valid: false,
      versions: [],
      activeVersion: null,
      errors: ['KEYVEIL_MASTER_KEY is not set'],
    };
  }

  const entries = raw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);

  if (entries.length === 0) {
    return {
      valid: false,
      versions: [],
      activeVersion: null,
      errors: ['KEYVEIL_MASTER_KEY is empty'],
    };
  }

  const versions: string[] = [];
  const seen = new Set<string>();
  const errors: string[] = [];

  for (const entry of entries) {
    const colonIdx = entry.indexOf(':');
    let version = 'v1';
    let material = entry;

    if (colonIdx !== -1) {
      version = entry.slice(0, colonIdx).trim();
      material = entry.slice(colonIdx + 1).trim();
      if (!VERSION_LABEL_RE.test(version)) {
        errors.push(`Invalid key version label "${version}"`);
        continue;
      }
    } else if (entries.length > 1) {
      errors.push('Key ring entries must include a version prefix (e.g. "v2:<64-hex>,v1:<64-hex>")');
      continue;
    }

    if (seen.has(version)) {
      errors.push(`Duplicate key version "${version}" in KEYVEIL_MASTER_KEY`);
      continue;
    }

    if (!isValidKeyMaterial(material)) {
      errors.push(
        `Key version "${version}" must be 32 bytes (64 hex chars or 32-byte base64)`,
      );
      continue;
    }

    seen.add(version);
    versions.push(version);
  }

  return {
    valid: errors.length === 0 && versions.length > 0,
    versions,
    activeVersion: versions[0] ?? null,
    errors,
  };
}
