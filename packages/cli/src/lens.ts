import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { classifyEnvContent } from './env-parser.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.turbo',
  '.cache',
  'coverage',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.svelte-kit',
  'out',
]);

export interface LensFinding {
  file: string;
  line: number;
  envKey: string;
  /** Strictly masked preview — NEVER raw secret text */
  maskedPreview: string;
  providerId: string;
  providerName: string;
  category: string;
  confidence: 'high' | 'medium';
  matchReason: string;
  suggestedAlias: string;
  suggestedRouteSlug: string;
  suggestedUpstreamBaseUrl: string;
  suggestedAllowedHosts: string[];
  sdkBaseUrlEnvKey?: string;
}

export interface SuggestedRoute {
  slug: string;
  providerId: string;
  providerName: string;
  upstreamBaseUrl: string;
  allowedHosts: string[];
  envKeys: string[];
  docsHint: string;
}

export interface LensReport {
  scannedDir: string;
  filesScanned: number;
  scannedFiles: string[];
  findingsCount: number;
  findings: LensFinding[];
  suggestedRoutes: SuggestedRoute[];
  migrationChecklist: string[];
}

export interface LensOptions {
  /** Skip files larger than this limit in bytes (default: 1 MiB) */
  maxFileBytes?: number;
}

function isTargetEnvFilename(filename: string): boolean {
  if (filename === '.env.keyveil') return false;
  return filename === '.env' || filename.startsWith('.env.');
}

async function collectEnvFiles(
  rootDir: string,
  currentDir: string,
  out: string[],
): Promise<void> {
  const entries = await readdir(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;

    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      await collectEnvFiles(rootDir, fullPath, out);
    } else if (entry.isFile() && isTargetEnvFilename(entry.name)) {
      out.push(fullPath);
    }
  }
}

/**
 * Recursively scan a directory for `.env*` files containing likely raw secrets.
 * Strictly masks all discovered values — raw secrets are never returned or emitted.
 */
export async function scanDirectoryForSecrets(
  dir: string,
  options: LensOptions = {},
): Promise<LensReport> {
  const scannedDir = path.resolve(dir);
  const maxBytes = options.maxFileBytes ?? 1024 * 1024;
  const envFiles: string[] = [];
  await collectEnvFiles(scannedDir, scannedDir, envFiles);

  const findings: LensFinding[] = [];
  const routeMap = new Map<string, SuggestedRoute>();
  const scannedFiles: string[] = [];

  for (const absFile of envFiles) {
    const relFile = path.relative(scannedDir, absFile) || path.basename(absFile);
    let content: string;
    try {
      const buf = await readFile(absFile);
      if (buf.byteLength > maxBytes) continue;
      content = buf.toString('utf8');
    } catch {
      continue;
    }

    scannedFiles.push(relFile);
    const classified = classifyEnvContent(content);

    for (const item of classified) {
      if (!item.isLikelySecret || item.confidence === 'none') continue;

      findings.push({
        file: relFile,
        line: item.lineNumber,
        envKey: item.envKey,
        maskedPreview: item.maskedPreview,
        providerId: item.provider.id,
        providerName: item.provider.name,
        category: item.provider.category,
        confidence: item.confidence,
        matchReason: item.matchReason,
        suggestedAlias: item.suggestedAlias,
        suggestedRouteSlug: item.suggestedRouteSlug,
        suggestedUpstreamBaseUrl: item.provider.upstreamBaseUrl,
        suggestedAllowedHosts: [...item.provider.allowedHosts],
        ...(item.provider.sdkBaseUrlEnvKey
          ? { sdkBaseUrlEnvKey: item.provider.sdkBaseUrlEnvKey }
          : {}),
      });

      const existing = routeMap.get(item.suggestedRouteSlug);
      if (existing) {
        if (!existing.envKeys.includes(item.envKey)) {
          existing.envKeys.push(item.envKey);
        }
      } else {
        routeMap.set(item.suggestedRouteSlug, {
          slug: item.suggestedRouteSlug,
          providerId: item.provider.id,
          providerName: item.provider.name,
          upstreamBaseUrl: item.provider.upstreamBaseUrl,
          allowedHosts: [...item.provider.allowedHosts],
          envKeys: [item.envKey],
          docsHint: item.provider.docsHint,
        });
      }
    }
  }

  const suggestedRoutes = Array.from(routeMap.values());
  const affectedFiles = Array.from(new Set(findings.map((f) => f.file)));
  const migrationChecklist = buildMigrationChecklist(findings, suggestedRoutes, affectedFiles);

  return {
    scannedDir,
    filesScanned: scannedFiles.length,
    scannedFiles,
    findingsCount: findings.length,
    findings,
    suggestedRoutes,
    migrationChecklist,
  };
}

function buildMigrationChecklist(
  findings: LensFinding[],
  suggestedRoutes: SuggestedRoute[],
  affectedFiles: string[],
): string[] {
  if (findings.length === 0) {
    return [
      'No raw secrets detected in scanned .env* files.',
      'Run `keyveil doctor` to verify your Keyveil server health and configuration.',
    ];
  }

  const firstFile = affectedFiles[0] ?? '.env';
  const routeList = suggestedRoutes.map((r) => `/r/${r.slug}`).join(', ');
  return [
    `1. Generate sanitized template(s): run \`keyveil import-env ${firstFile} --out .env.keyveil\` for each affected file (${affectedFiles.join(', ')}).`,
    '2. Upload raw secrets ONCE into Keyveil via the Web UI (Secrets -> Bulk .env Importer) so values are envelope-encrypted in SQLite and never readable again.',
    `3. Create/enable Keyveil Reverse Proxy routes with strict host & path allowlists: ${routeList}.`,
    '4. Mint a least-privilege Agent Grant (`kvp_...` token) per app/agent and enable HITL approvals for destructive endpoints (e.g. Stripe refunds, GitHub deletes).',
    '5. Point SDKs at Keyveil (`*_BASE_URL` or `keyveil run --route <slug> -- <cmd>`), verify with `keyveil proxy-test`, then rotate old keys at each provider and delete raw `.env` files.',
  ];
}

export function formatLensReport(
  report: LensReport,
  options: { json?: boolean } = {},
): string {
  if (options.json) {
    return JSON.stringify(report, null, 2);
  }

  const lines: string[] = [];
  lines.push(`Keyveil Lens — Local Secret Discovery`);
  lines.push(`Directory:     ${report.scannedDir}`);
  lines.push(`Files scanned: ${report.filesScanned}`);
  lines.push(`Findings:      ${report.findingsCount} (all values strictly masked)`);
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('PASS: No likely raw secrets found in .env* files.');
    return lines.join('\n');
  }

  lines.push('Discovered Secrets (masked):');
  for (const f of report.findings) {
    lines.push(
      `  - ${f.file}:${f.line}  ${f.envKey} = ${f.maskedPreview}  [${f.providerName} | ${f.confidence} | ${f.matchReason}] -> route /r/${f.suggestedRouteSlug}`,
    );
  }

  lines.push('');
  lines.push('Suggested Keyveil Routes:');
  for (const r of report.suggestedRoutes) {
    lines.push(
      `  - /r/${r.slug} -> ${r.upstreamBaseUrl} (hosts: ${r.allowedHosts.join(', ')}) [${r.envKeys.join(', ')}]`,
    );
    lines.push(`    Hint: ${r.docsHint}`);
  }

  lines.push('');
  lines.push('Migration Checklist:');
  for (const step of report.migrationChecklist) {
    lines.push(`  ${step}`);
  }

  return lines.join('\n');
}
