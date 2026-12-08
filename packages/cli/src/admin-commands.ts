import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  getProviderTemplate,
  type AgentKind,
  type SecretAuthType,
  type SecretPayload,
} from '@keyveil/shared';
import { KeyveilAdminClient } from './admin-client.js';
import {
  assertOperatorToken,
  removeProfile,
  resolveAdminConnection,
  saveProfile,
} from './config.js';
import {
  extractImportEnvPushItems,
  generateKeyveilEnvTemplate,
} from './import-env.js';

export interface AdminCommandContext {
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
  asJson: boolean;
  env: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin: () => Promise<string>;
}

const VALID_AUTH_TYPES = new Set<SecretAuthType>([
  'bearer',
  'basic',
  'custom_header',
  'query_param',
  'cookie',
  'body_json',
  'oauth2',
]);

const VALID_AGENT_KINDS = new Set<AgentKind>([
  'ai_agent',
  'service',
  'ci',
  'human_cli',
]);

function getStr(
  flags: Record<string, string | boolean | string[]>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const val = flags[key];
    if (typeof val === 'string' && val.length > 0) return val;
  }
  return undefined;
}

function getBool(
  flags: Record<string, string | boolean | string[]>,
  ...keys: string[]
): boolean {
  return keys.some((k) => flags[k] === true || flags[k] === 'true');
}

function getArr(
  flags: Record<string, string | boolean | string[]>,
  ...keys: string[]
): string[] {
  const out: string[] = [];
  for (const key of keys) {
    const val = flags[key];
    if (Array.isArray(val)) out.push(...val);
    else if (typeof val === 'string') out.push(val);
  }
  return out;
}

function parseOptionalPositiveInt(raw: string | undefined, flagName: string): number | undefined {
  if (raw === undefined) return undefined;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`--${flagName} must be a positive integer (got "${raw}")`);
  }
  return n;
}

function parseHosts(rawHosts: string[]): string[] {
  const hosts: string[] = [];
  for (const item of rawHosts) {
    for (const part of item.split(',')) {
      const clean = part.trim().toLowerCase();
      if (clean && !hosts.includes(clean)) {
        hosts.push(clean);
      }
    }
  }
  return hosts;
}

async function resolveAdminClient(ctx: AdminCommandContext): Promise<KeyveilAdminClient> {
  const conn = await resolveAdminConnection({
    profileName: getStr(ctx.flags, 'profile'),
    urlOverride: getStr(ctx.flags, 'url'),
    tokenOverride: getStr(ctx.flags, 'token'),
    env: ctx.env,
  });
  return new KeyveilAdminClient({
    serverUrl: conn.serverUrl,
    operatorToken: conn.operatorToken,
    fetchImpl: ctx.fetchImpl,
  });
}

function parseCookiePairs(raw: string): Array<{ name: string; value: string }> {
  const cookies: Array<{ name: string; value: string }> = [];
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name) cookies.push({ name, value });
  }
  return cookies;
}

export function buildSecretPayload(options: {
  authType: SecretAuthType;
  rawValue: string;
  provider?: string;
  headerName?: string;
  paramName?: string;
  fieldName?: string;
  username?: string;
}): SecretPayload {
  const { authType, rawValue } = options;
  const tpl = options.provider ? getProviderTemplate(options.provider.toLowerCase()) : undefined;

  switch (authType) {
    case 'bearer':
      return { type: 'bearer', token: rawValue };

    case 'custom_header': {
      const headerName =
        options.headerName?.trim() || tpl?.defaultHeaderName || 'X-API-Key';
      return {
        type: 'custom_header',
        headers: [{ name: headerName, value: rawValue }],
      };
    }

    case 'query_param': {
      const paramName = options.paramName?.trim() || 'api_key';
      return {
        type: 'query_param',
        params: [{ name: paramName, value: rawValue }],
      };
    }

    case 'basic': {
      if (options.username !== undefined) {
        return { type: 'basic', username: options.username, password: rawValue };
      }
      const sep = rawValue.indexOf(':');
      if (sep <= 0) {
        throw new Error(
          'Basic auth requires either `--username <user>` with password value OR `username:password` format.',
        );
      }
      return {
        type: 'basic',
        username: rawValue.slice(0, sep),
        password: rawValue.slice(sep + 1),
      };
    }

    case 'cookie': {
      const cookies = parseCookiePairs(rawValue);
      if (cookies.length === 0) {
        throw new Error('Cookie value must contain at least one `name=value` pair.');
      }
      return { type: 'cookie', cookies };
    }

    case 'body_json': {
      const trimmed = rawValue.trim();
      if (trimmed.startsWith('{')) {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>;
        const fields: Record<string, string> = {};
        for (const [k, v] of Object.entries(parsed)) {
          fields[k] = String(v);
        }
        return { type: 'body_json', fields };
      }
      const fieldName = options.fieldName?.trim() || 'api_key';
      return { type: 'body_json', fields: { [fieldName]: rawValue } };
    }

    case 'oauth2': {
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(rawValue) as Record<string, unknown>;
      } catch {
        throw new Error(
          'OAuth2 auth type requires a JSON value with { accessToken, tokenUrl, clientId, clientSecret, refreshToken?, expiresAt?, scope? }.',
        );
      }
      if (
        typeof parsed.accessToken !== 'string' ||
        typeof parsed.tokenUrl !== 'string' ||
        typeof parsed.clientId !== 'string' ||
        typeof parsed.clientSecret !== 'string'
      ) {
        throw new Error(
          'OAuth2 JSON payload requires string fields: accessToken, tokenUrl, clientId, clientSecret.',
        );
      }
      return {
        type: 'oauth2',
        accessToken: parsed.accessToken,
        tokenUrl: parsed.tokenUrl,
        clientId: parsed.clientId,
        clientSecret: parsed.clientSecret,
        ...(typeof parsed.refreshToken === 'string'
          ? { refreshToken: parsed.refreshToken }
          : {}),
        ...(typeof parsed.expiresAt === 'string'
          ? { expiresAt: parsed.expiresAt }
          : {}),
        ...(typeof parsed.scope === 'string' ? { scope: parsed.scope } : {}),
      };
    }
  }
}

async function readSecretValueArg(ctx: AdminCommandContext): Promise<string> {
  const valueFlag = getStr(ctx.flags, 'value');
  const useStdin = getBool(ctx.flags, 'stdin');

  if (valueFlag && useStdin) {
    throw new Error('Specify either --value <val> OR --stdin, not both.');
  }
  if (!valueFlag && !useStdin) {
    throw new Error('Missing secret value: provide --value <val> or pipe via --stdin.');
  }
  const value = useStdin ? (await ctx.readStdin()).trim() : valueFlag!;
  if (!value) {
    throw new Error('Secret value cannot be empty.');
  }
  return value;
}

export async function handleLogin(ctx: AdminCommandContext): Promise<number> {
  const url = getStr(ctx.flags, 'url') ?? ctx.env.KEYVEIL_SERVER_URL;
  const rawToken = getStr(ctx.flags, 'token') ?? ctx.env.KEYVEIL_OPERATOR_TOKEN;
  const profileName = getStr(ctx.flags, 'profile') ?? 'default';

  if (!url) {
    ctx.stderr('Error: --url <url> is required. Usage: keyveil login --url <url> --token <kvo_...> [--profile default]');
    return 1;
  }
  if (!rawToken) {
    ctx.stderr('Error: --token <kvo_...> is required. Usage: keyveil login --url <url> --token <kvo_...> [--profile default]');
    return 1;
  }

  // Hard Safety Check: refuses kvp_ / kvp_honey_ tokens BEFORE making any network call
  const token = assertOperatorToken(rawToken);

  const client = new KeyveilAdminClient({
    serverUrl: url,
    operatorToken: token,
    fetchImpl: ctx.fetchImpl,
  });

  const status = await client.authStatus();
  if (!status.authenticated || !status.user) {
    ctx.stderr(
      'Error: Authentication failed. Verify your Operator Access Token (kvo_...) is active and not revoked.',
    );
    return 1;
  }

  const { configPath, profile } = await saveProfile(
    profileName,
    {
      serverUrl: client.serverUrl,
      operatorToken: token,
      operatorName: status.user.name,
      operatorEmail: status.user.email,
      operatorRole: status.user.role,
      allowedOrgIds: status.allowedOrgIds ?? null,
    },
    ctx.env,
  );

  const orgScope =
    profile.allowedOrgIds && profile.allowedOrgIds.length > 0
      ? profile.allowedOrgIds.join(', ')
      : 'All Organizations';

  if (ctx.asJson) {
    ctx.stdout(
      JSON.stringify(
        {
          ok: true,
          profile: profileName,
          serverUrl: profile.serverUrl,
          configPath,
          operator: {
            id: status.user.id,
            name: status.user.name,
            email: status.user.email,
            role: status.user.role,
          },
          allowedOrgIds: profile.allowedOrgIds ?? null,
        },
        null,
        2,
      ),
    );
  } else {
    ctx.stdout(`Logged in to Keyveil (${profile.serverUrl})`);
    ctx.stdout(`  Profile:    ${profileName}`);
    ctx.stdout(`  Operator:   ${status.user.name} <${status.user.email}>`);
    ctx.stdout(`  Role:       ${status.user.role}`);
    ctx.stdout(`  Org Scope:  ${orgScope}`);
    ctx.stdout(`  Saved to:   ${configPath} (0600)`);
  }
  return 0;
}

export async function handleLogout(ctx: AdminCommandContext): Promise<number> {
  const profileName = getStr(ctx.flags, 'profile') ?? 'default';
  const result = await removeProfile(profileName, ctx.env);

  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ ok: true, profile: profileName, ...result }, null, 2));
  } else if (result.removed) {
    ctx.stdout(`Removed saved profile "${profileName}" from ${result.configPath}`);
  } else {
    ctx.stdout(`Profile "${profileName}" was not configured.`);
  }
  return 0;
}

export async function handleOrgs(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (!sub || (sub !== 'ls' && sub !== 'create')) {
    ctx.stderr('Usage: keyveil orgs <ls|create> [options]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);

  if (sub === 'ls') {
    const organizations = await client.listOrganizations();
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ organizations }, null, 2));
    } else if (organizations.length === 0) {
      ctx.stdout('No organizations found.');
    } else {
      for (const org of organizations) {
        const count =
          typeof org.projectsCount === 'number'
            ? ` (${org.projectsCount} ${org.projectsCount === 1 ? 'project' : 'projects'})`
            : '';
        ctx.stdout(`${org.id}  ${org.slug.padEnd(20)}  ${org.name}${count}`);
      }
    }
    return 0;
  }

  const name = ctx.positionals[1];
  if (!name) {
    ctx.stderr('Usage: keyveil orgs create <name> [--slug <slug>] [--description <desc>] [--json]');
    return 1;
  }

  const organization = await client.createOrganization({
    name,
    slug: getStr(ctx.flags, 'slug'),
    description: getStr(ctx.flags, 'description'),
  });

  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ organization }, null, 2));
  } else {
    ctx.stdout(`Created organization "${organization.name}" (${organization.slug})`);
    ctx.stdout(`  ID: ${organization.id}`);
  }
  return 0;
}

export async function handleProjects(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (!sub || (sub !== 'ls' && sub !== 'create')) {
    ctx.stderr('Usage: keyveil projects <ls|create> [options]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);
  const orgRef = getStr(ctx.flags, 'org');

  if (sub === 'ls') {
    const organizationId = orgRef
      ? await client.resolveOrganizationId(orgRef)
      : undefined;
    const projects = await client.listProjects(organizationId);
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ projects }, null, 2));
    } else if (projects.length === 0) {
      ctx.stdout('No projects found.');
    } else {
      for (const p of projects) {
        const orgLabel = p.organizationSlug ?? p.organizationName ?? p.organizationId;
        ctx.stdout(
          `${p.id}  ${p.slug.padEnd(20)}  ${p.name}  [org: ${orgLabel} | envs: ${p.environments.join(',')}]`,
        );
      }
    }
    return 0;
  }

  const name = ctx.positionals[1];
  if (!name || !orgRef) {
    ctx.stderr(
      'Usage: keyveil projects create <name> --org <id|slug> [--slug <slug>] [--description <desc>] [--json]',
    );
    return 1;
  }

  const organizationId = await client.resolveOrganizationId(orgRef);
  const project = await client.createProject({
    organizationId,
    name,
    slug: getStr(ctx.flags, 'slug'),
    description: getStr(ctx.flags, 'description'),
  });

  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ project }, null, 2));
  } else {
    ctx.stdout(`Created project "${project.name}" (${project.slug})`);
    ctx.stdout(`  ID:           ${project.id}`);
    ctx.stdout(`  Organization: ${project.organizationId}`);
  }
  return 0;
}

export async function handleSecrets(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (!sub || (sub !== 'ls' && sub !== 'add' && sub !== 'rotate')) {
    ctx.stderr('Usage: keyveil secrets <ls|add|rotate> [options]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);

  if (sub === 'ls') {
    const projectId = getStr(ctx.flags, 'project');
    if (!projectId) {
      ctx.stderr('Error: --project <id> is required. Usage: keyveil secrets ls --project <id> [--env <env>] [--json]');
      return 1;
    }
    const secrets = await client.listSecrets({
      projectId,
      environment: getStr(ctx.flags, 'env'),
      folder: getStr(ctx.flags, 'folder'),
      tag: getStr(ctx.flags, 'tag'),
      q: getStr(ctx.flags, 'q'),
    });
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ secrets }, null, 2));
    } else if (secrets.length === 0) {
      ctx.stdout('No secrets found.');
    } else {
      for (const s of secrets) {
        ctx.stdout(
          `${s.id}  ${s.environment.padEnd(8)}  ${s.alias.padEnd(24)}  ${s.maskedPreview.padEnd(14)}  [${s.provider} | ${s.authType} | ${s.healthStatus} | v${s.currentVersion}]`,
        );
      }
    }
    return 0;
  }

  if (sub === 'add') {
    const projectId = getStr(ctx.flags, 'project');
    const environment = getStr(ctx.flags, 'env');
    const name = getStr(ctx.flags, 'name');
    const provider = getStr(ctx.flags, 'provider') ?? 'custom';
    const authTypeRaw = getStr(ctx.flags, 'auth-type');
    const allowedHosts = parseHosts(getArr(ctx.flags, 'host'));
    const createDefaultRoute = getBool(ctx.flags, 'create-route');

    if (!projectId || !environment || !name || !authTypeRaw || allowedHosts.length === 0) {
      ctx.stderr(
        'Usage: keyveil secrets add --project <id> --env <env> --name <name> --provider <provider> --auth-type <type> --host <host> (--value <val> | --stdin) [--create-route]',
      );
      return 1;
    }

    if (!VALID_AUTH_TYPES.has(authTypeRaw as SecretAuthType)) {
      ctx.stderr(
        `Error: invalid --auth-type "${authTypeRaw}". Valid types: ${Array.from(VALID_AUTH_TYPES).join(', ')}`,
      );
      return 1;
    }
    const authType = authTypeRaw as SecretAuthType;
    const rawValue = await readSecretValueArg(ctx);
    const tpl = getProviderTemplate(provider.toLowerCase());
    const payload = buildSecretPayload({
      authType,
      rawValue,
      provider,
      headerName: getStr(ctx.flags, 'header-name'),
      paramName: getStr(ctx.flags, 'param-name'),
      fieldName: getStr(ctx.flags, 'field-name'),
      username: getStr(ctx.flags, 'username'),
    });

    const upstreamBaseUrl =
      getStr(ctx.flags, 'upstream-url') ??
      (tpl && tpl.id !== 'custom' ? tpl.upstreamBaseUrl : `https://${allowedHosts[0]}`);

    const res = await client.createSecret({
      projectId,
      environment,
      name,
      alias: getStr(ctx.flags, 'alias'),
      provider,
      authType,
      payload,
      allowedHosts,
      createDefaultRoute,
      upstreamBaseUrl,
    });

    if (ctx.asJson) {
      ctx.stdout(JSON.stringify(res, null, 2));
    } else {
      ctx.stdout(`Stored write-only secret "${res.secret.name}"`);
      ctx.stdout(`  ID:       ${res.secret.id}`);
      ctx.stdout(`  Alias:    ${res.secret.alias}`);
      ctx.stdout(`  Preview:  ${res.secret.maskedPreview}`);
      ctx.stdout(`  Hosts:    ${res.secret.allowedHosts.join(', ')}`);
      if (res.route) {
        ctx.stdout(`  Route:    /r/${res.route.slug} -> ${res.route.upstreamBaseUrl}`);
      }
    }
    return 0;
  }

  // secrets rotate <secretId> (--value <val> | --stdin) [--note <note>]
  const secretId = ctx.positionals[1];
  if (!secretId) {
    ctx.stderr(
      'Usage: keyveil secrets rotate <secretId> (--value <val> | --stdin) [--note <note>] [--json]',
    );
    return 1;
  }

  const rawValue = await readSecretValueArg(ctx);
  const explicitAuthType = getStr(ctx.flags, 'auth-type');
  let authType: SecretAuthType;
  let provider: string | undefined;
  let inferredHeaderName = getStr(ctx.flags, 'header-name');
  let inferredParamName = getStr(ctx.flags, 'param-name');
  let inferredFieldName = getStr(ctx.flags, 'field-name');

  if (explicitAuthType) {
    if (!VALID_AUTH_TYPES.has(explicitAuthType as SecretAuthType)) {
      ctx.stderr(
        `Error: invalid --auth-type "${explicitAuthType}". Valid types: ${Array.from(VALID_AUTH_TYPES).join(', ')}`,
      );
      return 1;
    }
    authType = explicitAuthType as SecretAuthType;
  } else {
    const existing = await client.getSecret(secretId);
    authType = existing.secret.authType;
    provider = existing.secret.provider;
    inferredHeaderName ??= existing.secret.allowedLocations?.headers?.[0];
    inferredParamName ??= existing.secret.allowedLocations?.queryParams?.[0];
    inferredFieldName ??= existing.secret.allowedLocations?.bodyFields?.[0];
  }

  const payload = buildSecretPayload({
    authType,
    rawValue,
    provider,
    headerName: inferredHeaderName,
    paramName: inferredParamName,
    fieldName: inferredFieldName,
    username: getStr(ctx.flags, 'username'),
  });

  const rotated = await client.rotateSecret(secretId, {
    payload,
    note: getStr(ctx.flags, 'note'),
  });

  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ secret: rotated }, null, 2));
  } else {
    ctx.stdout(`Rotated secret "${rotated.name}" (${rotated.id}) to version v${rotated.currentVersion}`);
    ctx.stdout(`  Preview: ${rotated.maskedPreview}`);
  }
  return 0;
}

export async function handlePushImportEnv(
  inputFile: string,
  ctx: AdminCommandContext,
): Promise<number> {
  const projectId = getStr(ctx.flags, 'project');
  const environment = getStr(ctx.flags, 'env');
  if (!projectId || !environment) {
    ctx.stderr(
      'Error: --push requires --project <id> and --env <env>. Usage: keyveil import-env <file> --push --project <id> --env <env> [--create-routes] [--out .env.keyveil]',
    );
    return 1;
  }

  const client = await resolveAdminClient(ctx);
  const resolvedInput = path.resolve(inputFile);
  const outPath = path.resolve(
    getStr(ctx.flags, 'out') ?? path.join(path.dirname(resolvedInput), '.env.keyveil'),
  );
  const createDefaultRoutes = getBool(ctx.flags, 'create-routes', 'create-route');
  const dryRun = getBool(ctx.flags, 'dry-run');
  const folder = getStr(ctx.flags, 'folder');

  const rawContent = await readFile(resolvedInput, 'utf8');
  const items = extractImportEnvPushItems(rawContent);
  const proxyUrl = getStr(ctx.flags, 'proxy-url') ?? client.serverUrl;
  const localSanitized = generateKeyveilEnvTemplate(rawContent, proxyUrl);

  if (items.length === 0) {
    ctx.stderr('No importable secrets detected in file.');
    return 1;
  }

  const pushRes = await client.importEnvSecrets({
    projectId,
    environment,
    folder,
    createDefaultRoutes,
    items,
  });

  let written = false;
  if (!dryRun) {
    await writeFile(outPath, localSanitized.sanitizedContent, 'utf8');
    written = true;
  }

  if (ctx.asJson) {
    ctx.stdout(
      JSON.stringify(
        {
          pushed: true,
          serverUrl: client.serverUrl,
          projectId,
          environment,
          importedCount: pushRes.imported.length,
          routesCreatedCount: pushRes.routes.length,
          imported: pushRes.imported,
          routes: pushRes.routes,
          outPath,
          written,
        },
        null,
        2,
      ),
    );
  } else {
    ctx.stdout(`Pushed ${pushRes.imported.length} secrets write-only to ${client.serverUrl}`);
    ctx.stdout(`  Project / Env:   ${projectId} / ${environment}`);
    ctx.stdout(`  Routes created:  ${pushRes.routes.length}`);
    ctx.stdout(`  Sanitized file:  ${outPath}${written ? ' (written, zero raw secrets)' : ' (dry-run)'}`);
    for (const s of pushRes.imported) {
      ctx.stdout(`  - ${s.alias} (${s.maskedPreview}) [${s.provider}]`);
    }
  }
  return 0;
}

export async function handleRoutes(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (sub !== 'ls') {
    ctx.stderr('Usage: keyveil routes ls [--project <id>] [--env <env>] [--json]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);
  const routes = await client.listRoutes({
    projectId: getStr(ctx.flags, 'project'),
    environment: getStr(ctx.flags, 'env'),
  });

  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ routes }, null, 2));
  } else if (routes.length === 0) {
    ctx.stdout('No routes found.');
  } else {
    for (const r of routes) {
      const state = r.enabled ? 'enabled' : 'disabled';
      const hitl = r.requireApproval ? ' | HITL' : '';
      ctx.stdout(
        `${r.id}  /r/${r.slug.padEnd(18)}  -> ${r.upstreamBaseUrl}  [${state}${hitl}]`,
      );
    }
  }
  return 0;
}

export async function handleAgents(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (!sub || (sub !== 'ls' && sub !== 'create')) {
    ctx.stderr('Usage: keyveil agents <ls|create> [options]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);

  if (sub === 'ls') {
    const agents = await client.listAgents(getStr(ctx.flags, 'project'));
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ agents }, null, 2));
    } else if (agents.length === 0) {
      ctx.stdout('No agents found.');
    } else {
      for (const a of agents) {
        const status = a.killSwitch ? 'KILLED' : a.enabled ? 'active' : 'disabled';
        ctx.stdout(
          `${a.id}  ${a.name.padEnd(22)}  [${a.kind} | ${status} | ${a.rateLimitRpm} rpm]`,
        );
      }
    }
    return 0;
  }

  const name = ctx.positionals[1];
  const projectId = getStr(ctx.flags, 'project');
  const kindRaw = getStr(ctx.flags, 'kind') ?? 'ai_agent';

  if (!name || !projectId) {
    ctx.stderr(
      'Usage: keyveil agents create <name> --project <id> [--kind ai_agent|service|ci|human_cli] [--description <desc>] [--rpm <n>] [--json]',
    );
    return 1;
  }
  if (!VALID_AGENT_KINDS.has(kindRaw as AgentKind)) {
    ctx.stderr(
      `Error: invalid --kind "${kindRaw}". Valid kinds: ${Array.from(VALID_AGENT_KINDS).join(', ')}`,
    );
    return 1;
  }

  const agent = await client.createAgent({
    projectId,
    name,
    kind: kindRaw as AgentKind,
    description: getStr(ctx.flags, 'description'),
    rateLimitRpm: parseOptionalPositiveInt(getStr(ctx.flags, 'rpm'), 'rpm'),
  });

  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ agent }, null, 2));
  } else {
    ctx.stdout(`Created agent "${agent.name}" (${agent.kind})`);
    ctx.stdout(`  ID:      ${agent.id}`);
    ctx.stdout(`  Project: ${agent.projectId}`);
  }
  return 0;
}

export async function handleGrants(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (!sub || (sub !== 'ls' && sub !== 'mint' && sub !== 'revoke')) {
    ctx.stderr('Usage: keyveil grants <ls|mint|revoke> [options]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);

  if (sub === 'ls') {
    const grants = await client.listGrants({
      agentId: getStr(ctx.flags, 'agent'),
      routeId: getStr(ctx.flags, 'route'),
      secretId: getStr(ctx.flags, 'secret'),
    });
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ grants }, null, 2));
    } else if (grants.length === 0) {
      ctx.stdout('No grants found.');
    } else {
      for (const g of grants) {
        const state = g.revokedAt ? 'revoked' : g.enabled ? 'active' : 'disabled';
        const uses = g.maxUses !== null ? `${g.useCount}/${g.maxUses}` : `${g.useCount}/inf`;
        ctx.stdout(
          `${g.id}  ${g.tokenPrefix.padEnd(14)}  agent=${g.agentName ?? g.agentId}  secret=${g.secretAlias ?? g.secretId}  [${state} | uses:${uses}]`,
        );
      }
    }
    return 0;
  }

  if (sub === 'mint') {
    const agentId = getStr(ctx.flags, 'agent');
    const secretId = getStr(ctx.flags, 'secret');
    if (!agentId || !secretId) {
      ctx.stderr(
        'Usage: keyveil grants mint --agent <id> --secret <id> [--route <id>] [--max-uses <n>] [--rpm <n>] [--require-approval] [--json]',
      );
      return 1;
    }

    const res = await client.createGrant({
      agentId,
      secretId,
      routeId: getStr(ctx.flags, 'route') ?? null,
      maxUses: parseOptionalPositiveInt(getStr(ctx.flags, 'max-uses'), 'max-uses') ?? null,
      rateLimitRpm: parseOptionalPositiveInt(getStr(ctx.flags, 'rpm'), 'rpm') ?? null,
      expiresAt: getStr(ctx.flags, 'expires-at') ?? null,
      requireApproval: getBool(ctx.flags, 'require-approval'),
    });

    if (ctx.asJson) {
      ctx.stdout(JSON.stringify(res, null, 2));
    } else {
      ctx.stdout(`Minted Agent Grant ${res.grant.id}`);
      ctx.stdout(`  Token (SHOWN ONCE): ${res.token}`);
      if (res.snippets?.reverseProxyUrl) {
        ctx.stdout(`  Reverse Proxy URL:  ${res.snippets.reverseProxyUrl}`);
      }
      if (res.snippets?.explicitGatewayUrl) {
        ctx.stdout(`  Explicit Gateway:   ${res.snippets.explicitGatewayUrl}`);
      }
    }
    return 0;
  }

  const grantId = ctx.positionals[1];
  if (!grantId) {
    ctx.stderr('Usage: keyveil grants revoke <grantId> [--json]');
    return 1;
  }
  const grant = await client.revokeGrant(grantId);
  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ grant }, null, 2));
  } else {
    ctx.stdout(`Revoked grant ${grant.id} (${grant.tokenPrefix}) immediately (0ms).`);
  }
  return 0;
}

export async function handleApprovals(ctx: AdminCommandContext): Promise<number> {
  const sub = ctx.positionals[0];
  if (!sub || (sub !== 'ls' && sub !== 'approve' && sub !== 'deny')) {
    ctx.stderr('Usage: keyveil approvals <ls|approve|deny> [options]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);

  if (sub === 'ls') {
    const status = getStr(ctx.flags, 'status');
    const approvals = await client.listApprovals(status);
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ approvals }, null, 2));
    } else if (approvals.length === 0) {
      ctx.stdout(status ? `No ${status} approvals found.` : 'No approvals found.');
    } else {
      for (const a of approvals) {
        const just = a.justification ? ` — "${a.justification}"` : '';
        ctx.stdout(
          `${a.id}  [${a.status.toUpperCase()}]  ${a.agentName}  ${a.method} ${a.targetUrl}${just}`,
        );
      }
    }
    return 0;
  }

  const approvalId = ctx.positionals[1];
  if (!approvalId) {
    ctx.stderr(`Usage: keyveil approvals ${sub} <id> [${sub === 'approve' ? '--duration <mins> ' : ''}--note <note>] [--json]`);
    return 1;
  }

  if (sub === 'approve') {
    const grantDurationMinutes = parseOptionalPositiveInt(
      getStr(ctx.flags, 'duration'),
      'duration',
    );
    const approval = await client.approveRequest(approvalId, {
      grantDurationMinutes,
      note: getStr(ctx.flags, 'note'),
    });
    if (ctx.asJson) {
      ctx.stdout(JSON.stringify({ approval }, null, 2));
    } else {
      const mode = grantDurationMinutes ? `${grantDurationMinutes}m JIT window` : '1-time';
      ctx.stdout(`Approved request ${approval.id} (${mode}) — ${approval.method} ${approval.targetUrl}`);
    }
    return 0;
  }

  const approval = await client.denyRequest(approvalId, {
    note: getStr(ctx.flags, 'note'),
  });
  if (ctx.asJson) {
    ctx.stdout(JSON.stringify({ approval }, null, 2));
  } else {
    ctx.stdout(`Denied request ${approval.id} — ${approval.method} ${approval.targetUrl}`);
  }
  return 0;
}

export async function handleKillSwitch(ctx: AdminCommandContext): Promise<number> {
  const action = ctx.positionals[0] ?? 'status';
  if (action !== 'status' && action !== 'on' && action !== 'off') {
    ctx.stderr('Usage: keyveil kill-switch <status|on|off> [--profile <name>] [--json]');
    return 1;
  }

  const client = await resolveAdminClient(ctx);
  const state =
    action === 'status'
      ? await client.getSystemState()
      : await client.updateSystemState({ globalKillSwitch: action === 'on' });

  if (ctx.asJson) {
    ctx.stdout(
      JSON.stringify(
        {
          globalKillSwitch: state.globalKillSwitch,
          activeMasterKeyVersion: state.activeMasterKeyVersion,
          version: state.version,
        },
        null,
        2,
      ),
    );
  } else {
    const label = state.globalKillSwitch
      ? 'ACTIVE (ALL proxy traffic blocked)'
      : 'OFF (normal operation)';
    ctx.stdout(`Global Kill Switch: ${label}`);
  }
  return 0;
}
