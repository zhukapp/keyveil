import type { ProviderTemplate } from './types.js';

export const PROVIDER_TEMPLATES: ProviderTemplate[] = [
  {
    id: 'openai',
    name: 'OpenAI',
    category: 'llm',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.openai.com',
    allowedHosts: ['api.openai.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'OPENAI_API_KEY',
    sdkBaseUrlEnvKey: 'OPENAI_BASE_URL',
    keyPrefixes: ['sk-proj-', 'sk-svcacct-', 'sk-'],
    envKeyHints: ['OPENAI_API_KEY', 'OPENAI_KEY'],
    routeSlug: 'openai',
    docsHint: 'Set OPENAI_BASE_URL=<proxy>/r/openai/v1 and OPENAI_API_KEY=<kvp_token>',
  },
  {
    id: 'anthropic',
    name: 'Anthropic',
    category: 'llm',
    authType: 'custom_header',
    upstreamBaseUrl: 'https://api.anthropic.com',
    allowedHosts: ['api.anthropic.com'],
    allowedLocations: { headers: ['x-api-key'], allowBody: false },
    defaultHeaderName: 'x-api-key',
    defaultInjectHeaders: { 'anthropic-version': '2023-06-01' },
    sdkEnvKey: 'ANTHROPIC_API_KEY',
    sdkBaseUrlEnvKey: 'ANTHROPIC_BASE_URL',
    keyPrefixes: ['sk-ant-'],
    envKeyHints: ['ANTHROPIC_API_KEY', 'CLAUDE_API_KEY'],
    routeSlug: 'anthropic',
    docsHint: 'Set ANTHROPIC_BASE_URL=<proxy>/r/anthropic and ANTHROPIC_API_KEY=<kvp_token>',
  },
  {
    id: 'gemini',
    name: 'Google Gemini',
    category: 'llm',
    authType: 'custom_header',
    upstreamBaseUrl: 'https://generativelanguage.googleapis.com',
    allowedHosts: ['generativelanguage.googleapis.com'],
    allowedLocations: { headers: ['x-goog-api-key'], allowBody: false },
    defaultHeaderName: 'x-goog-api-key',
    sdkEnvKey: 'GEMINI_API_KEY',
    sdkBaseUrlEnvKey: 'GOOGLE_GEMINI_BASE_URL',
    keyPrefixes: ['AIza'],
    envKeyHints: ['GEMINI_API_KEY', 'GOOGLE_API_KEY', 'GOOGLE_GENERATIVE_AI_API_KEY'],
    routeSlug: 'gemini',
    docsHint: 'Route requests to <proxy>/r/gemini/v1beta/... with x-keyveil-token or Bearer <kvp_token>',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    category: 'llm',
    authType: 'bearer',
    upstreamBaseUrl: 'https://openrouter.ai',
    allowedHosts: ['openrouter.ai'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'OPENROUTER_API_KEY',
    sdkBaseUrlEnvKey: 'OPENROUTER_BASE_URL',
    keyPrefixes: ['sk-or-'],
    envKeyHints: ['OPENROUTER_API_KEY'],
    routeSlug: 'openrouter',
    docsHint: 'Set baseURL to <proxy>/r/openrouter/api/v1 with OPENAI_API_KEY=<kvp_token>',
  },
  {
    id: 'stripe',
    name: 'Stripe',
    category: 'payments',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.stripe.com',
    allowedHosts: ['api.stripe.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'STRIPE_SECRET_KEY',
    keyPrefixes: ['sk_live_', 'sk_test_', 'rk_live_', 'rk_test_'],
    envKeyHints: ['STRIPE_SECRET_KEY', 'STRIPE_API_KEY'],
    routeSlug: 'stripe',
    docsHint: 'Point Stripe SDK host/proxy or call <proxy>/r/stripe/v1/...; gate DELETE/refunds with HITL approvals',
  },
  {
    id: 'github',
    name: 'GitHub',
    category: 'devtools',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.github.com',
    allowedHosts: ['api.github.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    defaultInjectHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
    sdkEnvKey: 'GITHUB_TOKEN',
    sdkBaseUrlEnvKey: 'GITHUB_API_URL',
    keyPrefixes: ['ghp_', 'github_pat_', 'gho_', 'ghs_'],
    envKeyHints: ['GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_PAT'],
    routeSlug: 'github',
    docsHint: 'Set Octokit baseUrl=<proxy>/r/github and auth=<kvp_token>',
  },
  {
    id: 'resend',
    name: 'Resend',
    category: 'comms',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.resend.com',
    allowedHosts: ['api.resend.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'RESEND_API_KEY',
    sdkBaseUrlEnvKey: 'RESEND_BASE_URL',
    keyPrefixes: ['re_'],
    envKeyHints: ['RESEND_API_KEY'],
    routeSlug: 'resend',
    docsHint: 'Set RESEND_BASE_URL=<proxy>/r/resend and RESEND_API_KEY=<kvp_token>',
  },
  {
    id: 'slack',
    name: 'Slack',
    category: 'comms',
    authType: 'bearer',
    upstreamBaseUrl: 'https://slack.com/api',
    allowedHosts: ['slack.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'SLACK_BOT_TOKEN',
    keyPrefixes: ['xoxb-', 'xoxp-', 'xoxa-'],
    envKeyHints: ['SLACK_BOT_TOKEN', 'SLACK_TOKEN'],
    routeSlug: 'slack',
    docsHint: 'Set Slack WebClient slackApiUrl=<proxy>/r/slack/ and token=<kvp_token>',
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    category: 'cloud',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.cloudflare.com',
    allowedHosts: ['api.cloudflare.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'CLOUDFLARE_API_TOKEN',
    sdkBaseUrlEnvKey: 'CLOUDFLARE_BASE_URL',
    keyPrefixes: [],
    envKeyHints: ['CLOUDFLARE_API_TOKEN', 'CF_API_TOKEN'],
    routeSlug: 'cloudflare',
    docsHint: 'Set Cloudflare SDK baseURL=<proxy>/r/cloudflare/client/v4 and apiToken=<kvp_token>',
  },
  {
    id: 'linear',
    name: 'Linear',
    category: 'devtools',
    authType: 'custom_header',
    upstreamBaseUrl: 'https://api.linear.app',
    allowedHosts: ['api.linear.app'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'LINEAR_API_KEY',
    keyPrefixes: ['lin_api_'],
    envKeyHints: ['LINEAR_API_KEY'],
    routeSlug: 'linear',
    docsHint: 'Call <proxy>/r/linear/graphql with x-keyveil-token: <kvp_token>',
  },
  {
    id: 'supabase',
    name: 'Supabase',
    category: 'database',
    authType: 'custom_header',
    upstreamBaseUrl: 'https://YOUR_PROJECT.supabase.co',
    allowedHosts: ['*.supabase.co'],
    allowedLocations: { headers: ['apikey', 'authorization'], allowBody: false },
    defaultHeaderName: 'apikey',
    sdkEnvKey: 'SUPABASE_SERVICE_ROLE_KEY',
    keyPrefixes: ['sbp_', 'sb_secret_'],
    envKeyHints: ['SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_KEY', 'SUPABASE_SECRET_KEY'],
    routeSlug: 'supabase',
    docsHint: 'Configure your project host and route REST/Auth calls through <proxy>/r/supabase',
  },
  {
    id: 'vercel',
    name: 'Vercel',
    category: 'cloud',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.vercel.com',
    allowedHosts: ['api.vercel.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'VERCEL_TOKEN',
    keyPrefixes: ['vcp_', 'vck_'],
    envKeyHints: ['VERCEL_TOKEN', 'VERCEL_API_TOKEN'],
    routeSlug: 'vercel',
    docsHint: 'Route Vercel API calls through <proxy>/r/vercel with Bearer <kvp_token>',
  },
  {
    id: 'custom',
    name: 'Custom HTTP API',
    category: 'custom',
    authType: 'bearer',
    upstreamBaseUrl: 'https://api.example.com',
    allowedHosts: ['api.example.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    defaultHeaderName: 'Authorization',
    sdkEnvKey: 'API_KEY',
    keyPrefixes: [],
    envKeyHints: [],
    routeSlug: 'custom-api',
    docsHint: 'Bind any REST, GraphQL, or SaaS endpoint with strict host + path allowlists',
  },
];

export function detectProvider(envKey: string, value: string): ProviderTemplate {
  const upper = envKey.toUpperCase();
  const trimmed = value.trim();

  // Prefix check first (highest precision)
  for (const tpl of PROVIDER_TEMPLATES) {
    if (tpl.id === 'custom') continue;
    for (const prefix of tpl.keyPrefixes) {
      if (prefix && trimmed.startsWith(prefix)) {
        // Distinguish sk-ant- and sk-or- before generic sk-
        if (prefix === 'sk-' && (trimmed.startsWith('sk-ant-') || trimmed.startsWith('sk-or-'))) {
          continue;
        }
        return tpl;
      }
    }
  }

  // Env key hint check second
  for (const tpl of PROVIDER_TEMPLATES) {
    if (tpl.id === 'custom') continue;
    for (const hint of tpl.envKeyHints) {
      if (upper === hint || upper.includes(hint)) {
        return tpl;
      }
    }
  }

  // Keyword fallback
  if (upper.includes('OPENAI')) return PROVIDER_TEMPLATES.find((p) => p.id === 'openai')!;
  if (upper.includes('ANTHROPIC') || upper.includes('CLAUDE'))
    return PROVIDER_TEMPLATES.find((p) => p.id === 'anthropic')!;
  if (upper.includes('GEMINI') || upper.includes('GOOGLE_AI'))
    return PROVIDER_TEMPLATES.find((p) => p.id === 'gemini')!;
  if (upper.includes('STRIPE')) return PROVIDER_TEMPLATES.find((p) => p.id === 'stripe')!;
  if (upper.includes('GITHUB') || upper.includes('GH_'))
    return PROVIDER_TEMPLATES.find((p) => p.id === 'github')!;
  if (upper.includes('RESEND')) return PROVIDER_TEMPLATES.find((p) => p.id === 'resend')!;
  if (upper.includes('SLACK')) return PROVIDER_TEMPLATES.find((p) => p.id === 'slack')!;
  if (upper.includes('CLOUDFLARE') || upper.includes('CF_'))
    return PROVIDER_TEMPLATES.find((p) => p.id === 'cloudflare')!;
  if (upper.includes('LINEAR')) return PROVIDER_TEMPLATES.find((p) => p.id === 'linear')!;
  if (upper.includes('SUPABASE')) return PROVIDER_TEMPLATES.find((p) => p.id === 'supabase')!;
  if (upper.includes('VERCEL')) return PROVIDER_TEMPLATES.find((p) => p.id === 'vercel')!;

  return PROVIDER_TEMPLATES.find((p) => p.id === 'custom')!;
}

export function getProviderTemplate(id: string): ProviderTemplate | undefined {
  return PROVIDER_TEMPLATES.find((p) => p.id === id);
}
