import { useState } from 'react';
import type { SecretAuthType, SecretPayload } from '@keyveil/shared';
import { Cookie, Plus, Trash2, Wand2 } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useToast } from './Toast';

export interface PayloadDraft {
  token: string;
  username: string;
  password: string;
  headers: Array<{ name: string; value: string }>;
  params: Array<{ name: string; value: string }>;
  cookies: Array<{ name: string; value: string }>;
  bodyFields: Array<{ key: string; value: string }>;
  oauthAccessToken: string;
  oauthRefreshToken: string;
  oauthTokenUrl: string;
  oauthClientId: string;
  oauthClientSecret: string;
  oauthScope: string;
  oauthExpiresAt: string;
}

export function createEmptyPayloadDraft(defaultHeaderName = 'X-API-Key'): PayloadDraft {
  return {
    token: '',
    username: '',
    password: '',
    headers: [{ name: defaultHeaderName, value: '' }],
    params: [{ name: 'api_key', value: '' }],
    cookies: [{ name: 'session', value: '' }],
    bodyFields: [{ key: 'api_key', value: '' }],
    oauthAccessToken: '',
    oauthRefreshToken: '',
    oauthTokenUrl: '',
    oauthClientId: '',
    oauthClientSecret: '',
    oauthScope: '',
    oauthExpiresAt: '',
  };
}

export function buildSecretPayload(
  authType: SecretAuthType,
  draft: PayloadDraft,
): { payload?: SecretPayload; error?: string } {
  switch (authType) {
    case 'bearer': {
      const token = draft.token.trim();
      if (!token) return { error: 'Bearer token value is required.' };
      return { payload: { type: 'bearer', token } };
    }
    case 'basic': {
      if (!draft.username.trim() || !draft.password) {
        return { error: 'Both username and password are required for Basic auth.' };
      }
      return {
        payload: {
          type: 'basic',
          username: draft.username.trim(),
          password: draft.password,
        },
      };
    }
    case 'custom_header': {
      const headers = draft.headers
        .map((h) => ({ name: h.name.trim(), value: h.value }))
        .filter((h) => h.name && h.value);
      if (headers.length === 0) {
        return { error: 'At least one header name and value is required.' };
      }
      return { payload: { type: 'custom_header', headers } };
    }
    case 'query_param': {
      const params = draft.params
        .map((p) => ({ name: p.name.trim(), value: p.value }))
        .filter((p) => p.name && p.value);
      if (params.length === 0) {
        return { error: 'At least one query parameter name and value is required.' };
      }
      return { payload: { type: 'query_param', params } };
    }
    case 'cookie': {
      const cookies = draft.cookies
        .map((c) => ({ name: c.name.trim(), value: c.value }))
        .filter((c) => c.name && c.value);
      if (cookies.length === 0) {
        return { error: 'At least one cookie name and value is required.' };
      }
      return { payload: { type: 'cookie', cookies } };
    }
    case 'body_json': {
      const fields: Record<string, string> = {};
      for (const row of draft.bodyFields) {
        const k = row.key.trim();
        if (k && row.value !== '') {
          fields[k] = row.value;
        }
      }
      if (Object.keys(fields).length === 0) {
        return { error: 'At least one JSON body field key and value is required.' };
      }
      return { payload: { type: 'body_json', fields } };
    }
    case 'oauth2': {
      if (!draft.oauthAccessToken.trim() || !draft.oauthTokenUrl.trim() || !draft.oauthClientId.trim() || !draft.oauthClientSecret.trim()) {
        return {
          error: 'Access Token, Token URL, Client ID, and Client Secret are required for OAuth2.',
        };
      }
      return {
        payload: {
          type: 'oauth2',
          accessToken: draft.oauthAccessToken.trim(),
          refreshToken: draft.oauthRefreshToken.trim() || undefined,
          tokenUrl: draft.oauthTokenUrl.trim(),
          clientId: draft.oauthClientId.trim(),
          clientSecret: draft.oauthClientSecret.trim(),
          scope: draft.oauthScope.trim() || undefined,
          expiresAt: draft.oauthExpiresAt ? new Date(draft.oauthExpiresAt).toISOString() : undefined,
        },
      };
    }
  }
}

interface SecretPayloadEditorProps {
  authType: SecretAuthType;
  draft: PayloadDraft;
  onChange: (next: PayloadDraft) => void;
}

export function SecretPayloadEditor({ authType, draft, onChange }: SecretPayloadEditorProps) {
  const { pushToast } = useToast();
  const [cookiePasteOpen, setCookiePasteOpen] = useState(false);
  const [rawCookieInput, setRawCookieInput] = useState('');
  const [parsingCookies, setParsingCookies] = useState(false);

  const handleParseCookies = async () => {
    if (!rawCookieInput.trim()) return;
    setParsingCookies(true);
    try {
      const parsed = await api.secrets.parseCookies(rawCookieInput);
      if (parsed.length === 0) {
        pushToast('No cookie pairs detected in input', 'warning');
      } else {
        onChange({ ...draft, cookies: parsed });
        setCookiePasteOpen(false);
        setRawCookieInput('');
        pushToast(`Parsed ${parsed.length} cookie pair(s) from DevTools header`, 'success');
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to parse cookie header', 'error');
    } finally {
      setParsingCookies(false);
    }
  };

  if (authType === 'bearer') {
    return (
      <div>
        <label className="kv-label">Bearer Token Value (Write-Only)</label>
        <input
          type="password"
          autoComplete="off"
          className="kv-input font-mono"
          placeholder="sk-proj-••••••••••••••••"
          value={draft.token}
          onChange={(e) => onChange({ ...draft, token: e.target.value })}
        />
        <p className="text-[11px] mt-1" style={{ color: 'var(--kv-text-muted)' }}>
          Injected upstream as <code className="font-mono">Authorization: Bearer &lt;token&gt;</code>.
        </p>
      </div>
    );
  }

  if (authType === 'basic') {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className="kv-label">Username</label>
          <input
            type="text"
            autoComplete="off"
            className="kv-input font-mono"
            placeholder="api_user"
            value={draft.username}
            onChange={(e) => onChange({ ...draft, username: e.target.value })}
          />
        </div>
        <div>
          <label className="kv-label">Password / API Secret</label>
          <input
            type="password"
            autoComplete="off"
            className="kv-input font-mono"
            placeholder="••••••••••••"
            value={draft.password}
            onChange={(e) => onChange({ ...draft, password: e.target.value })}
          />
        </div>
      </div>
    );
  }

  if (authType === 'custom_header') {
    return (
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <label className="kv-label mb-0">Custom Auth Headers</label>
          <button
            type="button"
            onClick={() =>
              onChange({ ...draft, headers: [...draft.headers, { name: '', value: '' }] })
            }
            className="text-xs font-medium inline-flex items-center gap-1"
            style={{ color: 'var(--kv-cyan)' }}
          >
            <Plus className="h-3.5 w-3.5" /> Add Header
          </button>
        </div>
        {draft.headers.map((row, idx) => (
          <div key={idx} className="grid grid-cols-12 gap-2 items-center">
            <input
              type="text"
              className="kv-input font-mono col-span-5"
              placeholder="x-api-key"
              value={row.name}
              onChange={(e) => {
                const next = [...draft.headers];
                next[idx] = { ...row, name: e.target.value };
                onChange({ ...draft, headers: next });
              }}
            />
            <input
              type="password"
              autoComplete="off"
              className="kv-input font-mono col-span-6"
              placeholder="Secret header value"
              value={row.value}
              onChange={(e) => {
                const next = [...draft.headers];
                next[idx] = { ...row, value: e.target.value };
                onChange({ ...draft, headers: next });
              }}
            />
            <button
              type="button"
              disabled={draft.headers.length <= 1}
              onClick={() =>
                onChange({
                  ...draft,
                  headers: draft.headers.filter((_, i) => i !== idx),
                })
              }
              className="col-span-1 p-2 rounded-lg flex items-center justify-center disabled:opacity-30"
              style={{ color: 'var(--kv-crimson)' }}
              aria-label="Remove header"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    );
  }

  if (authType === 'query_param') {
    return (
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <label className="kv-label mb-0">Query Parameters</label>
          <button
            type="button"
            onClick={() =>
              onChange({ ...draft, params: [...draft.params, { name: '', value: '' }] })
            }
            className="text-xs font-medium inline-flex items-center gap-1"
            style={{ color: 'var(--kv-cyan)' }}
          >
            <Plus className="h-3.5 w-3.5" /> Add Param
          </button>
        </div>
        {draft.params.map((row, idx) => (
          <div key={idx} className="grid grid-cols-12 gap-2 items-center">
            <input
              type="text"
              className="kv-input font-mono col-span-5"
              placeholder="api_key"
              value={row.name}
              onChange={(e) => {
                const next = [...draft.params];
                next[idx] = { ...row, name: e.target.value };
                onChange({ ...draft, params: next });
              }}
            />
            <input
              type="password"
              autoComplete="off"
              className="kv-input font-mono col-span-6"
              placeholder="Secret param value"
              value={row.value}
              onChange={(e) => {
                const next = [...draft.params];
                next[idx] = { ...row, value: e.target.value };
                onChange({ ...draft, params: next });
              }}
            />
            <button
              type="button"
              disabled={draft.params.length <= 1}
              onClick={() =>
                onChange({
                  ...draft,
                  params: draft.params.filter((_, i) => i !== idx),
                })
              }
              className="col-span-1 p-2 rounded-lg flex items-center justify-center disabled:opacity-30"
              style={{ color: 'var(--kv-crimson)' }}
              aria-label="Remove parameter"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    );
  }

  if (authType === 'cookie') {
    return (
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <label className="kv-label mb-0">Session Cookies</label>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCookiePasteOpen((v) => !v)}
              className="kv-btn-secondary py-1 px-2.5 text-xs"
            >
              <Cookie className="h-3.5 w-3.5" style={{ color: 'var(--kv-amber)' }} />
              Paste DevTools Cookie Header
            </button>
            <button
              type="button"
              onClick={() =>
                onChange({ ...draft, cookies: [...draft.cookies, { name: '', value: '' }] })
              }
              className="text-xs font-medium inline-flex items-center gap-1"
              style={{ color: 'var(--kv-cyan)' }}
            >
              <Plus className="h-3.5 w-3.5" /> Add Cookie
            </button>
          </div>
        </div>

        {cookiePasteOpen && (
          <div
            className="rounded-xl p-3 space-y-2 border"
            style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-amber-border)' }}
          >
            <div className="text-xs font-medium" style={{ color: 'var(--kv-amber)' }}>
              Paste raw <code className="font-mono">Cookie:</code> header from Chrome/Firefox DevTools Network tab
            </div>
            <textarea
              rows={3}
              className="kv-input font-mono text-xs"
              placeholder="Cookie: __Secure-session=abc123; csrf_token=xyz789; cf_clearance=..."
              value={rawCookieInput}
              onChange={(e) => setRawCookieInput(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                className="kv-btn-secondary py-1 text-xs"
                onClick={() => setCookiePasteOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={parsingCookies || !rawCookieInput.trim()}
                onClick={handleParseCookies}
                className="kv-btn-primary py-1 text-xs"
              >
                <Wand2 className="h-3.5 w-3.5" />
                {parsingCookies ? 'Parsing…' : 'Parse Cookies'}
              </button>
            </div>
          </div>
        )}

        {draft.cookies.map((row, idx) => (
          <div key={idx} className="grid grid-cols-12 gap-2 items-center">
            <input
              type="text"
              className="kv-input font-mono col-span-5"
              placeholder="session_id"
              value={row.name}
              onChange={(e) => {
                const next = [...draft.cookies];
                next[idx] = { ...row, name: e.target.value };
                onChange({ ...draft, cookies: next });
              }}
            />
            <input
              type="password"
              autoComplete="off"
              className="kv-input font-mono col-span-6"
              placeholder="Cookie value"
              value={row.value}
              onChange={(e) => {
                const next = [...draft.cookies];
                next[idx] = { ...row, value: e.target.value };
                onChange({ ...draft, cookies: next });
              }}
            />
            <button
              type="button"
              disabled={draft.cookies.length <= 1}
              onClick={() =>
                onChange({
                  ...draft,
                  cookies: draft.cookies.filter((_, i) => i !== idx),
                })
              }
              className="col-span-1 p-2 rounded-lg flex items-center justify-center disabled:opacity-30"
              style={{ color: 'var(--kv-crimson)' }}
              aria-label="Remove cookie"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    );
  }

  if (authType === 'body_json') {
    return (
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <label className="kv-label mb-0">JSON Body Fields (Merged on Proxy Injection)</label>
          <button
            type="button"
            onClick={() =>
              onChange({ ...draft, bodyFields: [...draft.bodyFields, { key: '', value: '' }] })
            }
            className="text-xs font-medium inline-flex items-center gap-1"
            style={{ color: 'var(--kv-cyan)' }}
          >
            <Plus className="h-3.5 w-3.5" /> Add Field
          </button>
        </div>
        {draft.bodyFields.map((row, idx) => (
          <div key={idx} className="grid grid-cols-12 gap-2 items-center">
            <input
              type="text"
              className="kv-input font-mono col-span-5"
              placeholder="client_secret"
              value={row.key}
              onChange={(e) => {
                const next = [...draft.bodyFields];
                next[idx] = { ...row, key: e.target.value };
                onChange({ ...draft, bodyFields: next });
              }}
            />
            <input
              type="password"
              autoComplete="off"
              className="kv-input font-mono col-span-6"
              placeholder="Field secret value"
              value={row.value}
              onChange={(e) => {
                const next = [...draft.bodyFields];
                next[idx] = { ...row, value: e.target.value };
                onChange({ ...draft, bodyFields: next });
              }}
            />
            <button
              type="button"
              disabled={draft.bodyFields.length <= 1}
              onClick={() =>
                onChange({
                  ...draft,
                  bodyFields: draft.bodyFields.filter((_, i) => i !== idx),
                })
              }
              className="col-span-1 p-2 rounded-lg flex items-center justify-center disabled:opacity-30"
              style={{ color: 'var(--kv-crimson)' }}
              aria-label="Remove JSON field"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    );
  }

  // oauth2
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className="kv-label">OAuth2 Token Endpoint URL</label>
          <input
            type="url"
            className="kv-input font-mono"
            placeholder="https://oauth2.provider.com/token"
            value={draft.oauthTokenUrl}
            onChange={(e) => onChange({ ...draft, oauthTokenUrl: e.target.value })}
          />
        </div>
        <div>
          <label className="kv-label">Scope (Optional)</label>
          <input
            type="text"
            className="kv-input font-mono"
            placeholder="read write offline_access"
            value={draft.oauthScope}
            onChange={(e) => onChange({ ...draft, oauthScope: e.target.value })}
          />
        </div>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className="kv-label">Client ID</label>
          <input
            type="text"
            className="kv-input font-mono"
            placeholder="client_id_..."
            value={draft.oauthClientId}
            onChange={(e) => onChange({ ...draft, oauthClientId: e.target.value })}
          />
        </div>
        <div>
          <label className="kv-label">Client Secret</label>
          <input
            type="password"
            autoComplete="off"
            className="kv-input font-mono"
            placeholder="••••••••••••"
            value={draft.oauthClientSecret}
            onChange={(e) => onChange({ ...draft, oauthClientSecret: e.target.value })}
          />
        </div>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className="kv-label">Access Token</label>
          <input
            type="password"
            autoComplete="off"
            className="kv-input font-mono"
            placeholder="ya29.••••••••"
            value={draft.oauthAccessToken}
            onChange={(e) => onChange({ ...draft, oauthAccessToken: e.target.value })}
          />
        </div>
        <div>
          <label className="kv-label">Refresh Token (Auto-Refresh)</label>
          <input
            type="password"
            autoComplete="off"
            className="kv-input font-mono"
            placeholder="1//••••••••"
            value={draft.oauthRefreshToken}
            onChange={(e) => onChange({ ...draft, oauthRefreshToken: e.target.value })}
          />
        </div>
      </div>
      <div>
        <label className="kv-label">Token Expires At (Optional)</label>
        <input
          type="datetime-local"
          className="kv-input font-mono"
          value={draft.oauthExpiresAt}
          onChange={(e) => onChange({ ...draft, oauthExpiresAt: e.target.value })}
        />
      </div>
    </div>
  );
}
