import { useState, type FormEvent } from 'react';
import type { UserSummary } from '@keyveil/shared';
import {
  ArrowRight,
  EyeOff,
  Lock,
  Moon,
  ShieldCheck,
  Sparkles,
  Sun,
  Terminal,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { KeyveilLogo } from '../components/Logo';
import type { ThemeMode } from '../lib/theme';

interface AuthGateProps {
  initialized: boolean;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onAuthenticated: (user: UserSummary) => void;
}

export function AuthGate({
  initialized,
  theme,
  onToggleTheme,
  onAuthenticated,
}: AuthGateProps) {
  const [organizationName, setOrganizationName] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!initialized) {
      if (password.length < 10) {
        setError('Master admin password must be at least 10 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setBusy(true);
    try {
      const res = initialized
        ? await api.auth.login({ email: email.trim(), password })
        : await api.auth.setup({
            name: name.trim() || 'Vault Admin',
            email: email.trim(),
            password,
            organizationName: organizationName.trim() || undefined,
          });
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen kv-canvas-bg flex flex-col">
      <div className="px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <KeyveilLogo size={28} />
          <span className="font-bold tracking-tight text-sm" style={{ color: 'var(--kv-text)' }}>
            KEYVEIL
          </span>
          <span
            className="text-[10px] font-mono uppercase tracking-widest px-2 py-0.5 rounded-full"
            style={{
              backgroundColor: 'var(--kv-emerald-soft)',
              border: '1px solid var(--kv-emerald-border)',
              color: 'var(--kv-emerald)',
            }}
          >
            Self-Hosted Vault
          </span>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          className="p-2 rounded-lg border"
          style={{
            backgroundColor: 'var(--kv-surface)',
            borderColor: 'var(--kv-border-strong)',
            color: 'var(--kv-text-secondary)',
          }}
          aria-label="Toggle theme"
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
      </div>

      <div className="flex-1 flex items-center justify-center px-4 py-10">
        <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch kv-animate-in">
          {/* Left Architectural Security Spec Column */}
          <div
            className="lg:col-span-6 rounded-2xl p-7 sm:p-8 flex flex-col justify-between relative overflow-hidden"
            style={{
              backgroundColor: 'var(--kv-surface)',
              border: '1px solid var(--kv-border)',
              boxShadow: 'var(--kv-shadow)',
            }}
          >
            <div
              className="pointer-events-none absolute -top-24 -right-24 h-64 w-64 rounded-full blur-3xl opacity-35"
              style={{ background: 'radial-gradient(circle, #10b981 0%, transparent 70%)' }}
            />

            <div className="relative">
              <div
                className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full text-[11px] font-mono mb-5"
                style={{
                  backgroundColor: 'var(--kv-cyan-soft)',
                  border: '1px solid var(--kv-cyan-border)',
                  color: 'var(--kv-cyan)',
                }}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                ZERO-EXPOSURE CREDENTIAL PROXY
              </div>

              <h1
                className="text-2xl sm:text-3xl font-bold tracking-tight leading-[1.15]"
                style={{ color: 'var(--kv-text)' }}
              >
                Keep real API keys invisible to humans, runtimes, and AI agents.
              </h1>

              <p
                className="text-sm mt-3.5 leading-relaxed"
                style={{ color: 'var(--kv-text-secondary)' }}
              >
                Keyveil encrypts secrets write-only with per-project HKDF-SHA256 + AES-256-GCM
                envelopes, injects credentials on the wire only after policy &amp; SSRF checks pass,
                and scrubs reflected tokens from upstream responses.
              </p>

              <div className="mt-7 grid grid-cols-1 sm:grid-cols-2 gap-3">
                {[
                  {
                    icon: EyeOff,
                    title: 'Strict Write-Only Vault',
                    desc: 'Plaintext is never returned by any UI or API endpoint.',
                  },
                  {
                    icon: Lock,
                    title: 'Authorize Before Decrypt',
                    desc: 'Host, method, path glob, CIDR, rate & HITL checks run first.',
                  },
                  {
                    icon: Terminal,
                    title: 'Drop-In Reverse Proxy',
                    desc: 'Point OpenAI, Anthropic, Stripe & GitHub SDKs to /r/<slug>.',
                  },
                  {
                    icon: Sparkles,
                    title: 'Tamper-Evident Audit',
                    desc: 'SHA-256 hash-chained log + honey token tripwires included.',
                  },
                ].map((feat) => {
                  const Icon = feat.icon;
                  return (
                    <div
                      key={feat.title}
                      className="rounded-xl p-3.5 border"
                      style={{
                        backgroundColor: 'var(--kv-inset)',
                        borderColor: 'var(--kv-border)',
                      }}
                    >
                      <Icon className="h-4 w-4 mb-2" style={{ color: 'var(--kv-emerald)' }} />
                      <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                        {feat.title}
                      </div>
                      <div
                        className="text-[11px] mt-1 leading-relaxed"
                        style={{ color: 'var(--kv-text-muted)' }}
                      >
                        {feat.desc}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div
              className="mt-7 pt-4 border-t flex items-center justify-between text-[11px] font-mono"
              style={{ borderColor: 'var(--kv-border)', color: 'var(--kv-text-muted)' }}
            >
              <span>ENVELOPE: HKDF-SHA256 + AES-256-GCM</span>
              <span style={{ color: 'var(--kv-emerald)' }}>WRITE-ONLY MODE</span>
            </div>
          </div>

          {/* Right Form Card */}
          <div
            className="lg:col-span-6 rounded-2xl p-7 sm:p-8 flex flex-col justify-center"
            style={{
              backgroundColor: 'var(--kv-surface)',
              border: '1px solid var(--kv-border-strong)',
              boxShadow: 'var(--kv-shadow)',
            }}
          >
            <div className="mb-6">
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em] font-semibold mb-2"
                style={{ color: initialized ? 'var(--kv-cyan)' : 'var(--kv-emerald)' }}
              >
                {initialized ? 'Operator Authentication' : 'First-Run Vault Initialization'}
              </div>
              <h2 className="text-xl font-bold tracking-tight" style={{ color: 'var(--kv-text)' }}>
                {initialized ? 'Sign in to Keyveil Console' : 'Create Master Admin Operator'}
              </h2>
              <p className="text-xs mt-1.5 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                {initialized
                  ? 'Authenticate with your operator credentials to manage secrets, proxy policies, and HITL approvals.'
                  : 'Initialize this Keyveil node. This creates the primary admin operator and provisions the default project encryption key.'}
              </p>
            </div>

            {error && (
              <div
                className="mb-4 rounded-xl px-3.5 py-2.5 text-xs leading-relaxed"
                style={{
                  backgroundColor: 'var(--kv-crimson-soft)',
                  border: '1px solid var(--kv-crimson-border)',
                  color: 'var(--kv-crimson)',
                }}
              >
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {!initialized && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="kv-setup-org" className="kv-label">
                      Organization Name (Optional)
                    </label>
                    <input
                      id="kv-setup-org"
                      type="text"
                      autoFocus
                      className="kv-input"
                      placeholder="ZHUK"
                      value={organizationName}
                      onChange={(e) => setOrganizationName(e.target.value)}
                    />
                  </div>
                  <div>
                    <label htmlFor="kv-setup-name" className="kv-label">
                      Operator Name
                    </label>
                    <input
                      id="kv-setup-name"
                      type="text"
                      required
                      className="kv-input"
                      placeholder="Alex Mercer"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                </div>
              )}

              <div>
                <label htmlFor="kv-auth-email" className="kv-label">
                  Email Address
                </label>
                <input
                  id="kv-auth-email"
                  type="email"
                  required
                  autoFocus={initialized}
                  autoComplete="email"
                  className="kv-input"
                  placeholder="admin@company.local"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>

              <div>
                <label htmlFor="kv-auth-password" className="kv-label">
                  Password
                </label>
                <input
                  id="kv-auth-password"
                  type="password"
                  required
                  autoComplete={initialized ? 'current-password' : 'new-password'}
                  className="kv-input font-mono"
                  placeholder={initialized ? '••••••••••••' : 'Minimum 10 characters'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>

              {!initialized && (
                <div>
                  <label htmlFor="kv-auth-confirm" className="kv-label">
                    Confirm Password
                  </label>
                  <input
                    id="kv-auth-confirm"
                    type="password"
                    required
                    autoComplete="new-password"
                    className="kv-input font-mono"
                    placeholder="Repeat password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="kv-btn-primary w-full py-2.5 mt-2 text-sm"
              >
                <span>
                  {busy
                    ? initialized
                      ? 'Verifying Credentials…'
                      : 'Initializing Encrypted Vault…'
                    : initialized
                      ? 'Unlock Console'
                      : 'Initialize Keyveil Vault'}
                </span>
                <ArrowRight className="h-4 w-4" />
              </button>
            </form>

            <div
              className="mt-6 pt-4 border-t text-[11px] flex items-center justify-between gap-2"
              style={{ borderColor: 'var(--kv-border)', color: 'var(--kv-text-muted)' }}
            >
              <span>HttpOnly Session + CSRF Protection</span>
              <span className="font-mono">Data Plane: /r/* &amp; /v1/proxy</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
