import { useState, type FormEvent } from 'react';
import type { AuthStatusResponse } from '@keyveil/shared';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Edit3,
  KeyRound,
  Lock,
  Moon,
  Plus,
  Plug,
  Server,
  ShieldCheck,
  Sun,
  Trash2,
} from 'lucide-react';
import { desktop, type DesktopServerProfile } from '../lib/desktop';
import { formatRelativeTime } from '../lib/format';
import { RoleBadge, StatusPill } from '../components/Badges';
import { KeyveilLogo } from '../components/Logo';
import { ConfirmDialog } from '../components/Modal';
import { useToast } from '../components/Toast';
import type { ThemeMode } from '../lib/theme';

interface DesktopConnectViewProps {
  profiles: DesktopServerProfile[];
  activeProfileId: string | null;
  connectionError?: string | null;
  canReturnToConsole?: boolean;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onReturnToConsole?: () => void;
  onProfilesChanged: () => Promise<void>;
  onConnectProfile: (profile: DesktopServerProfile) => Promise<void>;
}

interface TestResultState {
  ok: boolean;
  message: string;
  authStatus?: AuthStatusResponse;
}

export function DesktopConnectView({
  profiles,
  activeProfileId,
  connectionError,
  canReturnToConsole = false,
  theme,
  onToggleTheme,
  onReturnToConsole,
  onProfilesChanged,
  onConnectProfile,
}: DesktopConnectViewProps) {
  const { pushToast } = useToast();

  const [editingProfile, setEditingProfile] = useState<DesktopServerProfile | null>(null);
  const [name, setName] = useState('');
  const [serverUrl, setServerUrl] = useState('http://localhost:4040');
  const [token, setToken] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestResultState | null>(null);
  const [saving, setSaving] = useState(false);
  const [connectingId, setConnectingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DesktopServerProfile | null>(null);
  const [deleting, setDeleting] = useState(false);

  const resetFormToNew = () => {
    setEditingProfile(null);
    setName('');
    setServerUrl('http://localhost:4040');
    setToken('');
    setFormError(null);
    setTestResult(null);
  };

  const startEditing = (profile: DesktopServerProfile) => {
    setEditingProfile(profile);
    setName(profile.name);
    setServerUrl(profile.serverUrl);
    setToken('');
    setFormError(null);
    setTestResult(null);
  };

  const validateTokenClientHint = (raw: string, required: boolean): string | null => {
    const trimmed = raw.trim();
    if (!trimmed) {
      return required ? 'Operator access token (kvo_...) is required.' : null;
    }
    if (trimmed.startsWith('kvp_') || trimmed.startsWith('kvp_honey_')) {
      return 'Agent proxy tokens (kvp_...) are Data-Plane only and cannot sign into Keyveil Desktop. Generate an Operator Access Token (kvo_...) in Settings → Operator Access Tokens.';
    }
    if (!trimmed.startsWith('kvo_') || trimmed.length < 12) {
      return 'Operator tokens must start with kvo_ and be at least 12 characters.';
    }
    return null;
  };

  const handleTestConnection = async () => {
    setFormError(null);
    setTestResult(null);

    const urlTrimmed = serverUrl.trim();
    if (!urlTrimmed) {
      setFormError('Enter a server URL (e.g. http://localhost:4040).');
      return;
    }

    const tokenErr = validateTokenClientHint(token, !editingProfile);
    if (tokenErr) {
      setFormError(tokenErr);
      return;
    }

    setTesting(true);
    try {
      const res = await desktop.testConnection({
        serverUrl: urlTrimmed,
        token: token.trim() || null,
        profileId: editingProfile?.id ?? null,
      });

      let parsed: AuthStatusResponse | undefined;
      try {
        if (res.bodyText.trim().startsWith('{')) {
          parsed = JSON.parse(res.bodyText) as AuthStatusResponse;
        }
      } catch {
        // Not JSON
      }

      if (res.ok && parsed?.authenticated && parsed.user) {
        setTestResult({
          ok: true,
          message: `Authenticated as ${parsed.user.name}`,
          authStatus: parsed,
        });
      } else if (res.ok && parsed && !parsed.initialized) {
        setTestResult({
          ok: false,
          message:
            'Server reached, but this Keyveil node is not initialized yet. Open it once in a browser to complete first-run setup and mint a kvo_... token.',
        });
      } else if (res.ok && parsed && !parsed.authenticated) {
        setTestResult({
          ok: false,
          message:
            'Server reached, but the operator token was rejected (invalid, expired, or revoked).',
        });
      } else {
        let detail = `Server returned HTTP ${res.status}`;
        if (res.bodyText) {
          try {
            const errObj = JSON.parse(res.bodyText) as Record<string, unknown>;
            detail =
              (typeof errObj.error === 'string' && errObj.error) ||
              (typeof errObj.detail === 'string' && errObj.detail) ||
              (typeof errObj.message === 'string' && errObj.message) ||
              detail;
          } catch {
            detail = res.bodyText.slice(0, 220);
          }
        }
        setTestResult({ ok: false, message: detail });
      }
    } catch (err) {
      const msg =
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : 'Connection test failed.';
      setTestResult({ ok: false, message: msg });
    } finally {
      setTesting(false);
    }
  };

  const handleSaveAndConnect = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (!name.trim()) {
      setFormError('Give this server profile a name (e.g. Local Dev or Production).');
      return;
    }
    if (!serverUrl.trim()) {
      setFormError('Server URL is required.');
      return;
    }
    const tokenErr = validateTokenClientHint(token, !editingProfile);
    if (tokenErr) {
      setFormError(tokenErr);
      return;
    }

    setSaving(true);
    try {
      const saved = await desktop.saveProfile({
        id: editingProfile?.id ?? null,
        name: name.trim(),
        serverUrl: serverUrl.trim(),
        token: token.trim() || null,
      });
      setToken('');
      await onProfilesChanged();
      pushToast(`Saved "${saved.name}" in macOS Keychain`, 'success');
      await onConnectProfile(saved);
    } catch (err) {
      const msg =
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : 'Failed to save server profile.';
      setFormError(msg);
    } finally {
      setSaving(false);
    }
  };

  const handleQuickConnect = async (profile: DesktopServerProfile) => {
    setConnectingId(profile.id);
    try {
      await desktop.setActiveProfile(profile.id);
      await onConnectProfile(profile);
    } catch (err) {
      const msg =
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : 'Failed to connect to server.';
      pushToast(msg, 'error');
    } finally {
      setConnectingId(null);
    }
  };

  const handleDeleteProfile = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await desktop.deleteProfile(deleteTarget.id);
      if (editingProfile?.id === deleteTarget.id) {
        resetFormToNew();
      }
      pushToast(`Removed server profile "${deleteTarget.name}"`, 'success');
      setDeleteTarget(null);
      await onProfilesChanged();
    } catch (err) {
      const msg =
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : 'Failed to delete profile.';
      pushToast(msg, 'error');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="min-h-screen kv-canvas-bg flex flex-col">
      {/* macOS Overlay titlebar drag strip with traffic light clearance */}
      <div
        data-tauri-drag-region
        className="pt-8 pb-3 px-6 flex items-center justify-between gap-3 select-none"
      >
        <div className="flex items-center gap-3">
          {canReturnToConsole && onReturnToConsole && (
            <button
              type="button"
              onClick={onReturnToConsole}
              className="kv-btn-secondary py-1.5 px-2.5 text-xs"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to Console
            </button>
          )}
          <div className="flex items-center gap-2.5">
            <KeyveilLogo size={28} />
            <span className="font-bold tracking-tight text-sm" style={{ color: 'var(--kv-text)' }}>
              KEYVEIL DESKTOP
            </span>
            <span
              className="text-[10px] font-mono uppercase tracking-widest px-2 py-0.5 rounded-full"
              style={{
                backgroundColor: 'var(--kv-emerald-soft)',
                border: '1px solid var(--kv-emerald-border)',
                color: 'var(--kv-emerald)',
              }}
            >
              Keychain Native
            </span>
          </div>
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

      <div className="flex-1 flex items-center justify-center px-5 py-6">
        <div className="w-full max-w-5xl space-y-5 kv-animate-in">
          {connectionError && (
            <div
              className="rounded-xl px-4 py-3 border flex items-start gap-2.5 text-xs"
              style={{
                backgroundColor: 'var(--kv-crimson-soft)',
                borderColor: 'var(--kv-crimson-border)',
                color: 'var(--kv-crimson)',
              }}
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <div className="leading-relaxed">
                <strong className="font-semibold">Connection Attention Required: </strong>
                {connectionError}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            {/* Left Column — Saved Server Profiles */}
            <div
              className="lg:col-span-6 rounded-2xl p-6 flex flex-col justify-between gap-5 relative overflow-hidden"
              style={{
                backgroundColor: 'var(--kv-surface)',
                border: '1px solid var(--kv-border)',
                boxShadow: 'var(--kv-shadow)',
              }}
            >
              <div
                className="pointer-events-none absolute -top-24 -right-24 h-56 w-56 rounded-full blur-3xl opacity-30"
                style={{ background: 'radial-gradient(circle, #10b981 0%, transparent 70%)' }}
              />

              <div className="relative space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div
                      className="text-[10px] font-mono uppercase tracking-[0.14em]"
                      style={{ color: 'var(--kv-cyan)' }}
                    >
                      Saved Keyveil Nodes
                    </div>
                    <h1
                      className="text-xl font-bold tracking-tight mt-0.5"
                      style={{ color: 'var(--kv-text)' }}
                    >
                      Server Connections
                    </h1>
                  </div>
                  {editingProfile && (
                    <button
                      type="button"
                      onClick={resetFormToNew}
                      className="kv-btn-secondary py-1.5 px-2.5 text-xs"
                    >
                      <Plus className="h-3.5 w-3.5" /> Add New
                    </button>
                  )}
                </div>

                {profiles.length === 0 ? (
                  <div
                    className="rounded-xl p-6 border border-dashed text-center space-y-2"
                    style={{
                      backgroundColor: 'var(--kv-inset)',
                      borderColor: 'var(--kv-border-strong)',
                    }}
                  >
                    <Server
                      className="h-7 w-7 mx-auto"
                      style={{ color: 'var(--kv-emerald)' }}
                    />
                    <div className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                      No servers connected yet
                    </div>
                    <p
                      className="text-xs leading-relaxed max-w-xs mx-auto"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      Add your self-hosted Keyveil server URL and an Operator Access Token (
                      <code className="font-mono">kvo_...</code>) on the right to get started.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
                    {profiles.map((prof) => {
                      const isActive = prof.id === activeProfileId;
                      const isEditing = editingProfile?.id === prof.id;
                      const isConnecting = connectingId === prof.id;
                      return (
                        <div
                          key={prof.id}
                          className="rounded-xl p-3.5 border transition-all space-y-2.5"
                          style={{
                            backgroundColor: isEditing
                              ? 'var(--kv-cyan-soft)'
                              : 'var(--kv-inset)',
                            borderColor: isEditing
                              ? 'var(--kv-cyan)'
                              : isActive
                                ? 'var(--kv-emerald-border)'
                                : 'var(--kv-border)',
                          }}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span
                                  className="h-2 w-2 rounded-full shrink-0"
                                  style={{
                                    backgroundColor: isActive
                                      ? 'var(--kv-emerald)'
                                      : 'var(--kv-text-muted)',
                                  }}
                                />
                                <span
                                  className="text-sm font-semibold truncate"
                                  style={{ color: 'var(--kv-text)' }}
                                >
                                  {prof.name}
                                </span>
                                {isActive && <StatusPill label="ACTIVE" tone="emerald" mono />}
                              </div>
                              <div
                                className="font-mono text-xs truncate mt-1"
                                style={{ color: 'var(--kv-cyan)' }}
                              >
                                {prof.serverUrl}
                              </div>
                              <div
                                className="font-mono text-[10px] mt-1"
                                style={{ color: 'var(--kv-text-muted)' }}
                              >
                                Last connected: {formatRelativeTime(prof.lastConnectedAt)}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center justify-between gap-2 pt-1">
                            <button
                              type="button"
                              disabled={isConnecting}
                              onClick={() => void handleQuickConnect(prof)}
                              className="kv-btn-primary py-1.5 px-3 text-xs"
                            >
                              <Plug className="h-3.5 w-3.5" />
                              {isConnecting ? 'Connecting…' : 'Connect'}
                            </button>
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => startEditing(prof)}
                                className="kv-btn-secondary py-1 px-2 text-xs"
                                title="Edit profile"
                              >
                                <Edit3 className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeleteTarget(prof)}
                                className="kv-btn-danger py-1 px-2 text-xs"
                                title="Remove profile"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Keychain Security Callout */}
              <div
                className="rounded-xl p-3.5 border space-y-1.5"
                style={{
                  backgroundColor: 'var(--kv-inset)',
                  borderColor: 'var(--kv-emerald-border)',
                }}
              >
                <div
                  className="flex items-center gap-1.5 text-xs font-semibold"
                  style={{ color: 'var(--kv-emerald)' }}
                >
                  <Lock className="h-3.5 w-3.5 shrink-0" />
                  Zero-JS-Persistence macOS Keychain Bridge
                </div>
                <p
                  className="text-[11px] leading-relaxed"
                  style={{ color: 'var(--kv-text-secondary)' }}
                >
                  Your <code className="font-mono">kvo_...</code> operator token is written
                  exclusively to the OS Keychain and attached in Rust over the local IPC bridge —
                  never stored in <code className="font-mono">localStorage</code> or disk JSON.
                  Agent tokens (<code className="font-mono">kvp_...</code>) are strictly rejected.
                </p>
              </div>
            </div>

            {/* Right Column — Add / Edit Server Form */}
            <div
              className="lg:col-span-6 rounded-2xl p-6 flex flex-col justify-center"
              style={{
                backgroundColor: 'var(--kv-surface)',
                border: '1px solid var(--kv-border-strong)',
                boxShadow: 'var(--kv-shadow)',
              }}
            >
              <div className="mb-5">
                <div
                  className="text-[10px] font-mono uppercase tracking-[0.14em] font-semibold mb-1.5"
                  style={{ color: editingProfile ? 'var(--kv-cyan)' : 'var(--kv-emerald)' }}
                >
                  {editingProfile ? 'Edit Saved Profile' : 'Add Keyveil Server'}
                </div>
                <h2 className="text-lg font-bold tracking-tight" style={{ color: 'var(--kv-text)' }}>
                  {editingProfile ? `Update "${editingProfile.name}"` : 'Connect a Keyveil Node'}
                </h2>
                <p
                  className="text-xs mt-1 leading-relaxed"
                  style={{ color: 'var(--kv-text-secondary)' }}
                >
                  Mint a <code className="font-mono">kvo_...</code> Operator Access Token in your
                  Keyveil server&apos;s{' '}
                  <strong style={{ color: 'var(--kv-text)' }}>Settings &amp; RBAC</strong> page,
                  then test and save below.
                </p>
              </div>

              {formError && (
                <div
                  className="mb-4 rounded-xl px-3.5 py-2.5 text-xs leading-relaxed"
                  style={{
                    backgroundColor: 'var(--kv-crimson-soft)',
                    border: '1px solid var(--kv-crimson-border)',
                    color: 'var(--kv-crimson)',
                  }}
                >
                  {formError}
                </div>
              )}

              {testResult && (
                <div
                  className="mb-4 rounded-xl px-3.5 py-3 border text-xs space-y-1.5"
                  style={{
                    backgroundColor: testResult.ok
                      ? 'var(--kv-emerald-soft)'
                      : 'var(--kv-crimson-soft)',
                    borderColor: testResult.ok
                      ? 'var(--kv-emerald-border)'
                      : 'var(--kv-crimson-border)',
                  }}
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div
                      className="flex items-center gap-1.5 font-semibold"
                      style={{
                        color: testResult.ok ? 'var(--kv-emerald)' : 'var(--kv-crimson)',
                      }}
                    >
                      {testResult.ok ? (
                        <CheckCircle2 className="h-4 w-4 shrink-0" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 shrink-0" />
                      )}
                      <span>{testResult.message}</span>
                    </div>
                    {testResult.authStatus?.user && (
                      <RoleBadge role={testResult.authStatus.user.role} />
                    )}
                  </div>
                  {testResult.authStatus?.user && (
                    <div
                      className="font-mono text-[11px] flex items-center justify-between gap-2 flex-wrap"
                      style={{ color: 'var(--kv-text-secondary)' }}
                    >
                      <span>{testResult.authStatus.user.email}</span>
                      <span>
                        Scope:{' '}
                        {testResult.authStatus.allowedOrgIds &&
                        testResult.authStatus.allowedOrgIds.length > 0
                          ? `${testResult.authStatus.allowedOrgIds.length} org${testResult.authStatus.allowedOrgIds.length === 1 ? '' : 's'}`
                          : 'All Organizations'}
                      </span>
                    </div>
                  )}
                </div>
              )}

              <form onSubmit={handleSaveAndConnect} className="space-y-4">
                <div>
                  <label htmlFor="kv-desktop-name" className="kv-label">
                    Profile Name
                  </label>
                  <input
                    id="kv-desktop-name"
                    type="text"
                    required
                    className="kv-input"
                    placeholder="Local Dev / Production Vault"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>

                <div>
                  <label htmlFor="kv-desktop-url" className="kv-label">
                    Server URL
                  </label>
                  <input
                    id="kv-desktop-url"
                    type="url"
                    required
                    className="kv-input font-mono"
                    placeholder="http://localhost:4040"
                    value={serverUrl}
                    onChange={(e) => setServerUrl(e.target.value)}
                  />
                </div>

                <div>
                  <label htmlFor="kv-desktop-token" className="kv-label">
                    Operator Access Token (<code className="font-mono lowercase">kvo_...</code>)
                  </label>
                  <input
                    id="kv-desktop-token"
                    type="password"
                    autoComplete="off"
                    required={!editingProfile}
                    className="kv-input font-mono"
                    placeholder={
                      editingProfile
                        ? 'Leave blank to keep existing Keychain token'
                        : 'kvo_••••••••••••••••••••••••'
                    }
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                  />
                  <p className="text-[11px] mt-1 flex items-center gap-1" style={{ color: 'var(--kv-text-muted)' }}>
                    <KeyRound className="h-3 w-3 shrink-0" />
                    Stored securely in macOS Keychain; Data-Plane{' '}
                    <code className="font-mono">kvp_</code> tokens are rejected.
                  </p>
                </div>

                <div className="pt-2 flex items-center gap-2.5 flex-wrap">
                  <button
                    type="button"
                    disabled={testing || saving}
                    onClick={() => void handleTestConnection()}
                    className="kv-btn-secondary flex-1 py-2.5 text-xs"
                  >
                    <ShieldCheck className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
                    {testing ? 'Testing…' : 'Test Connection'}
                  </button>
                  <button
                    type="submit"
                    disabled={saving || testing}
                    className="kv-btn-primary flex-1 py-2.5 text-xs"
                  >
                    <span>
                      {saving
                        ? 'Connecting…'
                        : editingProfile
                          ? 'Save & Reconnect'
                          : 'Save & Connect'}
                    </span>
                    <ArrowRight className="h-4 w-4" />
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDeleteProfile}
        busy={deleting}
        danger
        title={`Remove server profile "${deleteTarget?.name ?? ''}"?`}
        description="Deletes this saved connection and removes its operator token from macOS Keychain. The remote Keyveil server is unaffected."
        confirmLabel="Remove Server"
      />
    </div>
  );
}
