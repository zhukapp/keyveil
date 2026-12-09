import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  PROVIDER_TEMPLATES,
  type AllowedLocations,
  type EnvImportCandidate,
  type ProviderTemplate,
  type SecretAuthType,
  type SecretMetadata,
  type SecretVersionSummary,
  type UserRole,
} from '@keyveil/shared';
import {
  AlertTriangle,
  EyeOff,
  FileUp,
  Folder,
  History,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Tag,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api, ApiError, type EnvImportResponse } from '../lib/api';
import { useDismissedNotice } from '../lib/dismissed';
import { formatRelativeTime, formatTimestamp, parseCsvList, slugify } from '../lib/format';
import { AuthTypeBadge, HealthBadge, StatusPill } from '../components/Badges';
import { CopyButton } from '../components/CopyButton';
import { CodeBlock } from '../components/CodeBlock';
import { Drawer } from '../components/Drawer';
import { EmptyState } from '../components/EmptyState';
import { ConfirmDialog, Modal } from '../components/Modal';
import {
  buildSecretPayload,
  createEmptyPayloadDraft,
  SecretPayloadEditor,
  type PayloadDraft,
} from '../components/SecretPayloadEditor';
import { useToast } from '../components/Toast';

interface SecretsViewProps {
  projectId: string;
  environment: string;
  userRole: UserRole;
  onDataChanged: () => void;
  liveTick?: number;
}

const AUTH_TYPES: Array<{ id: SecretAuthType; label: string }> = [
  { id: 'bearer', label: 'Bearer Token' },
  { id: 'basic', label: 'Basic Auth' },
  { id: 'custom_header', label: 'Custom Header' },
  { id: 'query_param', label: 'Query Param' },
  { id: 'cookie', label: 'Session Cookies' },
  { id: 'body_json', label: 'Body JSON' },
  { id: 'oauth2', label: 'OAuth2 Auto-Refresh' },
];

interface EditableEnvCandidate extends EnvImportCandidate {
  selected: boolean;
  rawValue: string;
  hostsText: string;
}

function unquoteEnvValue(rawVal: string): string {
  const trimmed = rawVal.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  const commentMatch = trimmed.match(/^(.*?)\s+#.*$/);
  return (commentMatch ? commentMatch[1] : trimmed).trim();
}

export function SecretsView({
  projectId,
  environment,
  userRole,
  onDataChanged,
  liveTick = 0,
}: SecretsViewProps) {
  const { pushToast } = useToast();
  const [writeOnlyNoticeDismissed, dismissWriteOnlyNotice] = useDismissedNotice(
    'secrets_write_only_notice',
  );
  const canWrite = userRole === 'admin' || userRole === 'secret_writer';
  const canDelete = userRole === 'admin';

  const [providers, setProviders] = useState<ProviderTemplate[]>(PROVIDER_TEMPLATES);
  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [folderFilter, setFolderFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [allEnvs, setAllEnvs] = useState(false);

  // Add Secret Modal
  const [addOpen, setAddOpen] = useState(false);
  const [selectedTpl, setSelectedTpl] = useState<string>('openai');
  const [name, setName] = useState('');
  const [alias, setAlias] = useState('');
  const [folder, setFolder] = useState('/');
  const [authType, setAuthType] = useState<SecretAuthType>('bearer');
  const [payloadDraft, setPayloadDraft] = useState<PayloadDraft>(() =>
    createEmptyPayloadDraft('Authorization'),
  );
  const [allowedHostsText, setAllowedHostsText] = useState('api.openai.com');
  const [allowedHeadersText, setAllowedHeadersText] = useState('authorization');
  const [allowedQueryText, setAllowedQueryText] = useState('');
  const [allowedBodyFieldsText, setAllowedBodyFieldsText] = useState('');
  const [allowBody, setAllowBody] = useState(false);
  const [tagsText, setTagsText] = useState('');
  const [rotationDays, setRotationDays] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [isHoneyToken, setIsHoneyToken] = useState(false);
  const [createDefaultRoute, setCreateDefaultRoute] = useState(true);
  const [upstreamBaseUrl, setUpstreamBaseUrl] = useState('https://api.openai.com');
  const [creating, setCreating] = useState(false);

  // Bulk .env Importer Modal
  const [envOpen, setEnvOpen] = useState(false);
  const [envContent, setEnvContent] = useState('');
  const [envFolder, setEnvFolder] = useState('/');
  const [envCreateRoutes, setEnvCreateRoutes] = useState(true);
  const [envParsing, setEnvParsing] = useState(false);
  const [envImporting, setEnvImporting] = useState(false);
  const [envCandidates, setEnvCandidates] = useState<EditableEnvCandidate[]>([]);
  const [envResult, setEnvResult] = useState<EnvImportResponse | null>(null);

  // Detail Drawer
  const [activeSecretId, setActiveSecretId] = useState<string | null>(null);
  const [detailSecret, setDetailSecret] = useState<SecretMetadata | null>(null);
  const [detailVersions, setDetailVersions] = useState<SecretVersionSummary[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);

  // Rotate & Edit Metadata inside Drawer
  const [rotateOpen, setRotateOpen] = useState(false);
  const [rotateDraft, setRotateDraft] = useState<PayloadDraft>(() => createEmptyPayloadDraft());
  const [rotateNote, setRotateNote] = useState('');
  const [rotateExpiresAt, setRotateExpiresAt] = useState('');
  const [rotating, setRotating] = useState(false);
  const [rollingBackVersion, setRollingBackVersion] = useState<number | null>(null);
  const [editMetaOpen, setEditMetaOpen] = useState(false);
  const [editHosts, setEditHosts] = useState('');
  const [editFolder, setEditFolder] = useState('/');
  const [editTags, setEditTags] = useState('');
  const [editRotDays, setEditRotDays] = useState('');
  const [savingMeta, setSavingMeta] = useState(false);

  // Delete Confirm
  const [deleteTarget, setDeleteTarget] = useState<SecretMetadata | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadSecrets = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!projectId) return;
      if (!opts?.silent) setLoading(true);
      try {
        const list = await api.secrets.list({
          projectId,
          environment: allEnvs ? undefined : environment,
          folder: folderFilter || undefined,
          tag: tagFilter || undefined,
          q: search.trim() || undefined,
        });
        setSecrets(list);
      } catch (err) {
        if (!opts?.silent) {
          pushToast(err instanceof ApiError ? err.message : 'Failed to load secrets', 'error');
        }
      } finally {
        if (!opts?.silent) setLoading(false);
      }
    },
    [projectId, environment, allEnvs, folderFilter, tagFilter, search, pushToast],
  );

  useEffect(() => {
    void loadSecrets();
  }, [loadSecrets]);

  // Silent in-place refresh on live SSE events (preserving open modals/drawers)
  useEffect(() => {
    if (liveTick === 0) return;
    void loadSecrets({ silent: true });
    if (activeSecretId) {
      void api.secrets
        .get(activeSecretId)
        .then((res) => {
          setDetailSecret(res.secret);
          setDetailVersions(res.versions);
        })
        .catch(() => {
          // Ignore transient silent refresh errors
        });
    }
  }, [liveTick, loadSecrets, activeSecretId]);

  useEffect(() => {
    api.providers
      .list()
      .then((list) => {
        if (list.length > 0) setProviders(list);
      })
      .catch(() => {
        // Fallback to PROVIDER_TEMPLATES already initialized
      });
  }, []);

  const folders = useMemo(() => {
    const set = new Set<string>();
    secrets.forEach((s) => {
      if (s.folder) set.add(s.folder);
    });
    return Array.from(set).sort();
  }, [secrets]);

  const allTags = useMemo(() => {
    const set = new Set<string>();
    secrets.forEach((s) => s.tags.forEach((t) => set.add(t)));
    return Array.from(set).sort();
  }, [secrets]);

  const applyTemplate = (tpl: ProviderTemplate) => {
    setSelectedTpl(tpl.id);
    setAuthType(tpl.authType);
    setAllowedHostsText(tpl.allowedHosts.join(', '));
    setAllowedHeadersText((tpl.allowedLocations.headers ?? []).join(', '));
    setAllowedQueryText((tpl.allowedLocations.queryParams ?? []).join(', '));
    setAllowedBodyFieldsText((tpl.allowedLocations.bodyFields ?? []).join(', '));
    setAllowBody(Boolean(tpl.allowedLocations.allowBody));
    setUpstreamBaseUrl(tpl.upstreamBaseUrl);
    if (!name.trim() || providers.some((p) => `${p.name} Key` === name)) {
      setName(tpl.id === 'custom' ? '' : `${tpl.name} Key`);
      setAlias(tpl.id === 'custom' ? '' : tpl.routeSlug);
    }
    setPayloadDraft(createEmptyPayloadDraft(tpl.defaultHeaderName ?? 'X-API-Key'));
  };

  const syncAllowedLocationsForAuthType = (nextType: SecretAuthType, draft: PayloadDraft) => {
    switch (nextType) {
      case 'bearer':
      case 'basic':
      case 'oauth2':
        setAllowedHeadersText('authorization');
        setAllowedQueryText('');
        setAllowedBodyFieldsText('');
        setAllowBody(false);
        break;
      case 'custom_header': {
        const hdrs = draft.headers
          .map((h) => h.name.trim().toLowerCase())
          .filter(Boolean);
        setAllowedHeadersText(hdrs.length > 0 ? hdrs.join(', ') : 'x-api-key');
        setAllowedQueryText('');
        setAllowedBodyFieldsText('');
        setAllowBody(false);
        break;
      }
      case 'cookie':
        setAllowedHeadersText('cookie');
        setAllowedQueryText('');
        setAllowedBodyFieldsText('');
        setAllowBody(false);
        break;
      case 'query_param': {
        const params = draft.params.map((p) => p.name.trim()).filter(Boolean);
        setAllowedHeadersText('');
        setAllowedQueryText(params.length > 0 ? params.join(', ') : 'api_key');
        setAllowedBodyFieldsText('');
        setAllowBody(false);
        break;
      }
      case 'body_json': {
        const fields = draft.bodyFields.map((f) => f.key.trim()).filter(Boolean);
        setAllowedHeadersText('');
        setAllowedQueryText('');
        setAllowedBodyFieldsText(fields.length > 0 ? fields.join(', ') : 'api_key');
        setAllowBody(true);
        break;
      }
    }
  };

  const handleAuthTypeChange = (nextType: SecretAuthType) => {
    setAuthType(nextType);
    syncAllowedLocationsForAuthType(nextType, payloadDraft);
  };

  const handlePayloadDraftChange = (nextDraft: PayloadDraft) => {
    setPayloadDraft(nextDraft);
    if (authType === 'custom_header') {
      const prevNames = payloadDraft.headers.map((h) => h.name.trim().toLowerCase()).filter(Boolean).join(', ');
      const nextNames = nextDraft.headers.map((h) => h.name.trim().toLowerCase()).filter(Boolean).join(', ');
      if (nextNames && (allowedHeadersText.trim() === '' || allowedHeadersText.trim() === prevNames)) {
        setAllowedHeadersText(nextNames);
      }
    } else if (authType === 'query_param') {
      const prevNames = payloadDraft.params.map((p) => p.name.trim()).filter(Boolean).join(', ');
      const nextNames = nextDraft.params.map((p) => p.name.trim()).filter(Boolean).join(', ');
      if (nextNames && (allowedQueryText.trim() === '' || allowedQueryText.trim() === prevNames)) {
        setAllowedQueryText(nextNames);
      }
    } else if (authType === 'body_json') {
      const prevNames = payloadDraft.bodyFields.map((f) => f.key.trim()).filter(Boolean).join(', ');
      const nextNames = nextDraft.bodyFields.map((f) => f.key.trim()).filter(Boolean).join(', ');
      if (nextNames && (allowedBodyFieldsText.trim() === '' || allowedBodyFieldsText.trim() === prevNames)) {
        setAllowedBodyFieldsText(nextNames);
      }
    }
  };

  const openAddModal = () => {
    const openai = providers.find((p) => p.id === 'openai') ?? providers[0];
    setName('');
    setAlias('');
    setFolder('/');
    setTagsText('');
    setRotationDays('90');
    setExpiresAt('');
    setIsHoneyToken(false);
    setCreateDefaultRoute(true);
    if (openai) {
      applyTemplate(openai);
      setName(`${openai.name} API Key`);
      setAlias(openai.routeSlug);
    }
    setAddOpen(true);
  };

  const handleCreateSecret = async (e: FormEvent) => {
    e.preventDefault();
    const built = buildSecretPayload(authType, payloadDraft);
    if (built.error || !built.payload) {
      pushToast(built.error ?? 'Invalid credential payload', 'warning');
      return;
    }
    const hosts = parseCsvList(allowedHostsText);
    if (hosts.length === 0) {
      pushToast('Specify at least one allowed upstream host (e.g., api.openai.com)', 'warning');
      return;
    }

    const allowedLocations: AllowedLocations = {
      headers: parseCsvList(allowedHeadersText).map((h) => h.toLowerCase()),
      queryParams: parseCsvList(allowedQueryText),
      bodyFields: parseCsvList(allowedBodyFieldsText),
      allowBody,
    };

    setCreating(true);
    try {
      const res = await api.secrets.create({
        projectId,
        environment,
        folder: folder.trim() || '/',
        name: name.trim(),
        alias: alias.trim() || slugify(name),
        provider: selectedTpl,
        authType,
        payload: built.payload,
        allowedHosts: hosts,
        allowedLocations,
        tags: parseCsvList(tagsText),
        rotationIntervalDays: rotationDays ? Number(rotationDays) : null,
        expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        isHoneyToken,
        createDefaultRoute,
        upstreamBaseUrl: createDefaultRoute ? upstreamBaseUrl.trim() : undefined,
      });
      setAddOpen(false);
      pushToast(
        res.route
          ? `Secret sealed write-only + route /r/${res.route.slug} created`
          : `Secret "${res.secret.name}" sealed write-only`,
        'success',
      );
      await loadSecrets();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create secret', 'error');
    } finally {
      setCreating(false);
    }
  };

  // Bulk .env Importer handlers
  const openEnvModal = () => {
    setEnvContent('');
    setEnvFolder('/');
    setEnvCreateRoutes(true);
    setEnvCandidates([]);
    setEnvResult(null);
    setEnvOpen(true);
  };

  const handleParseEnv = async () => {
    if (!envContent.trim()) return;
    setEnvParsing(true);
    try {
      const parsed = await api.secrets.parseEnv(envContent);
      // Extract local raw values from envContent matching server .env parsing (comments & escapes)
      const rawMap = new Map<string, string>();
      for (const rawLine of envContent.replace(/\r\n/g, '\n').split('\n')) {
        const trimmed = rawLine.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const clean = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
        const eqIdx = clean.indexOf('=');
        if (eqIdx <= 0) continue;
        const key = clean.slice(0, eqIdx).trim();
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
        const val = unquoteEnvValue(clean.slice(eqIdx + 1));
        rawMap.set(key, val);
      }

      const editable: EditableEnvCandidate[] = parsed.map((c) => ({
        ...c,
        selected: c.isLikelySecret,
        rawValue: c.value ?? rawMap.get(c.envKey) ?? '',
        hostsText: c.allowedHosts.join(', '),
      }));
      setEnvCandidates(editable);
      if (editable.length === 0) {
        pushToast('No environment key=value pairs detected', 'warning');
      } else {
        pushToast(`Detected ${editable.length} variables (${editable.filter((x) => x.selected).length} likely secrets)`, 'info');
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to parse .env content', 'error');
    } finally {
      setEnvParsing(false);
    }
  };

  const handleEnvFileDrop = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setEnvContent(reader.result);
      }
    };
    reader.readAsText(file);
  };

  const handleImportEnv = async () => {
    const selected = envCandidates.filter((c) => c.selected);
    if (selected.length === 0) {
      pushToast('Select at least one secret candidate to import', 'warning');
      return;
    }
    setEnvImporting(true);
    try {
      const result = await api.secrets.importEnv({
        projectId,
        environment,
        folder: envFolder.trim() || '/',
        createDefaultRoutes: envCreateRoutes,
        items: selected.map((c) => ({
          envKey: c.envKey,
          name: c.suggestedName,
          alias: c.suggestedAlias,
          provider: c.detectedProvider,
          authType: c.authType,
          value: c.rawValue,
          allowedHosts: parseCsvList(c.hostsText),
          upstreamBaseUrl: c.upstreamBaseUrl || undefined,
          headerName: c.headerName || undefined,
        })),
      });
      setEnvResult(result);
      pushToast(
        `Imported ${result.imported.length} secret(s) and ${result.routes.length} route(s)`,
        'success',
      );
      await loadSecrets();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Bulk import failed', 'error');
    } finally {
      setEnvImporting(false);
    }
  };

  // Drawer handlers
  const openDetail = async (id: string) => {
    setActiveSecretId(id);
    setRotateOpen(false);
    setEditMetaOpen(false);
    setDetailLoading(true);
    try {
      const res = await api.secrets.get(id);
      setDetailSecret(res.secret);
      setDetailVersions(res.versions);
      const defaultHeader = res.secret.allowedLocations.headers?.[0] || 'X-API-Key';
      const initialRotateDraft = createEmptyPayloadDraft(defaultHeader);
      if (res.secret.allowedLocations.queryParams?.[0]) {
        initialRotateDraft.params = [{ name: res.secret.allowedLocations.queryParams[0], value: '' }];
      }
      if (res.secret.allowedLocations.bodyFields?.[0]) {
        initialRotateDraft.bodyFields = [{ key: res.secret.allowedLocations.bodyFields[0], value: '' }];
      }
      setRotateDraft(initialRotateDraft);
      setRotateNote('');
      setRotateExpiresAt('');
      setEditHosts(res.secret.allowedHosts.join(', '));
      setEditFolder(res.secret.folder || '/');
      setEditTags(res.secret.tags.join(', '));
      setEditRotDays(
        res.secret.rotationIntervalDays != null ? String(res.secret.rotationIntervalDays) : '',
      );
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to load secret detail', 'error');
      setActiveSecretId(null);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleSaveMeta = async (e: FormEvent) => {
    e.preventDefault();
    if (!detailSecret) return;
    const hosts = parseCsvList(editHosts);
    if (hosts.length === 0) {
      pushToast('At least one allowed host is required', 'warning');
      return;
    }
    setSavingMeta(true);
    try {
      await api.secrets.update(detailSecret.id, {
        allowedHosts: hosts,
        folder: editFolder.trim() || '/',
        tags: parseCsvList(editTags),
        rotationIntervalDays: editRotDays ? Number(editRotDays) : null,
      });
      pushToast(`Updated metadata for "${detailSecret.name}"`, 'success');
      setEditMetaOpen(false);
      await openDetail(detailSecret.id);
      await loadSecrets();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to update metadata', 'error');
    } finally {
      setSavingMeta(false);
    }
  };

  const handleRotate = async (e: FormEvent) => {
    e.preventDefault();
    if (!detailSecret) return;
    const built = buildSecretPayload(detailSecret.authType, rotateDraft);
    if (built.error || !built.payload) {
      pushToast(built.error ?? 'Provide the new credential value', 'warning');
      return;
    }
    setRotating(true);
    try {
      await api.secrets.rotate(detailSecret.id, {
        payload: built.payload,
        note: rotateNote.trim() || undefined,
        expiresAt: rotateExpiresAt ? new Date(rotateExpiresAt).toISOString() : undefined,
      });
      pushToast(`Rotated "${detailSecret.name}" to a new encrypted version`, 'success');
      setRotateOpen(false);
      await openDetail(detailSecret.id);
      await loadSecrets();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Rotation failed', 'error');
    } finally {
      setRotating(false);
    }
  };

  const handleRollback = async (version: number) => {
    if (!detailSecret) return;
    setRollingBackVersion(version);
    try {
      await api.secrets.rollback(detailSecret.id, {
        version,
        note: `Rollback to v${version} from operator console`,
      });
      pushToast(`Rolled back "${detailSecret.name}" to version v${version}`, 'success');
      await openDetail(detailSecret.id);
      await loadSecrets();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Rollback failed', 'error');
    } finally {
      setRollingBackVersion(null);
    }
  };

  const handleDeleteSecret = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.secrets.remove(deleteTarget.id);
      pushToast(`Deleted secret "${deleteTarget.name}"`, 'success');
      if (activeSecretId === deleteTarget.id) {
        setActiveSecretId(null);
        setDetailSecret(null);
      }
      setDeleteTarget(null);
      await loadSecrets();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Delete failed', 'error');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-5 kv-animate-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-emerald)' }}
          >
            HKDF-SHA256 · AES-256-GCM Envelope Vault
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Secrets Vault
          </h1>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {canWrite && (
            <>
              <button type="button" onClick={openEnvModal} className="kv-btn-secondary">
                <FileUp className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
                Bulk Import .env
              </button>
              <button type="button" onClick={openAddModal} className="kv-btn-primary">
                <Plus className="h-4 w-4" />
                Add Secret
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => void loadSecrets()}
            disabled={loading}
            className="kv-btn-secondary"
            title="Refresh secrets"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Zero-Exposure Write-Only Notice (dismissible, persisted via cookie + localStorage) */}
      {!writeOnlyNoticeDismissed && (
        <div
          className="rounded-xl px-4 py-3 flex items-start sm:items-center justify-between gap-3 flex-wrap border"
          style={{
            backgroundColor: 'var(--kv-emerald-soft)',
            borderColor: 'var(--kv-emerald-border)',
          }}
        >
          <div className="flex items-start gap-2.5 flex-1 min-w-0">
            <EyeOff className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--kv-emerald)' }} />
            <div className="text-xs leading-relaxed">
              <span className="font-semibold" style={{ color: 'var(--kv-emerald)' }}>
                Zero-Exposure Write-Only Vault Active:
              </span>{' '}
              <span style={{ color: 'var(--kv-text)' }}>
                Stored secrets display irreversible masked fingerprints (e.g.{' '}
                <code className="font-mono">sk-p••••9f2a</code>) only. Plaintext cannot be viewed or
                exported by any human, UI view, or control-plane API.
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span
              className="text-[10px] font-mono uppercase tracking-widest px-2 py-0.5 rounded kv-pill-text"
              style={{
                backgroundColor: 'var(--kv-surface)',
                border: '1px solid var(--kv-emerald-border)',
                color: 'var(--kv-emerald)',
              }}
            >
              ENV: {allEnvs ? 'ALL' : environment.toUpperCase()}
            </span>
            <button
              type="button"
              onClick={dismissWriteOnlyNotice}
              className="p-1 rounded-md transition-colors hover:bg-white/10"
              style={{ color: 'var(--kv-emerald)' }}
              title="Dismiss notice (won't show again)"
              aria-label="Dismiss zero-exposure notice"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="kv-card p-3.5 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[200px]">
          <Search
            className="h-4 w-4 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            style={{ color: 'var(--kv-text-muted)' }}
          />
          <input
            type="text"
            className="kv-input pl-9"
            placeholder="Search secrets by name, alias, provider, or host…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <select
            aria-label="Filter by folder"
            value={folderFilter}
            onChange={(e) => setFolderFilter(e.target.value)}
            className="kv-input w-auto min-w-[130px] text-xs font-mono"
          >
            <option value="">All Folders</option>
            {folders.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by tag"
            value={tagFilter}
            onChange={(e) => setTagFilter(e.target.value)}
            className="kv-input w-auto min-w-[120px] text-xs font-mono"
          >
            <option value="">All Tags</option>
            {allTags.map((t) => (
              <option key={t} value={t}>
                #{t}
              </option>
            ))}
          </select>

          <label
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-2 rounded-lg border select-none cursor-pointer"
            style={{
              backgroundColor: 'var(--kv-inset)',
              borderColor: 'var(--kv-border)',
              color: 'var(--kv-text-secondary)',
            }}
          >
            <input
              type="checkbox"
              checked={allEnvs}
              onChange={(e) => setAllEnvs(e.target.checked)}
              className="accent-emerald-500"
            />
            All envs
          </label>
        </div>
      </div>

      {/* Secrets List */}
      {loading && secrets.length === 0 ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="kv-card h-36 animate-pulse" />
          ))}
        </div>
      ) : secrets.length === 0 ? (
        <EmptyState
          icon={KeyRound}
          title="No secrets sealed in this environment yet"
          description={`Add your first API key for ${allEnvs ? 'this project' : environment} or bulk-import an existing .env file to generate safe {{vault:...}} placeholders.`}
          action={
            canWrite ? (
              <button type="button" onClick={openAddModal} className="kv-btn-primary">
                <Plus className="h-4 w-4" /> Add Secret
              </button>
            ) : undefined
          }
          secondaryAction={
            canWrite ? (
              <button type="button" onClick={openEnvModal} className="kv-btn-secondary">
                <FileUp className="h-4 w-4" /> Bulk Import .env
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="kv-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr
                  className="border-b font-mono text-[10px] uppercase tracking-wider"
                  style={{
                    borderColor: 'var(--kv-border)',
                    backgroundColor: 'var(--kv-canvas-subtle)',
                    color: 'var(--kv-text-muted)',
                  }}
                >
                  <th className="py-3 px-4">Secret &amp; Vault Ref</th>
                  <th className="py-3 px-3">Fingerprint</th>
                  <th className="py-3 px-3">Auth / Provider</th>
                  <th className="py-3 px-3">Destination Binding</th>
                  <th className="py-3 px-3">Health</th>
                  <th className="py-3 px-3 text-right">Version / Used</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
                {secrets.map((secret) => (
                  <tr
                    key={secret.id}
                    onClick={() => void openDetail(secret.id)}
                    className="cursor-pointer transition-colors hover:bg-white/[0.025]"
                  >
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                          {secret.name}
                        </span>
                        {secret.isHoneyToken && (
                          <StatusPill label="HONEY TOKEN" tone="crimson" mono />
                        )}
                        {allEnvs && (
                          <StatusPill label={secret.environment} tone="neutral" mono />
                        )}
                      </div>
                      <div className="mt-1 flex items-center gap-2 flex-wrap">
                        <code
                          className="text-[11px] font-mono px-1.5 py-0.5 rounded"
                          style={{
                            backgroundColor: 'var(--kv-inset)',
                            color: 'var(--kv-cyan)',
                          }}
                        >
                          {`{{vault:${secret.alias}}}`}
                        </code>
                        {secret.folder && secret.folder !== '/' && (
                          <span
                            className="inline-flex items-center gap-1 text-[11px] font-mono"
                            style={{ color: 'var(--kv-text-muted)' }}
                          >
                            <Folder className="h-3 w-3" />
                            {secret.folder}
                          </span>
                        )}
                        {secret.tags.slice(0, 2).map((tag) => (
                          <span
                            key={tag}
                            className="text-[10px] font-mono"
                            style={{ color: 'var(--kv-text-muted)' }}
                          >
                            #{tag}
                          </span>
                        ))}
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <span
                        className="inline-flex items-center gap-1.5 font-mono text-xs px-2 py-1 rounded-md border"
                        style={{
                          backgroundColor: 'var(--kv-inset)',
                          borderColor: 'var(--kv-border-strong)',
                          color: 'var(--kv-text)',
                        }}
                      >
                        <Lock className="h-3 w-3" style={{ color: 'var(--kv-emerald)' }} />
                        {secret.maskedPreview}
                      </span>
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <AuthTypeBadge authType={secret.authType} />
                        <span
                          className="text-[11px] font-mono capitalize"
                          style={{ color: 'var(--kv-text-secondary)' }}
                        >
                          {secret.provider}
                        </span>
                      </div>
                    </td>

                    <td className="py-3 px-3 max-w-[240px]">
                      <div className="flex items-center gap-1 flex-wrap">
                        {secret.allowedHosts.slice(0, 2).map((h) => (
                          <span
                            key={h}
                            className="font-mono text-[11px] px-1.5 py-0.5 rounded"
                            style={{
                              backgroundColor: 'var(--kv-surface-raised)',
                              color: 'var(--kv-text-secondary)',
                            }}
                          >
                            {h}
                          </span>
                        ))}
                        {secret.allowedHosts.length > 2 && (
                          <span className="text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                            +{secret.allowedHosts.length - 2}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <HealthBadge status={secret.healthStatus} />
                    </td>

                    <td className="py-3 px-3 text-right font-mono kv-tabular">
                      <div style={{ color: 'var(--kv-text)' }}>v{secret.currentVersion}</div>
                      <div className="text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                        {formatRelativeTime(secret.lastUsedAt)}
                      </div>
                    </td>

                    <td
                      className="py-3 px-4 text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex items-center gap-1.5">
                        <CopyButton
                          text={`{{vault:${secret.alias}}}`}
                          toastMessage="Copied vault placeholder reference"
                        />
                        {canDelete && (
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(secret)}
                            className="p-1.5 rounded-md border transition-colors"
                            style={{
                              backgroundColor: 'var(--kv-crimson-soft)',
                              borderColor: 'var(--kv-crimson-border)',
                              color: 'var(--kv-crimson)',
                            }}
                            title="Delete secret"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Secret Modal */}
      <Modal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Seal New Secret (Write-Only)"
        subtitle={`Project environment: ${environment.toUpperCase()} — Encrypted immediately with HKDF-SHA256 + AES-256-GCM.`}
        maxWidthClass="max-w-3xl"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setAddOpen(false)}
              disabled={creating}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-add-secret-form"
              className="kv-btn-primary"
              disabled={creating}
            >
              <Lock className="h-4 w-4" />
              {creating ? 'Sealing Secret…' : 'Seal Secret in Vault'}
            </button>
          </>
        }
      >
        <form id="kv-add-secret-form" onSubmit={handleCreateSecret} className="space-y-5">
          {/* Provider Templates Grid */}
          <div>
            <label className="kv-label">1. Select Provider Template</label>
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
              {providers.map((tpl) => {
                const active = selectedTpl === tpl.id;
                return (
                  <button
                    key={tpl.id}
                    type="button"
                    onClick={() => applyTemplate(tpl)}
                    className="p-2.5 rounded-xl border text-left transition-all"
                    style={{
                      backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                      borderColor: active ? 'var(--kv-emerald)' : 'var(--kv-border)',
                    }}
                  >
                    <div
                      className="text-xs font-semibold truncate"
                      style={{ color: active ? 'var(--kv-emerald)' : 'var(--kv-text)' }}
                    >
                      {tpl.name}
                    </div>
                    <div
                      className="text-[10px] font-mono uppercase mt-0.5 truncate"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      {tpl.category} · {tpl.authType.replace('_', ' ')}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Identity & Location */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="kv-label">Secret Name</label>
              <input
                type="text"
                required
                className="kv-input"
                placeholder="OpenAI Production Key"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  if (!alias) setAlias(slugify(e.target.value));
                }}
              />
            </div>
            <div>
              <label className="kv-label">
                Vault Alias (<code className="font-mono lowercase">{'{{vault:...}}'}</code>)
              </label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="openai"
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Folder Path</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="/ai/providers"
                value={folder}
                onChange={(e) => setFolder(e.target.value)}
              />
            </div>
          </div>

          {/* Auth Type Selector */}
          <div>
            <label className="kv-label">2. Credential Auth Type (All 7 Supported)</label>
            <div className="flex flex-wrap gap-1.5">
              {AUTH_TYPES.map((t) => {
                const active = authType === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => handleAuthTypeChange(t.id)}
                    className="px-2.5 py-1.5 rounded-lg text-xs font-mono transition-all border"
                    style={{
                      backgroundColor: active ? 'var(--kv-cyan-soft)' : 'var(--kv-inset)',
                      borderColor: active ? 'var(--kv-cyan)' : 'var(--kv-border)',
                      color: active ? 'var(--kv-cyan)' : 'var(--kv-text-secondary)',
                    }}
                  >
                    {t.label}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Secret Payload Editor */}
          <div
            className="rounded-xl p-4 border"
            style={{ backgroundColor: 'var(--kv-canvas-subtle)', borderColor: 'var(--kv-border)' }}
          >
            <SecretPayloadEditor
              authType={authType}
              draft={payloadDraft}
              onChange={handlePayloadDraftChange}
            />
          </div>

          {/* Destination Binding & Header Pinning */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Allowed Upstream Hosts (Mandatory)</label>
              <input
                type="text"
                required
                className="kv-input font-mono"
                placeholder="api.openai.com, *.supabase.co"
                value={allowedHostsText}
                onChange={(e) => setAllowedHostsText(e.target.value)}
              />
              <p className="text-[11px] mt-1" style={{ color: 'var(--kv-text-muted)' }}>
                Comma-separated host allowlist. Prevents credential exfiltration to rogue domains.
              </p>
            </div>
            <div>
              <label className="kv-label">Allowed Locations: Pinned Headers</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="authorization, x-api-key"
                value={allowedHeadersText}
                onChange={(e) => setAllowedHeadersText(e.target.value)}
              />
              <p className="text-[11px] mt-1" style={{ color: 'var(--kv-text-muted)' }}>
                Blocks <code className="font-mono">{'{{vault:...}}'}</code> injection outside permitted headers.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="kv-label">Allowed Query Params</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="key, api_key"
                value={allowedQueryText}
                onChange={(e) => setAllowedQueryText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Allowed Body Fields</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="client_secret"
                value={allowedBodyFieldsText}
                onChange={(e) => setAllowedBodyFieldsText(e.target.value)}
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowBody}
                  onChange={(e) => setAllowBody(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span style={{ color: 'var(--kv-text-secondary)' }}>
                  Allow secret injection in request body
                </span>
              </label>
            </div>
          </div>

          {/* Tags, Rotation, Expiry */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="kv-label">Tags (Comma-separated)</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="llm, tier-1, prod"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Rotation Interval (Days)</label>
              <input
                type="number"
                min={1}
                className="kv-input font-mono"
                placeholder="90"
                value={rotationDays}
                onChange={(e) => setRotationDays(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Expires At (Optional)</label>
              <input
                type="datetime-local"
                className="kv-input font-mono"
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
            </div>
          </div>

          {/* Toggles: Default Route & Honey Token */}
          <div
            className="rounded-xl p-3.5 border space-y-3"
            style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={createDefaultRoute}
                  onChange={(e) => setCreateDefaultRoute(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span style={{ color: 'var(--kv-text)' }}>
                  Create default Reverse Proxy Route (<code className="font-mono">/r/{alias || slugify(name) || 'slug'}</code>)
                </span>
              </label>
              <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={isHoneyToken}
                  onChange={(e) => setIsHoneyToken(e.target.checked)}
                  className="accent-red-500"
                />
                <span className="inline-flex items-center gap-1" style={{ color: 'var(--kv-crimson)' }}>
                  <Sparkles className="h-3.5 w-3.5" />
                  Mark as Honey Token (Alert on any use)
                </span>
              </label>
            </div>

            {createDefaultRoute && (
              <div>
                <label className="kv-label">Upstream Base URL for Default Route</label>
                <input
                  type="url"
                  required
                  className="kv-input font-mono"
                  placeholder="https://api.openai.com"
                  value={upstreamBaseUrl}
                  onChange={(e) => setUpstreamBaseUrl(e.target.value)}
                />
              </div>
            )}
          </div>
        </form>
      </Modal>

      {/* Bulk .env Importer Modal */}
      <Modal
        open={envOpen}
        onClose={() => setEnvOpen(false)}
        title="Bulk .env Vault Importer"
        subtitle="Paste or drop a .env file to auto-detect providers, seal real keys write-only, and export a sanitized .env.keyveil."
        maxWidthClass="max-w-4xl"
        footer={
          envResult ? (
            <button type="button" className="kv-btn-primary" onClick={() => setEnvOpen(false)}>
              Done
            </button>
          ) : envCandidates.length > 0 ? (
            <>
              <button
                type="button"
                className="kv-btn-secondary"
                onClick={() => setEnvCandidates([])}
                disabled={envImporting}
              >
                Back to Paste
              </button>
              <button
                type="button"
                className="kv-btn-primary"
                onClick={handleImportEnv}
                disabled={envImporting}
              >
                <Lock className="h-4 w-4" />
                {envImporting
                  ? 'Sealing Secrets…'
                  : `Import ${envCandidates.filter((c) => c.selected).length} Selected Secret(s)`}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className="kv-btn-secondary"
                onClick={() => setEnvOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="kv-btn-primary"
                disabled={envParsing || !envContent.trim()}
                onClick={handleParseEnv}
              >
                {envParsing ? 'Classifying…' : 'Parse & Detect Providers'}
              </button>
            </>
          )
        }
      >
        {envResult ? (
          <div className="space-y-4">
            <div
              className="rounded-xl p-4 border"
              style={{
                backgroundColor: 'var(--kv-emerald-soft)',
                borderColor: 'var(--kv-emerald-border)',
              }}
            >
              <div className="text-sm font-semibold" style={{ color: 'var(--kv-emerald)' }}>
                Sealed {envResult.imported.length} secret(s) &amp; created {envResult.routes.length}{' '}
                reverse proxy route(s)!
              </div>
              <p className="text-xs mt-1" style={{ color: 'var(--kv-text-secondary)' }}>
                Replace your local <code className="font-mono">.env</code> with the sanitized file
                below. Raw keys are now sealed inside Keyveil and removed from disk.
              </p>
            </div>
            <CodeBlock
              code={envResult.sanitizedEnv}
              label=".env.keyveil (Sanitized — Zero Raw Keys)"
              downloadFilename=".env.keyveil"
              maxHeightClass="max-h-96"
            />
          </div>
        ) : envCandidates.length > 0 ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div>
                  <label className="kv-label mb-1">Target Folder</label>
                  <input
                    type="text"
                    className="kv-input font-mono w-40 py-1.5 text-xs"
                    value={envFolder}
                    onChange={(e) => setEnvFolder(e.target.value)}
                  />
                </div>
                <label className="inline-flex items-center gap-2 text-xs mt-4 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={envCreateRoutes}
                    onChange={(e) => setEnvCreateRoutes(e.target.checked)}
                    className="accent-emerald-500"
                  />
                  <span>Create default Reverse Proxy routes</span>
                </label>
              </div>
              <span className="text-xs font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                {envCandidates.filter((c) => c.selected).length} / {envCandidates.length} selected
              </span>
            </div>

            <div className="overflow-x-auto rounded-xl border" style={{ borderColor: 'var(--kv-border)' }}>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr
                    className="border-b font-mono text-[10px] uppercase tracking-wider"
                    style={{
                      borderColor: 'var(--kv-border)',
                      backgroundColor: 'var(--kv-canvas-subtle)',
                      color: 'var(--kv-text-muted)',
                    }}
                  >
                    <th className="py-2 px-3 w-8">Use</th>
                    <th className="py-2 px-2">Env Key / Preview</th>
                    <th className="py-2 px-2">Secret Name</th>
                    <th className="py-2 px-2">Provider</th>
                    <th className="py-2 px-2">Allowed Hosts</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
                  {envCandidates.map((cand, idx) => (
                    <tr key={`${cand.envKey}-${idx}`}>
                      <td className="py-2 px-3">
                        <input
                          type="checkbox"
                          checked={cand.selected}
                          onChange={(e) => {
                            const next = [...envCandidates];
                            next[idx] = { ...cand, selected: e.target.checked };
                            setEnvCandidates(next);
                          }}
                          className="accent-emerald-500"
                        />
                      </td>
                      <td className="py-2 px-2 font-mono">
                        <div className="font-semibold" style={{ color: 'var(--kv-text)' }}>
                          {cand.envKey}
                        </div>
                        <div className="text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                          {cand.maskedPreview}
                        </div>
                      </td>
                      <td className="py-2 px-2">
                        <input
                          type="text"
                          className="kv-input py-1 text-xs"
                          value={cand.suggestedName}
                          onChange={(e) => {
                            const next = [...envCandidates];
                            next[idx] = { ...cand, suggestedName: e.target.value };
                            setEnvCandidates(next);
                          }}
                        />
                      </td>
                      <td className="py-2 px-2">
                        <select
                          className="kv-input py-1 text-xs font-mono"
                          value={cand.detectedProvider}
                          onChange={(e) => {
                            const tpl = providers.find((p) => p.id === e.target.value);
                            const next = [...envCandidates];
                            next[idx] = {
                              ...cand,
                              detectedProvider: e.target.value,
                              authType: tpl?.authType ?? cand.authType,
                              hostsText: tpl ? tpl.allowedHosts.join(', ') : cand.hostsText,
                              upstreamBaseUrl: tpl?.upstreamBaseUrl ?? cand.upstreamBaseUrl,
                              headerName: tpl?.defaultHeaderName ?? cand.headerName,
                            };
                            setEnvCandidates(next);
                          }}
                        >
                          {providers.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="py-2 px-2">
                        <input
                          type="text"
                          className="kv-input py-1 text-xs font-mono"
                          value={cand.hostsText}
                          onChange={(e) => {
                            const next = [...envCandidates];
                            next[idx] = { ...cand, hostsText: e.target.value };
                            setEnvCandidates(next);
                          }}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <label
              className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-5 cursor-pointer transition-colors"
              style={{
                borderColor: 'var(--kv-border-strong)',
                backgroundColor: 'var(--kv-inset)',
              }}
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                handleEnvFileDrop(e.dataTransfer.files[0]);
              }}
            >
              <Upload className="h-5 w-5 mb-1.5" style={{ color: 'var(--kv-cyan)' }} />
              <span className="text-xs font-medium" style={{ color: 'var(--kv-text)' }}>
                Drop a <code className="font-mono">.env</code> file here or click to browse
              </span>
              <span className="text-[11px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Parsed securely; raw values are never displayed back after sealing
              </span>
              <input
                type="file"
                accept=".env,text/plain,*"
                className="hidden"
                onChange={(e) => handleEnvFileDrop(e.target.files?.[0])}
              />
            </label>

            <div>
              <label className="kv-label">
                Or Paste <code className="font-mono lowercase">.env</code> Contents Directly
              </label>
              <textarea
                rows={9}
                className="kv-input font-mono text-xs"
                placeholder={`OPENAI_API_KEY=sk-proj-...\nANTHROPIC_API_KEY=sk-ant-...\nSTRIPE_SECRET_KEY=sk_live_...\nGITHUB_TOKEN=ghp_...`}
                value={envContent}
                onChange={(e) => setEnvContent(e.target.value)}
              />
            </div>
          </div>
        )}
      </Modal>

      {/* Secret Detail Drawer */}
      <Drawer
        open={Boolean(activeSecretId)}
        onClose={() => {
          setActiveSecretId(null);
          setDetailSecret(null);
          setRotateOpen(false);
        }}
        title={detailSecret?.name ?? 'Loading Secret…'}
        subtitle={detailSecret ? `{{vault:${detailSecret.alias}}} · ${detailSecret.environment}` : undefined}
        headerExtra={detailSecret ? <HealthBadge status={detailSecret.healthStatus} /> : undefined}
        widthClass="max-w-2xl"
      >
        {detailLoading || !detailSecret ? (
          <div className="space-y-3">
            <div className="h-24 rounded-xl animate-pulse" style={{ backgroundColor: 'var(--kv-inset)' }} />
            <div className="h-44 rounded-xl animate-pulse" style={{ backgroundColor: 'var(--kv-inset)' }} />
          </div>
        ) : (
          <div className="space-y-5">
            {/* Masked Fingerprint & Vault Reference */}
            <div
              className="rounded-xl p-4 border space-y-3"
              style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <Lock className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
                  <span className="font-mono text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                    {detailSecret.maskedPreview}
                  </span>
                  <AuthTypeBadge authType={detailSecret.authType} />
                  {detailSecret.isHoneyToken && (
                    <StatusPill label="HONEY TOKEN" tone="crimson" mono />
                  )}
                </div>
                <CopyButton
                  text={`{{vault:${detailSecret.alias}}}`}
                  label="Copy Vault Ref"
                  toastMessage="Copied {{vault:...}} reference"
                />
              </div>

              {detailSecret.lastError && (
                <div
                  className="rounded-lg px-3 py-2 text-xs flex items-start gap-2"
                  style={{
                    backgroundColor: 'var(--kv-crimson-soft)',
                    border: '1px solid var(--kv-crimson-border)',
                    color: 'var(--kv-crimson)',
                  }}
                >
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold">Last Upstream Auth Error</div>
                    <div className="font-mono mt-0.5">{detailSecret.lastError}</div>
                  </div>
                </div>
              )}

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-1 text-xs">
                <div>
                  <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                    Provider
                  </div>
                  <div className="font-mono mt-0.5 capitalize" style={{ color: 'var(--kv-text)' }}>
                    {detailSecret.provider}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                    Active Version
                  </div>
                  <div className="font-mono mt-0.5" style={{ color: 'var(--kv-emerald)' }}>
                    v{detailSecret.currentVersion}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                    Last Used
                  </div>
                  <div className="font-mono mt-0.5" style={{ color: 'var(--kv-text)' }}>
                    {formatRelativeTime(detailSecret.lastUsedAt)}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                    Folder
                  </div>
                  <div className="font-mono mt-0.5" style={{ color: 'var(--kv-text)' }}>
                    {detailSecret.folder}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                    Rotation Policy
                  </div>
                  <div className="font-mono mt-0.5" style={{ color: 'var(--kv-text)' }}>
                    {detailSecret.rotationIntervalDays ? `Every ${detailSecret.rotationIntervalDays}d` : 'Manual'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                    Expires At
                  </div>
                  <div className="font-mono mt-0.5" style={{ color: 'var(--kv-text)' }}>
                    {detailSecret.expiresAt ? formatTimestamp(detailSecret.expiresAt) : 'Never'}
                  </div>
                </div>
              </div>
            </div>

            {/* Allowed Hosts & Locations */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div
                className="rounded-xl p-3.5 border"
                style={{ backgroundColor: 'var(--kv-canvas-subtle)', borderColor: 'var(--kv-border)' }}
              >
                <div className="text-[10px] font-mono uppercase tracking-wider mb-2" style={{ color: 'var(--kv-text-muted)' }}>
                  Allowed Hosts ({detailSecret.allowedHosts.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {detailSecret.allowedHosts.map((host) => (
                    <StatusPill key={host} label={host} tone="emerald" mono />
                  ))}
                </div>
              </div>
              <div
                className="rounded-xl p-3.5 border"
                style={{ backgroundColor: 'var(--kv-canvas-subtle)', borderColor: 'var(--kv-border)' }}
              >
                <div className="text-[10px] font-mono uppercase tracking-wider mb-2" style={{ color: 'var(--kv-text-muted)' }}>
                  Allowed Locations Pinning
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(detailSecret.allowedLocations.headers ?? []).map((h) => (
                    <StatusPill key={`h-${h}`} label={`hdr:${h}`} tone="cyan" mono />
                  ))}
                  {(detailSecret.allowedLocations.queryParams ?? []).map((q) => (
                    <StatusPill key={`q-${q}`} label={`qry:${q}`} tone="amber" mono />
                  ))}
                  {(detailSecret.allowedLocations.bodyFields ?? []).map((b) => (
                    <StatusPill key={`b-${b}`} label={`body:${b}`} tone="amber" mono />
                  ))}
                  {detailSecret.allowedLocations.allowBody && (
                    <StatusPill label="allowBody:true" tone="amber" mono />
                  )}
                  {!(detailSecret.allowedLocations.headers?.length ||
                    detailSecret.allowedLocations.queryParams?.length ||
                    detailSecret.allowedLocations.bodyFields?.length ||
                    detailSecret.allowedLocations.allowBody) && (
                    <span className="text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                      Default header policy
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Tags */}
            {detailSecret.tags.length > 0 && (
              <div className="flex items-center gap-1.5 flex-wrap">
                <Tag className="h-3.5 w-3.5" style={{ color: 'var(--kv-text-muted)' }} />
                {detailSecret.tags.map((t) => (
                  <StatusPill key={t} label={`#${t}`} tone="neutral" mono />
                ))}
              </div>
            )}

            {/* Edit Metadata & Destination Binding */}
            {canWrite && (
              <div
                className="rounded-xl border overflow-hidden"
                style={{ borderColor: editMetaOpen ? 'var(--kv-cyan-border)' : 'var(--kv-border)' }}
              >
                <div
                  className="px-4 py-3 flex items-center justify-between"
                  style={{ backgroundColor: 'var(--kv-canvas-subtle)' }}
                >
                  <div>
                    <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                      Metadata &amp; Destination Binding
                    </div>
                    <div className="text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                      Update allowed hosts, folder, tags, or rotation interval without rotating the key.
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setEditMetaOpen((v) => !v)}
                    className="kv-btn-secondary py-1 text-xs"
                  >
                    {editMetaOpen ? 'Close' : 'Edit Metadata'}
                  </button>
                </div>

                {editMetaOpen && (
                  <form
                    onSubmit={handleSaveMeta}
                    className="p-4 space-y-3 border-t"
                    style={{ borderColor: 'var(--kv-border)' }}
                  >
                    <div>
                      <label className="kv-label">Allowed Hosts (Comma-separated)</label>
                      <input
                        type="text"
                        required
                        className="kv-input font-mono text-xs"
                        value={editHosts}
                        onChange={(e) => setEditHosts(e.target.value)}
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div>
                        <label className="kv-label">Folder</label>
                        <input
                          type="text"
                          className="kv-input font-mono text-xs"
                          value={editFolder}
                          onChange={(e) => setEditFolder(e.target.value)}
                        />
                      </div>
                      <div>
                        <label className="kv-label">Tags</label>
                        <input
                          type="text"
                          className="kv-input font-mono text-xs"
                          value={editTags}
                          onChange={(e) => setEditTags(e.target.value)}
                        />
                      </div>
                      <div>
                        <label className="kv-label">Rotation Days</label>
                        <input
                          type="number"
                          min={1}
                          className="kv-input font-mono text-xs"
                          placeholder="Manual"
                          value={editRotDays}
                          onChange={(e) => setEditRotDays(e.target.value)}
                        />
                      </div>
                    </div>
                    <div className="flex justify-end">
                      <button type="submit" disabled={savingMeta} className="kv-btn-primary text-xs">
                        {savingMeta ? 'Saving…' : 'Save Metadata'}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}

            {/* Rotate Secret Section */}
            {canWrite && (
              <div
                className="rounded-xl border overflow-hidden"
                style={{ borderColor: rotateOpen ? 'var(--kv-emerald-border)' : 'var(--kv-border)' }}
              >
                <div
                  className="px-4 py-3 flex items-center justify-between"
                  style={{ backgroundColor: 'var(--kv-canvas-subtle)' }}
                >
                  <div>
                    <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                      Zero-Downtime Secret Rotation
                    </div>
                    <div className="text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                      Appends an immutable encrypted version without breaking existing agent grants.
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setRotateOpen((v) => !v)}
                    className={rotateOpen ? 'kv-btn-secondary py-1 text-xs' : 'kv-btn-primary py-1 text-xs'}
                  >
                    {rotateOpen ? 'Close' : 'Rotate Secret'}
                  </button>
                </div>

                {rotateOpen && (
                  <form onSubmit={handleRotate} className="p-4 space-y-3 border-t" style={{ borderColor: 'var(--kv-border)' }}>
                    <SecretPayloadEditor
                      authType={detailSecret.authType}
                      draft={rotateDraft}
                      onChange={setRotateDraft}
                    />
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="kv-label">Rotation Note</label>
                        <input
                          type="text"
                          className="kv-input text-xs"
                          placeholder="Scheduled Q4 key rotation"
                          value={rotateNote}
                          onChange={(e) => setRotateNote(e.target.value)}
                        />
                      </div>
                      <div>
                        <label className="kv-label">New Expiry (Optional)</label>
                        <input
                          type="datetime-local"
                          className="kv-input font-mono text-xs"
                          value={rotateExpiresAt}
                          onChange={(e) => setRotateExpiresAt(e.target.value)}
                        />
                      </div>
                    </div>
                    <div className="flex justify-end">
                      <button type="submit" disabled={rotating} className="kv-btn-primary text-xs">
                        <Lock className="h-3.5 w-3.5" />
                        {rotating ? 'Encrypting Version…' : `Commit v${detailSecret.currentVersion + 1}`}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}

            {/* Immutable Version History with 1-Click Rollback */}
            <div>
              <div className="flex items-center gap-2 mb-2.5">
                <History className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
                <h3 className="text-xs font-mono uppercase tracking-wider font-semibold" style={{ color: 'var(--kv-text)' }}>
                  Immutable Version History ({detailVersions.length})
                </h3>
              </div>

              <div className="space-y-2">
                {detailVersions.map((ver) => {
                  const isCurrent = ver.version === detailSecret.currentVersion;
                  return (
                    <div
                      key={ver.id}
                      className="rounded-xl p-3 border flex items-center justify-between gap-3"
                      style={{
                        backgroundColor: isCurrent ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                        borderColor: isCurrent ? 'var(--kv-emerald-border)' : 'var(--kv-border)',
                      }}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-mono text-xs font-bold" style={{ color: 'var(--kv-text)' }}>
                            v{ver.version}
                          </span>
                          <span className="font-mono text-xs" style={{ color: 'var(--kv-text-secondary)' }}>
                            {ver.maskedPreview}
                          </span>
                          <StatusPill label={`KEK:${ver.keyVersion}`} tone="neutral" mono />
                          {isCurrent && <StatusPill label="ACTIVE" tone="emerald" mono />}
                        </div>
                        <div className="text-[11px] mt-1" style={{ color: 'var(--kv-text-muted)' }}>
                          {ver.note ? `${ver.note} · ` : ''}
                          {formatTimestamp(ver.createdAt)} by {ver.createdBy}
                        </div>
                      </div>
                      {!isCurrent && canWrite && (
                        <button
                          type="button"
                          disabled={rollingBackVersion === ver.version}
                          onClick={() => void handleRollback(ver.version)}
                          className="kv-btn-secondary py-1 px-2.5 text-xs shrink-0"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          {rollingBackVersion === ver.version ? 'Rolling back…' : 'Rollback'}
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            {canDelete && (
              <div className="pt-3 border-t flex items-center justify-between" style={{ borderColor: 'var(--kv-border)' }}>
                <div className="text-xs flex items-center gap-1.5" style={{ color: 'var(--kv-text-muted)' }}>
                  <ShieldAlert className="h-3.5 w-3.5" style={{ color: 'var(--kv-crimson)' }} />
                  Permanent vault deletion
                </div>
                <button
                  type="button"
                  onClick={() => setDeleteTarget(detailSecret)}
                  className="kv-btn-danger py-1.5 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" /> Delete Secret
                </button>
              </div>
            )}
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDeleteSecret}
        busy={deleting}
        danger
        title={`Delete secret "${deleteTarget?.name ?? ''}"?`}
        description="This permanently erases all encrypted versions of this secret from SQLite and invalidates any routes or agent grants bound to it."
        confirmLabel="Delete Secret"
      />
    </div>
  );
}
