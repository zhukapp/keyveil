import { useCallback, useEffect, useState } from 'react';

const STORAGE_KEY = 'keyveil_dismissed_notices';
const COOKIE_NAME = 'kv_dismissed';
const CHANGE_EVENT = 'keyveil:dismissed-notices-changed';

function readCookieSet(): string[] {
  if (typeof document === 'undefined') return [];
  try {
    const match = document.cookie
      .split(';')
      .map((c) => c.trim())
      .find((c) => c.startsWith(`${COOKIE_NAME}=`));
    if (!match) return [];
    const raw = decodeURIComponent(match.slice(COOKIE_NAME.length + 1));
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

function writeCookieSet(ids: string[]): void {
  if (typeof document === 'undefined') return;
  try {
    const encoded = encodeURIComponent(ids.join(','));
    const maxAge = ids.length > 0 ? 60 * 60 * 24 * 365 : 0;
    document.cookie = `${COOKIE_NAME}=${encoded}; max-age=${maxAge}; path=/; SameSite=Lax`;
  } catch {
    // ignore in restricted contexts
  }
}

export function getDismissedNoticeIds(): Set<string> {
  const merged = new Set<string>(readCookieSet());
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (typeof item === 'string' && item.trim()) merged.add(item);
        }
      }
    }
  } catch {
    // ignore storage errors
  }
  return merged;
}

function persistDismissedNoticeIds(ids: Set<string>): void {
  const list = Array.from(ids);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
  } catch {
    // ignore
  }
  writeCookieSet(list);
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }
}

export function dismissNotice(id: string): void {
  const next = getDismissedNoticeIds();
  next.add(id);
  persistDismissedNoticeIds(next);
}

export function resetAllDismissedNotices(): void {
  persistDismissedNoticeIds(new Set());
}

export function useDismissedNotice(id: string): [boolean, () => void] {
  const [dismissed, setDismissed] = useState<boolean>(() => getDismissedNoticeIds().has(id));

  useEffect(() => {
    const sync = () => setDismissed(getDismissedNoticeIds().has(id));
    sync();
    window.addEventListener(CHANGE_EVENT, sync);
    return () => window.removeEventListener(CHANGE_EVENT, sync);
  }, [id]);

  const dismiss = useCallback(() => {
    dismissNotice(id);
    setDismissed(true);
  }, [id]);

  return [dismissed, dismiss];
}

export function useDismissedNoticeCount(): [number, () => void] {
  const [count, setCount] = useState<number>(() => getDismissedNoticeIds().size);

  useEffect(() => {
    const sync = () => setCount(getDismissedNoticeIds().size);
    sync();
    window.addEventListener(CHANGE_EVENT, sync);
    return () => window.removeEventListener(CHANGE_EVENT, sync);
  }, []);

  return [count, resetAllDismissedNotices];
}
