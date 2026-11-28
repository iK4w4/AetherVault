import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { KeyRound, Menu, RotateCcw, X } from 'lucide-react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import {
  EntryCategory,
  HealthReport,
  SidebarSection,
  ThemeMode,
  VaultEntry,
  VaultPayload,
  VaultSettings,
} from './types/vault';
import {
  clearLocalVault,
  DEFAULT_SETTINGS,
  persistVaultPayload,
} from './utils/crypto';
import { clearStrengthCache, computeAudit } from './utils/audit';
import { createId } from './utils/importers';
import { searchEntries } from './utils/search';
import { applyZoom, clampZoom } from './utils/zoom';
import { applyPalette, isPaletteId } from './utils/palettes';
import { ConfirmDialog } from './components/ConfirmDialog';
import { useFocusTrap } from './components/useFocusTrap';
import { downloadRecoveryKeyFile } from './utils/download';
import { ContextMenuProvider } from './components/ContextMenu';
import { ClipboardStatusPill } from './components/ClipboardStatusPill';
import { EntryDetail } from './components/EntryDetail';
import { EntryEditorModal } from './components/EntryEditorModal';
import { EntryList, SortMode } from './components/EntryList';
import { LockScreen } from './components/LockScreen';
import { Sidebar } from './components/Sidebar';
import { TitleBar } from './components/TitleBar';

// The post-unlock views are lazy chunks: statically importing
// them put ~470 KB of JS (Settings alone is 1,300 lines) in
// the entry bundle, all parsed before the lock screen could
// paint. They load on first navigation instead.
const HealthAuditView = lazy(() =>
  import('./components/HealthAuditView').then((m) => ({ default: m.HealthAuditView }))
);
const PasswordGeneratorView = lazy(() =>
  import('./components/PasswordGeneratorView').then((m) => ({
    default: m.PasswordGeneratorView,
  }))
);
const SettingsView = lazy(() =>
  import('./components/SettingsView').then((m) => ({ default: m.SettingsView }))
);

function ViewLoading() {
  return (
    <div className="flex-1 flex items-center justify-center">
      <p className="text-sm text-[var(--neu-text-muted)]">Loading…</p>
    </div>
  );
}



interface UndoToastState {
  message: string;
  onUndo?: () => void;
  undoLabel?: string;
  /** Sticky toasts never auto-dismiss: a save failure the
   * user hasn't seen yet must not vanish on a 7.5s timer
   * while they are looking at the entry they think saved. */
  sticky?: boolean;
}

export default function App() {
  const [unlocked, setUnlocked] = useState(false);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [settings, setSettings] = useState<VaultSettings>(() => {
    try {
      // Theme and zoom are DEVICE preferences: they live in
      // localStorage and are never overwritten by whatever a
      // vault file (possibly from another machine) was saved
      // with.
      const savedTheme = localStorage.getItem('aethervault_theme_pref') as ThemeMode | null;
      const savedPalette = localStorage.getItem('aethervault_palette_pref');
      const savedZoom = Number(localStorage.getItem('aethervault_zoom_pref'));
      return {
        ...DEFAULT_SETTINGS,
        theme: savedTheme === 'dark' ? 'dark' : 'light',
        palette: isPaletteId(savedPalette || '') ? (savedPalette as string) : DEFAULT_SETTINGS.palette,
        zoom: clampZoom(savedZoom || DEFAULT_SETTINGS.zoom),
      };
    } catch {
      return DEFAULT_SETTINGS;
    }
  });
  const [unlockedViaRecovery, setUnlockedViaRecovery] = useState(false);

  const unlockedRef = useRef(false);
  const entriesRef = useRef<VaultEntry[]>([]);
  const settingsRef = useRef<VaultSettings>(settings);
  // Refs mirror state for the async save queue; assigning them
  // during render is a React anti-pattern (a discarded render
  // would leave them pointing at uncommitted state), so they
  // sync in an effect.
  useEffect(() => {
    unlockedRef.current = unlocked;
    entriesRef.current = entries;
    settingsRef.current = settings;
  });

  const [section, setSection] = useState<SidebarSection>('all');
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  // Mobile drawer focus management: trap Tab inside it,
  // land focus on its first control, and restore focus to
  // the Menu button on close (useFocusTrap's cleanup).
  const mobileDrawerRef = useRef<HTMLDivElement | null>(null);
  useFocusTrap(mobileDrawerRef, mobileSidebarOpen);
  useEffect(() => {
    if (mobileSidebarOpen) {
      mobileDrawerRef.current
        ?.querySelector<HTMLElement>('button:not([disabled])')
        ?.focus();
    }
  }, [mobileSidebarOpen]);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [sortMode, setSortMode] = useState<SortMode>('recent');

  const [editorOpen, setEditorOpen] = useState(false);
  const [editingEntry, setEditingEntry] = useState<VaultEntry | null>(null);
  const [prefillPassword, setPrefillPassword] = useState('');

  // A rotated recovery key awaiting the user's confirmation
  // that they saved it. Held HERE, above every section: it
  // used to live in SettingsView's local state, and clicking
  // another sidebar section unmounted that view and
  // destroyed the only copy of a key that had already
  // replaced the old one — permanently locking the user out
  // of the recovery path.
  const [rotatedKey, setRotatedKey] = useState<string | null>(null);
  const [rotatedKeyCopied, setRotatedKeyCopied] = useState(false);
  const [rotatedKeyCopyError, setRotatedKeyCopyError] = useState('');
  // The overlay declares aria-modal but rendered above
  // everything with no focus management: keyboard focus
  // stayed in the Settings view behind it and Tab walked the
  // obscured page. Trap it like every other dialog, and land
  // initial focus on the confirm button.
  const rotatedKeyCardRef = useRef<HTMLDivElement | null>(null);
  const rotatedKeyTimerRef = useRef<number | null>(null);
  useEffect(() => {
    return () => {
      if (rotatedKeyTimerRef.current) window.clearTimeout(rotatedKeyTimerRef.current);
    };
  }, []);
  useFocusTrap(rotatedKeyCardRef, rotatedKey !== null);
  useEffect(() => {
    if (rotatedKey) {
      rotatedKeyCardRef.current
        ?.querySelector<HTMLElement>('.neu-btn-primary')
        ?.focus();
    }
  }, [rotatedKey]);

  const rotatedKeyOverlay = rotatedKey ? (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4 bg-black/30 dark:bg-black/55 backdrop-blur-[2px]">
      <div ref={rotatedKeyCardRef} className="neu-raised w-full max-w-lg rounded-[22px] p-6 space-y-4" role="dialog" aria-modal="true" aria-label="New recovery key">
        <div>
          <h2 className="text-base font-semibold text-[var(--neu-text)]">
            New Recovery Key — save it now
          </h2>
          <p className="text-xs text-[var(--neu-text-muted)] mt-1 leading-relaxed">
            Your previous recovery key no longer works. This is the only copy of
            the new one, and this card stays here until you confirm you've
            saved it.
          </p>
        </div>
        <div className="neu-inset rounded-[16px] p-4">
          <code className="font-mono text-sm font-semibold text-[var(--neu-text)] select-all break-all">
            {rotatedKey}
          </code>
        </div>
        {rotatedKeyCopyError && (
          <p role="alert" className="text-xs font-medium text-[var(--neu-danger)]">
            {rotatedKeyCopyError}
          </p>
        )}
        <p className="text-[11px] text-[var(--neu-text-muted)] leading-relaxed">
          Heads up: copying keeps the key in your Windows clipboard history
          (Win+V) until you copy something else — deliberate, so it can't be
          lost to an auto-clear before you've saved it.
        </p>
        <div className="flex flex-wrap justify-end gap-2">
          <button
            type="button"
            onClick={() => downloadRecoveryKeyFile(rotatedKey, 'Rotated')}
            className="neu-btn px-4 py-2.5 rounded-[14px] text-xs font-semibold"
          >
            Save .txt
          </button>
          <button
            type="button"
            onClick={async () => {
              try {
                await invoke('copy_persistent', { text: rotatedKey });
              } catch {
                setRotatedKeyCopyError(
                  'Could not copy — select the key and copy it manually.'
                );
                return;
              }
              setRotatedKeyCopyError('');
              setRotatedKeyCopied(true);
              if (rotatedKeyTimerRef.current) window.clearTimeout(rotatedKeyTimerRef.current);
              rotatedKeyTimerRef.current = window.setTimeout(() => setRotatedKeyCopied(false), 1800);
            }}
            className="neu-btn px-4 py-2.5 rounded-[14px] text-xs font-semibold"
          >
            {rotatedKeyCopied ? 'Copied' : 'Copy'}
          </button>
          <button
            type="button"
            onClick={() => {
              setRotatedKey(null);
              setRotatedKeyCopyError('');
            }}
            className="neu-btn-primary px-4 py-2.5 rounded-[14px] text-xs font-semibold"
          >
            I've saved it
          </button>
        </div>
      </div>
    </div>
  ) : null;

  const [confirmTrashEntry, setConfirmTrashEntry] = useState<VaultEntry | null>(null);
  const [confirmDeleteEntry, setConfirmDeleteEntry] = useState<VaultEntry | null>(null);
  const [confirmEmptyTrash, setConfirmEmptyTrash] = useState(false);

  // The countdown itself lives in ClipboardStatusPill (a leaf
  // component) so its per-second ticks don't re-render the app.
  const [clipboardStatus, setClipboardStatus] = useState<{
    label: string;
    totalSeconds: number;
    nonce: number;
  } | null>(null);

  const [toast, setToast] = useState<UndoToastState | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (settings.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    applyPalette(settings.palette, settings.theme);
    try {
      localStorage.setItem('aethervault_theme_pref', settings.theme);
      localStorage.setItem('aethervault_palette_pref', settings.palette);
    } catch {
      // Ignore storage error
    }
  }, [settings.theme, settings.palette]);

  useEffect(() => {
    void applyZoom(settings.zoom || 1);
    try {
      localStorage.setItem('aethervault_zoom_pref', String(settings.zoom || 1));
    } catch {
      // Ignore storage error
    }
  }, [settings.zoom]);

  const showToast = useCallback(
    (
      message: string,
      onUndo?: () => void,
      undoLabel = 'Undo',
      options?: { sticky?: boolean }
    ) => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
      setToast({ message, onUndo, undoLabel, sticky: options?.sticky });
      if (!options?.sticky) {
        toastTimerRef.current = window.setTimeout(() => {
          setToast(null);
        }, 7500);
      }
    },
    []
  );

  // Stable identity: EntryList's rows are memoized on this
  // handler, and an inline closure would re-render every row
  // on every App render (each search keystroke included).
  const handleSelectEntry = useCallback((id: string) => {
    setSelectedEntryId(id);
    setMobileDetailOpen(true);
  }, []);

  const lockVault = useCallback(() => {
    // Invalidate every queued save: a write captured before
    // this lock must never land after it (most importantly, a
    // queued write landing after a wipe would recreate the
    // erased vault file).
    sessionEpochRef.current += 1;
    // Tell the Rust backend to drop the session keys and sweep the
    // clipboard (conditionally — only if it still holds the last
    // copied clearable secret; persistent copies are never touched).
    // A failed backend lock is surfaced, not swallowed: the UI
    // locking while the keys stay resident would be a lie.
    void invoke('lock_vault').catch(() => {
      showToast('The backend could not lock — restart the app to clear keys from memory.');
    });
    // The audit's strength cache is keyed by plaintext
    // passwords; locking must not leave them in memory.
    clearStrengthCache();
    setUnlocked(false);
    // A toast is session UI: one left armed across the lock
    // would reappear on the next unlock with a stale Undo
    // closure, and its timer would keep running meanwhile.
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    setToast(null);
    setHealthReport(null);
    setHealthError(null);
    setEntries([]);
    setSelectedEntryId(null);
    setMobileDetailOpen(false);
    setMobileSidebarOpen(false);
    setEditorOpen(false);
    setEditingEntry(null);
    setPrefillPassword('');
    setConfirmTrashEntry(null);
    setConfirmDeleteEntry(null);
    setConfirmEmptyTrash(false);
    setUnlockedViaRecovery(false);
    setSearchQuery('');
    setSelectedTag(null);
    setClipboardStatus(null);
  }, []);

  // Tray menu "Lock Vault": the backend emits this event; lock here.
  useEffect(() => {
    if (!unlocked) return;
    const promise = listen('aethervault://tray-lock', () => lockVault());
    return () => {
      void promise.then((unlisten) => unlisten());
    };
  }, [unlocked, lockVault]);

  // Auto-lock lives in the backend now: a hidden WebView2
  // throttles its JS timers, so the old frontend countdown
  // could stall for hours in the tray with the key resident.
  // The frontend only reports the setting and pings activity
  // (throttled); the Rust watchdog locks the session itself and
  // emits 'aethervault://auto-lock' so the UI catches up.
  useEffect(() => {
    if (!unlocked) return;
    void invoke('set_auto_lock_minutes', {
      minutes: settings.autoLockMinutes,
    }).catch(() => undefined);
    let lastPing = 0;
    const ping = () => {
      const now = Date.now();
      if (now - lastPing < 5000) return;
      lastPing = now;
      void invoke('note_activity').catch(() => undefined);
    };
    ping();
    const events = ['mousemove', 'mousedown', 'keydown', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, ping, { passive: true }));
    const promise = listen('aethervault://auto-lock', () => lockVault());
    return () => {
      events.forEach((ev) => window.removeEventListener(ev, ping));
      void promise.then((unlisten) => unlisten());
    };
  }, [unlocked, settings.autoLockMinutes, lockVault]);

  const persistQueueRef = useRef<Promise<void>>(Promise.resolve());
  // Bumped on every lock and wipe. A queued write re-checks it
  // at execution time: the unlockedRef check alone races the
  // ref-sync effect, so a write queued just before a lock (or
  // a wipe) could land after it — after a wipe it would
  // recreate the erased vault file.
  const sessionEpochRef = useRef(0);

  /** Persist entries+settings. Returns true only when the
   * write actually reached disk: callers must gate their
   * success toasts and editor closes on it, or a failed save
   * gets reported to the user as a success. */
  const saveVaultState = useCallback(
    async (
      nextEntries: VaultEntry[],
      nextSettings: VaultSettings = settingsRef.current
    ): Promise<boolean> => {
      if (!unlockedRef.current) return false;
      const epoch = sessionEpochRef.current;
      entriesRef.current = nextEntries;
      settingsRef.current = nextSettings;
      setEntries(nextEntries);
      setSettings(nextSettings);

      let skipped = false;
      const writeTask = persistQueueRef.current.then(async () => {
        if (!unlockedRef.current || sessionEpochRef.current !== epoch) {
          skipped = true;
          return;
        }
        await persistVaultPayload({
          entries: entriesRef.current,
          settings: settingsRef.current,
        });
      });
      persistQueueRef.current = writeTask.catch(() => undefined);
      try {
        await writeTask;
      } catch {
        // Keep the UI state (it already shows the edit) but report that
        // the change never reached disk. Sticky: this is the one
        // message that must still be on screen whenever the user
        // next looks — an auto-dismissed failure reads as success.
        showToast(
          'Could not save changes to the vault file. Your change is only on this screen — lock and unlock to re-sync before trusting it.',
          undefined,
          'Undo',
          { sticky: true }
        );
        return false;
      }
      return !skipped;
    },
    [showToast]
  );

  const handleCopyWithAutoClear = useCallback(
    async (value: string, label: string) => {
      const totalSeconds = settingsRef.current.clipboardClearSeconds || 20;
      try {
        await invoke('copy_secret', { text: value, ttlSecs: totalSeconds });
      } catch {
        // The copy failed: report it instead of starting the countdown.
        showToast('Could not copy to the clipboard.');
        return;
      }
      setClipboardStatus((prev) => ({
        label,
        totalSeconds,
        nonce: (prev?.nonce ?? 0) + 1,
      }));
    },
    [showToast]
  );

  const clearClipboardNow = () => {
    void invoke('clear_clipboard').catch(() => undefined);
    setClipboardStatus(null);
  };

  /** Copy one field of one entry straight from the backend
   * session cache: the value never passes through the WebView. */
  const handleCopyEntryField = useCallback(
    async (entryId: string, field: string, label: string) => {
      const totalSeconds = settingsRef.current.clipboardClearSeconds || 20;
      try {
        await invoke('copy_entry_field', {
          entryId,
          field,
          ttlSecs: totalSeconds,
        });
      } catch {
        showToast('Could not copy to the clipboard.');
        return;
      }
      setClipboardStatus((prev) => ({
        label,
        totalSeconds,
        nonce: (prev?.nonce ?? 0) + 1,
      }));
    },
    [showToast]
  );

  /** Reveal one field of one entry from the backend cache. */
  const handleRevealEntryField = useCallback(
    async (entryId: string, field: string): Promise<string> => {
      return invoke<string>('reveal_entry_field', { entryId, field });
    },
    []
  );

  // Keyboard copies (Ctrl+C / Ctrl+X) bypass every protection
  // above: the browser puts the raw selection on the clipboard
  // with no history exclusion and no auto-clear. Route them
  // through the same protected copy path, capture-phase, so
  // nothing copied out of this window lands in clipboard
  // history or outlives the TTL.
  useEffect(() => {
    const handler = (e: ClipboardEvent) => {
      // Locked: do not intercept. The lock screens have their
      // own deliberate copy buttons (the recovery key's
      // persistent copy), and intercepting here would
      // preventDefault the copy and then route it through a
      // path that can fail — leaving the user with no copy
      // at all.
      if (!unlockedRef.current) return;
      const activeEl = document.activeElement;
      let text = '';
      let field: HTMLInputElement | HTMLTextAreaElement | null = null;
      if (
        activeEl instanceof HTMLInputElement ||
        activeEl instanceof HTMLTextAreaElement
      ) {
        const start = activeEl.selectionStart ?? 0;
        const end = activeEl.selectionEnd ?? 0;
        if (end > start) {
          text = activeEl.value.slice(start, end);
          field = activeEl;
        }
      } else {
        text = window.getSelection()?.toString() ?? '';
      }
      if (!text) return; // nothing selected: let the default happen
      e.preventDefault();
      void handleCopyWithAutoClear(text, 'Selection');
      if (e.type === 'cut') {
        if (field) {
          const start = field.selectionStart ?? 0;
          const end = field.selectionEnd ?? 0;
          field.setRangeText('', start, end, 'end');
          field.dispatchEvent(new Event('input', { bubbles: true }));
        } else {
          window.getSelection()?.deleteFromDocument();
        }
      }
    };
    document.addEventListener('copy', handler, true);
    document.addEventListener('cut', handler, true);
    return () => {
      document.removeEventListener('copy', handler, true);
      document.removeEventListener('cut', handler, true);
    };
  }, [handleCopyWithAutoClear]);

  // Entries come from the vault file or an import, which may hold
  // malformed data (wrong types, missing arrays). Coerce every field
  // the UI touches so one bad entry can't crash the whole app.
  const normalizeEntry = (raw: VaultEntry): VaultEntry => {
    const asStr = (v: unknown): string =>
      typeof v === 'string' ? v : v == null ? '' : String(v);
    const asStrArr = (v: unknown): string[] =>
      Array.isArray(v) ? v.map((x) => asStr(x)) : [];
    const asNum = (v: unknown): number => {
      const n = Number(v);
      return Number.isFinite(n) ? n : 0;
    };
    return {
      ...raw,
      // The structural fields are coerced too, not just the
      // strings: a foreign or damaged payload with a
      // non-string id breaks selection, and a bad updatedAt
      // makes the default sort produce NaN order.
      id: typeof raw.id === 'string' && raw.id ? raw.id : createId(),
      category:
        raw.category === 'login' ||
        raw.category === 'note' ||
        raw.category === 'card' ||
        raw.category === 'identity'
          ? raw.category
          : 'login',
      favorite: Boolean(raw.favorite),
      createdAt: asNum(raw.createdAt),
      updatedAt: asNum(raw.updatedAt),
      trashedAt: raw.trashedAt == null ? null : asNum(raw.trashedAt) || null,
      title: asStr(raw.title) || 'Untitled Entry',
      username: asStr(raw.username),
      url: asStr(raw.url),
      email: asStr(raw.email),
      notes: asStr(raw.notes),
      tags: asStrArr(raw.tags),
      customFields: Array.isArray(raw.customFields)
        ? raw.customFields.map((f) => ({ ...f, label: asStr(f?.label), value: asStr(f?.value) }))
        : [],
      passwordHistory: Array.isArray(raw.passwordHistory)
        ? raw.passwordHistory.map((h) => ({ ...h, password: asStr(h?.password) }))
        : [],
      cardholderName: asStr(raw.cardholderName),
      cardNumber: asStr(raw.cardNumber),
      fullName: asStr(raw.fullName),
      phone: asStr(raw.phone),
      address: asStr(raw.address),
      idNumber: asStr(raw.idNumber),
    };
  };

  const handleUnlocked = (
    payload: VaultPayload,
    viaRecovery: boolean,
    notice?: string | null
  ) => {
    // Theme and zoom are device-level preferences (persisted in
    // localStorage), so they must not be overwritten by whatever
    // the vault file was saved with.
    const deviceTheme = settingsRef.current.theme;
    const devicePalette = settingsRef.current.palette;
    const deviceZoom = settingsRef.current.zoom;
    const entries = (payload.entries || []).map(normalizeEntry);
    // A different vault must not inherit the previous one's
    // health report (or its error): start from "running".
    setHealthReport(null);
    setHealthError(null);
    setUnlocked(true);
    setEntries(entries);
    setSettings({
      ...DEFAULT_SETTINGS,
      ...(payload.settings || {}),
      theme: deviceTheme,
      palette: devicePalette,
      zoom: deviceZoom,
    });
    setUnlockedViaRecovery(viaRecovery);
    setSection('all');
    setMobileDetailOpen(false);
    const firstActive = entries.find((e) => !e.trashedAt);
    setSelectedEntryId(firstActive?.id || null);
    if (notice) showToast(notice);
  };

  const activeEntries = useMemo(
    () => entries.filter((e) => !e.trashedAt),
    [entries]
  );
  const trashedEntries = useMemo(
    () => entries.filter((e) => Boolean(e.trashedAt)),
    [entries]
  );

  const counts = useMemo<Record<SidebarSection, number>>(
    () => ({
      all: activeEntries.length,
      favorites: activeEntries.filter((e) => e.favorite).length,
      totp: activeEntries.filter((e) => Boolean(e.totpSecret?.trim())).length,
      login: activeEntries.filter((e) => e.category === 'login').length,
      note: activeEntries.filter((e) => e.category === 'note').length,
      card: activeEntries.filter((e) => e.category === 'card').length,
      identity: activeEntries.filter((e) => e.category === 'identity').length,
      audit: 0,
      generator: 0,
      settings: 0,
      trash: trashedEntries.length,
    }),
    [activeEntries, trashedEntries]
  );

  const allTags = useMemo(() => {
    const tagSet = new Set<string>();
    for (const e of activeEntries) {
      for (const t of e.tags) tagSet.add(t);
    }
    return Array.from(tagSet).sort((a, b) => a.localeCompare(b));
  }, [activeEntries]);

  // Null until the first audit finishes — the audit used to
  // start from a fabricated perfect-100 report, which the
  // sidebar badge and score ring briefly showed as real.
  const [healthReport, setHealthReport] = useState<HealthReport | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [auditRetry, setAuditRetry] = useState(0);
  useEffect(() => {
    // Locked: no audit. The effect used to run once on mount
    // against the empty locked entry list and again on every
    // mutation; the sidebar badge needs it fresh while
    // unlocked, but a locked vault has nothing to audit.
    if (!unlocked) return;
    let active = true;
    computeAudit(entries)
      .then((report) => {
        if (active) {
          setHealthReport(report);
          setHealthError(null);
        }
      })
      .catch(() => {
        // A swallowed failure here left the Health view on
        // "Running the health audit…" forever. Surface it,
        // with a retry.
        if (active) setHealthError('The health audit could not run.');
      });
    return () => {
      active = false;
    };
  }, [entries, auditRetry, unlocked]);

  const handleSetAuditMuted = async (entryId: string, muted: boolean) => {
    const ok = await saveVaultState(
      entriesRef.current.map((e) =>
        e.id === entryId ? { ...e, auditMuted: muted } : e
      )
    );
    if (ok) showToast(muted ? 'Finding muted for this entry.' : 'Finding unmuted.');
  };

  const totpProtectedCount = useMemo(
    () =>
      activeEntries.filter(
        (e) => e.category === 'login' && Boolean(e.totpSecret?.trim())
      ).length,
    [activeEntries]
  );

  const filteredEntries = useMemo(() => {
    let base = section === 'trash' ? trashedEntries : activeEntries;
    if (section === 'favorites') base = base.filter((e) => e.favorite);
    else if (section === 'totp') base = base.filter((e) => Boolean(e.totpSecret?.trim()));
    else if (
      section === 'login' ||
      section === 'note' ||
      section === 'card' ||
      section === 'identity'
    ) {
      base = base.filter((e) => e.category === section);
    }

    if (selectedTag && section !== 'trash') {
      base = base.filter((e) => e.tags.includes(selectedTag));
    }

    if (searchQuery.trim()) {
      // Ranked multi-token search (see utils/search): relevance
      // order, favorites still pinned first within equal footing
      // by a stable pre-sort.
      const favFirst = [...base].sort((a, b) =>
        a.favorite === b.favorite ? 0 : a.favorite ? -1 : 1
      );
      return searchEntries(favFirst, searchQuery);
    }

    return [...base].sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      if (sortMode === 'title') return a.title.localeCompare(b.title);
      return b.updatedAt - a.updatedAt;
    });
  }, [activeEntries, trashedEntries, section, selectedTag, searchQuery, sortMode]);

  useEffect(() => {
    if (section === 'audit' || section === 'generator' || section === 'settings') return;
    if (filteredEntries.length === 0) {
      if (selectedEntryId !== null) setSelectedEntryId(null);
      return;
    }
    const stillVisible = filteredEntries.some((e) => e.id === selectedEntryId);
    if (!stillVisible) {
      setSelectedEntryId(filteredEntries[0].id);
    }
  }, [filteredEntries, selectedEntryId, section]);

  const selectedEntry = useMemo(
    () => entries.find((e) => e.id === selectedEntryId) || null,
    [entries, selectedEntryId]
  );

  // Global keyboard shortcuts: Ctrl+K (Search), Ctrl+L (Lock), Ctrl+N (New Entry), Esc (Close drawer), Arrows (Browse list)
  useEffect(() => {
    if (!unlocked) return;
    const anyModalOpen =
      editorOpen ||
      Boolean(confirmTrashEntry) ||
      Boolean(confirmDeleteEntry) ||
      confirmEmptyTrash;

    const handleKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        lockVault();
        return;
      }

      if (anyModalOpen || Boolean(document.querySelector('[role="dialog"]'))) return;

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (section === 'audit' || section === 'generator' || section === 'settings') {
          setSection('all');
        }
        setMobileDetailOpen(false);
        setTimeout(() => searchInputRef.current?.focus(), 30);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') {
        e.preventDefault();
        setEditingEntry(null);
        setPrefillPassword('');
        setEditorOpen(true);
      } else if (e.key === 'Escape' && (mobileDetailOpen || mobileSidebarOpen)) {
        setMobileDetailOpen(false);
        setMobileSidebarOpen(false);
      } else if (
        (e.key === 'ArrowDown' || e.key === 'ArrowUp') &&
        section !== 'audit' &&
        section !== 'generator' &&
        section !== 'settings' &&
        filteredEntries.length > 0
      ) {
        const activeTag = (document.activeElement as HTMLElement | null)?.tagName;
        const isTypingField =
          activeTag === 'INPUT' || activeTag === 'TEXTAREA' || activeTag === 'SELECT';
        if (isTypingField && document.activeElement !== searchInputRef.current) return;

        e.preventDefault();
        const currentIndex = filteredEntries.findIndex((item) => item.id === selectedEntryId);
        // No selection yet (currentIndex -1): Down lands on
        // the first entry, Up on the LAST — the old math
        // clamped Up to index 0, so "up from nothing" jumped
        // to the top of the list.
        const nextIndex =
          e.key === 'ArrowDown'
            ? Math.min(filteredEntries.length - 1, currentIndex + 1)
            : currentIndex === -1
              ? filteredEntries.length - 1
              : Math.max(0, currentIndex - 1);
        const target = filteredEntries[nextIndex];
        if (target) setSelectedEntryId(target.id);
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [
    unlocked,
    editorOpen,
    confirmTrashEntry,
    confirmDeleteEntry,
    confirmEmptyTrash,
    section,
    mobileSidebarOpen,
    mobileDetailOpen,
    filteredEntries,
    selectedEntryId,
    lockVault,
  ]);

  const handleRestorePassword = async (entryId: string, targetPassword: string) => {
    const current = entriesRef.current;
    const target = current.find((e) => e.id === entryId);
    if (!target) return;
    const now = Date.now();
    const updated: VaultEntry = {
      ...target,
      password: targetPassword,
      auditMuted: false,
      passwordUpdatedAt: now,
      updatedAt: now,
      passwordHistory: target.password
        ? [{ password: target.password, changedAt: now }, ...(target.passwordHistory || [])].slice(0, 15)
        : target.passwordHistory,
    };
    const ok = await saveVaultState(current.map((e) => (e.id === entryId ? updated : e)));
    if (ok) showToast(`Restored previous password for ${target.title}.`);
  };

  /** Returns true only when the entry reached disk: the
   * editor's master-password prompt stays open on false so
   * the save can be retried in place. */
  const handleSaveEntry = async (
    entryData: VaultEntry,
    previousPassword?: string
  ): Promise<boolean> => {
    const current = entriesRef.current;
    const exists = current.some((e) => e.id === entryData.id);
    // A changed password clears any audit mute: the finding the
    // user muted was about the OLD password.
    const savedEntry =
      previousPassword !== undefined && entryData.password !== previousPassword
        ? { ...entryData, auditMuted: false }
        : entryData;
    const nextEntries = exists
      ? current.map((e) => (e.id === savedEntry.id ? savedEntry : e))
      : [savedEntry, ...current];

    const saved = await saveVaultState(nextEntries);
    if (!saved) {
      // Keep the editor open with the user's edit intact —
      // closing it here would throw the edit away while the
      // (overwritten) failure toast claims nothing.
      return false;
    }
    setSelectedEntryId(entryData.id);
    setEditorOpen(false);
    setEditingEntry(null);
    setPrefillPassword('');

    if (previousPassword !== undefined) {
      showToast(
        `Updated password for ${entryData.title}.`,
        () => {
          void handleRestorePassword(entryData.id, previousPassword);
        },
        'Undo Change'
      );
    } else {
      showToast(exists ? `Saved ${entryData.title}.` : `Added ${entryData.title}.`);
    }
    return true;
  };

  const handleToggleFavorite = async (entry: VaultEntry) => {
    // Toggle from the CURRENT stored entry, not the object
    // the caller passed: a double-click (or a detail view
    // holding a pre-save snapshot) passes a stale entry, and
    // toggling its stale flag twice lands back on the same
    // value — the star appears broken.
    const current = entriesRef.current.find((e) => e.id === entry.id);
    if (!current) return;
    const updated = { ...current, favorite: !current.favorite, updatedAt: Date.now() };
    await saveVaultState(
      entriesRef.current.map((e) => (e.id === entry.id ? updated : e))
    );
  };

  const handleMoveToTrash = async (entry: VaultEntry) => {
    const next = entriesRef.current.map((e) =>
      e.id === entry.id ? { ...e, trashedAt: Date.now() } : e
    );
    const saved = await saveVaultState(next);
    if (!saved) return;
    setConfirmTrashEntry(null);
    setMobileDetailOpen(false);

    showToast(
      `Moved "${entry.title}" to Trash.`,
      () => {
        const latest = entriesRef.current;
        const restored = latest.map((e) =>
          e.id === entry.id ? { ...e, trashedAt: null } : e
        );
        void saveVaultState(restored);
        setSelectedEntryId(entry.id);
      },
      'Undo'
    );
  };

  const handleRestoreFromTrash = async (entry: VaultEntry) => {
    const next = entriesRef.current.map((e) =>
      e.id === entry.id ? { ...e, trashedAt: null, updatedAt: Date.now() } : e
    );
    const saved = await saveVaultState(next);
    if (!saved) return;
    setMobileDetailOpen(false);
    showToast(`Restored "${entry.title}" to vault.`);
  };

  const handleDeleteForever = async (entry: VaultEntry) => {
    const next = entriesRef.current.filter((e) => e.id !== entry.id);
    const saved = await saveVaultState(next);
    if (!saved) return;
    setConfirmDeleteEntry(null);
    setMobileDetailOpen(false);
    showToast(`Permanently deleted "${entry.title}".`);
  };

  const handleEmptyTrash = async () => {
    const next = entriesRef.current.filter((e) => !e.trashedAt);
    const saved = await saveVaultState(next);
    if (!saved) return;
    setConfirmEmptyTrash(false);
    setMobileDetailOpen(false);
    showToast('Trash emptied permanently.');
  };

  const handleMergeDuplicates = async (primaryId: string, secondaryIds: string[]) => {
    const current = entriesRef.current;
    const primary = current.find((e) => e.id === primaryId);
    if (!primary) return;
    const secondaries = current.filter((e) => secondaryIds.includes(e.id));
    const now = Date.now();

    const mergedTags = Array.from(
      new Set([...primary.tags, ...secondaries.flatMap((s) => s.tags)])
    );
    const extraNotes = secondaries
      .map((s) => (s.notes ? `[Merged from ${s.title}]\n${s.notes}` : ''))
      .filter(Boolean)
      .join('\n\n');
    const mergedNotes = [primary.notes, extraNotes].filter(Boolean).join('\n\n');
    const mergedFields = [
      ...primary.customFields,
      ...secondaries.flatMap((s) => s.customFields),
    ];
    const mergedTotp =
      primary.totpSecret || secondaries.find((s) => s.totpSecret)?.totpSecret || '';
    const mergedUsername =
      primary.username || secondaries.find((s) => s.username)?.username || '';

    const extraPasswords = secondaries
      .map((s) => s.password)
      .filter((pw): pw is string => Boolean(pw && pw !== primary.password));
    const mergedHistory = [
      ...(primary.passwordHistory || []),
      ...extraPasswords.map((pw) => ({ password: pw, changedAt: now })),
      ...secondaries.flatMap((s) => s.passwordHistory || []),
    ].slice(0, 15);

    const updatedPrimary: VaultEntry = {
      ...primary,
      username: mergedUsername,
      tags: mergedTags,
      notes: mergedNotes,
      customFields: mergedFields,
      totpSecret: mergedTotp,
      passwordHistory: mergedHistory,
      updatedAt: now,
    };

    const nextEntries = current.map((e) => {
      if (e.id === primaryId) return updatedPrimary;
      if (secondaryIds.includes(e.id)) return { ...e, trashedAt: now };
      return e;
    });

    const saved = await saveVaultState(nextEntries);
    if (saved) {
      showToast(`Merged ${secondaries.length + 1} entries into "${primary.title}".`);
    }
  };

  const sanitizeImportedEntries = (items: VaultEntry[]): VaultEntry[] => {
    const now = Date.now();
    return items.map((raw) => {
      const e = normalizeEntry(raw);
      return {
        ...e,
        id: e.id || createId(),
        category:
          e.category === 'login' ||
          e.category === 'note' ||
          e.category === 'card' ||
          e.category === 'identity'
            ? e.category
            : 'login',
        createdAt: Number(e.createdAt) || now,
        updatedAt: Number(e.updatedAt) || now,
      };
    });
  };

  const handleImportEntries = async (
    importedRaw: VaultEntry[],
    mode: 'merge' | 'replace'
  ): Promise<boolean> => {
    const imported = sanitizeImportedEntries(importedRaw);
    if (mode === 'replace') {
      const ok = await saveVaultState(imported);
      if (ok && imported[0]) setSelectedEntryId(imported[0].id);
      return ok;
    }

    const byId = new Map<string, VaultEntry>();
    for (const existing of entriesRef.current) {
      byId.set(existing.id, existing);
    }
    for (const incoming of imported) {
      const existing = byId.get(incoming.id);
      if (!existing || incoming.updatedAt >= existing.updatedAt) {
        // An import must never silently resurrect a trashed
        // entry: if the existing copy is in the Trash, the
        // merged winner stays in the Trash.
        byId.set(
          incoming.id,
          existing?.trashedAt
            ? { ...incoming, trashedAt: existing.trashedAt }
            : incoming
        );
      }
    }
    const merged = Array.from(byId.values());
    const ok = await saveVaultState(merged);
    if (ok && imported[0]) setSelectedEntryId(imported[0].id);
    return ok;
  };

  const handleWipeVault = async (secret: string) => {
    // Drain the save queue and invalidate it BEFORE erasing:
    // a write still in flight or queued behind it would
    // otherwise land after the erase and recreate the vault
    // file the user just wiped.
    await persistQueueRef.current.catch(() => undefined);
    sessionEpochRef.current += 1;
    try {
      await clearLocalVault(secret);
    } catch {
      showToast('Could not erase the vault — the credential was refused.');
      return;
    }
    lockVault();
  };

  const defaultNewCategory: EntryCategory =
    section === 'note' || section === 'card' || section === 'identity'
      ? section
      : 'login';

  if (!unlocked) {
    return (
      <div className="h-screen w-screen overflow-hidden flex flex-col bg-[var(--neu-bg)] text-[var(--neu-text)]">
        <TitleBar />
        <div className="flex-1 min-h-0">
          <LockScreen
            theme={settings.theme}
            onToggleTheme={() =>
              setSettings((prev) => ({
                ...prev,
                theme: prev.theme === 'dark' ? 'light' : 'dark',
              }))
            }
            onUnlocked={handleUnlocked}
            onOpenLinkError={(msg) => showToast(msg)}
          />
        </div>
        <ContextMenuProvider onCopy={handleCopyWithAutoClear} />
        {rotatedKeyOverlay}
      </div>
    );
  }

  const isVaultListScreen =
    section !== 'audit' && section !== 'generator' && section !== 'settings';

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col bg-[var(--neu-bg)] text-[var(--neu-text)]">
      <TitleBar />
      <div className="lg:hidden px-4 pt-3 flex items-center justify-between gap-3 shrink-0">
        <button
          type="button"
          onClick={() => setMobileSidebarOpen(true)}
          aria-label="Open navigation menu"
          className="neu-btn px-3.5 py-2 rounded-[14px] text-xs font-semibold flex items-center gap-2 shrink-0"
        >
          <Menu className="w-4 h-4 text-[var(--neu-accent)]" />
          <span>Menu</span>
        </button>
        <button
          type="button"
          onClick={lockVault}
          className="neu-btn px-3 py-2 rounded-[14px] text-xs font-semibold shrink-0"
        >
          Lock
        </button>
      </div>

      {unlockedViaRecovery && (
        <div className="px-4 pt-3 shrink-0">
          <div className="neu-raised-sm rounded-[16px] px-5 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-xs font-medium text-[var(--neu-text)]">
              <KeyRound className="w-4 h-4 text-[var(--neu-warning)] shrink-0" />
              <span>
                You unlocked with your emergency recovery key. Set a new master password to keep your vault secure.
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSection('settings')}
              className="neu-btn-primary px-3.5 py-1.5 rounded-[14px] text-xs font-semibold whitespace-nowrap shrink-0"
            >
              Set New Password
            </button>
          </div>
        </div>
      )}

      <div className="flex-1 min-h-0 flex p-3 lg:p-5 gap-4 lg:gap-5 relative">
        <div className="hidden lg:block h-full">
          <Sidebar
            activeSection={section}
            onSelectSection={(next) => {
              setSection(next);
              setSelectedTag(null);
              setMobileDetailOpen(false);
            }}
            counts={counts}
            auditIssueCount={
              healthReport ? healthReport.issues.length + healthReport.duplicates.length : 0
            }
            theme={settings.theme}
            onToggleTheme={() =>
              void saveVaultState(entriesRef.current, {
                ...settingsRef.current,
                theme: settingsRef.current.theme === 'dark' ? 'light' : 'dark',
              })
            }
            onLockVault={lockVault}
            onHideToTray={() => void invoke('hide_to_tray').catch(() => showToast('Could not hide to tray.'))}
            onOpenLinkError={(msg) => showToast(msg)}
          />
        </div>

        {mobileSidebarOpen && (
          <div
            className="lg:hidden fixed inset-0 z-50 flex bg-black/30 dark:bg-black/55 backdrop-blur-[2px]"
            onClick={(e) => {
              if (e.target === e.currentTarget) setMobileSidebarOpen(false);
            }}
            onKeyDown={(e) => {
              // The global Escape handler stands down while any
              // [role="dialog"] is open — which this drawer now
              // is — so the drawer closes itself here.
              if (e.key === 'Escape') setMobileSidebarOpen(false);
            }}
          >
            <div
              ref={mobileDrawerRef}
              role="dialog"
              aria-modal="true"
              aria-label="Navigation menu"
              className="h-full bg-[var(--neu-bg)] shadow-2xl"
            >
              <Sidebar
                activeSection={section}
                onSelectSection={(next) => {
                  setSection(next);
                  setSelectedTag(null);
                  setMobileDetailOpen(false);
                  setMobileSidebarOpen(false);
                }}
                counts={counts}
                auditIssueCount={
                  healthReport ? healthReport.issues.length + healthReport.duplicates.length : 0
                }
                theme={settings.theme}
                onToggleTheme={() =>
                  void saveVaultState(entriesRef.current, {
                    ...settingsRef.current,
                    theme: settingsRef.current.theme === 'dark' ? 'light' : 'dark',
                  })
                }
                onLockVault={lockVault}
                onHideToTray={() => {
                  setMobileSidebarOpen(false);
                  void invoke('hide_to_tray').catch(() => showToast('Could not hide to tray.'));
                }}
                onOpenLinkError={(msg) => showToast(msg)}
              />
            </div>
          </div>
        )}

        <main className="flex-1 min-w-0 h-full flex gap-4 lg:gap-5">
          {isVaultListScreen ? (
            <>
              <div
                className={`h-full w-full lg:w-auto ${
                  mobileDetailOpen ? 'hidden lg:block' : 'block'
                }`}
              >
                <EntryList
                  entries={filteredEntries}
                  totalVaultCount={entries.length}
                  selectedId={selectedEntryId}
                  section={section}
                  searchQuery={searchQuery}
                  onSearchChange={setSearchQuery}
                  selectedTag={selectedTag}
                  onSelectTag={setSelectedTag}
                  allTags={allTags}
                  sortMode={sortMode}
                  onToggleSort={() =>
                    setSortMode((m) => (m === 'recent' ? 'title' : 'recent'))
                  }
                  onSelectEntry={handleSelectEntry}
                  onAddEntry={() => {
                    setEditingEntry(null);
                    setPrefillPassword('');
                    setEditorOpen(true);
                  }}
                  onEmptyTrash={() => setConfirmEmptyTrash(true)}
                  duplicates={healthReport?.duplicates ?? []}
                  onGoToAudit={() => setSection('audit')}
                  searchInputRef={searchInputRef}
                />
              </div>

              <div
                className={`flex-1 min-w-0 h-full ${
                  mobileDetailOpen ? 'block' : 'hidden lg:block'
                }`}
              >
                <EntryDetail
                  entry={selectedEntry}
                  onCopy={handleCopyWithAutoClear}
                  onCopyField={(field, label) =>
                    selectedEntry &&
                    void handleCopyEntryField(selectedEntry.id, field, label)
                  }
                  onRevealField={(field) =>
                    selectedEntry
                      ? handleRevealEntryField(selectedEntry.id, field)
                      : Promise.reject(new Error('No entry selected'))
                  }
                  onToggleFavorite={(e) => void handleToggleFavorite(e)}
                  onEdit={(e) => {
                    setEditingEntry(e);
                    setPrefillPassword('');
                    setEditorOpen(true);
                  }}
                  onMoveToTrash={(e) => setConfirmTrashEntry(e)}
                  onRestoreFromTrash={(e) => void handleRestoreFromTrash(e)}
                  onDeleteForever={(e) => setConfirmDeleteEntry(e)}
                  onRestorePasswordHistory={(e, pw) => void handleRestorePassword(e.id, pw)}
                  onNotify={(msg) => showToast(msg)}
                  onBackToList={() => setMobileDetailOpen(false)}
                />
              </div>
            </>
          ) : section === 'audit' ? (
            healthError !== null && healthReport === null ? (
              <div className="flex-1 flex flex-col items-center justify-center gap-3">
                <p className="text-sm text-[var(--neu-text-muted)]">{healthError}</p>
                <button
                  type="button"
                  onClick={() => setAuditRetry((n) => n + 1)}
                  className="neu-btn px-4 py-2 rounded-[14px] text-xs font-semibold"
                >
                  Try Again
                </button>
              </div>
            ) : healthReport === null ? (
              <div className="flex-1 flex items-center justify-center">
                <p className="text-sm text-[var(--neu-text-muted)]">
                  Running the health audit…
                </p>
              </div>
            ) : (
            <Suspense fallback={<ViewLoading />}>
            <HealthAuditView
              report={healthReport}
              onMuteIssue={(entryId) => void handleSetAuditMuted(entryId, true)}
              onUnmuteEntry={(entryId) => void handleSetAuditMuted(entryId, false)}
              totpProtectedCount={totpProtectedCount}
              onFixEntry={(entryId) => {
                const target = entries.find((e) => e.id === entryId);
                if (target) {
                  setSearchQuery('');
                  setSelectedTag(null);
                  setSection('all');
                  setSelectedEntryId(target.id);
                  setMobileDetailOpen(true);
                  setEditingEntry(target);
                  setPrefillPassword('');
                  setEditorOpen(true);
                }
              }}
              onMergeDuplicates={handleMergeDuplicates}
            />
            </Suspense>
            )
          ) : section === 'generator' ? (
            <Suspense fallback={<ViewLoading />}>
            <PasswordGeneratorView
              onCopy={handleCopyWithAutoClear}
              onUseInNewEntry={(generatedPw) => {
                setSection('login');
                setEditingEntry(null);
                setPrefillPassword(generatedPw);
                setEditorOpen(true);
              }}
            />
            </Suspense>
          ) : (
            <Suspense fallback={<ViewLoading />}>
            <SettingsView
              entries={entries}
              settings={settings}
              unlockedViaRecovery={unlockedViaRecovery}
              onUpdateSettings={async (patch) => {
                const next = { ...settingsRef.current, ...patch };
                await saveVaultState(entriesRef.current, next);
              }}
              onImportEntries={handleImportEntries}
              onWipeVault={(secret) => void handleWipeVault(secret)}
              onMasterPasswordChanged={() => setUnlockedViaRecovery(false)}
              onNotify={(msg) => showToast(msg)}
              onRecoveryKeyRotated={(key) => setRotatedKey(key)}
            />
            </Suspense>
          )}
        </main>
      </div>

      <div className="fixed bottom-5 right-5 z-50 flex flex-col items-end gap-2.5 pointer-events-none">
        {clipboardStatus && (
          <ClipboardStatusPill
            label={clipboardStatus.label}
            totalSeconds={clipboardStatus.totalSeconds}
            copyNonce={clipboardStatus.nonce}
            onClearNow={clearClipboardNow}
            onExpire={() => setClipboardStatus(null)}
          />
        )}

        {toast && (
          <div
            className="pointer-events-auto neu-raised rounded-[16px] px-4 py-3 flex items-center gap-3"
            role={toast.sticky ? 'alert' : 'status'}
            aria-live={toast.sticky ? 'assertive' : 'polite'}
          >
            <span className="text-xs font-medium text-[var(--neu-text)]">
              {toast.message}
            </span>
            {toast.onUndo && (
              <button
                type="button"
                onClick={() => {
                  toast.onUndo?.();
                  setToast(null);
                }}
                className="neu-btn px-3 py-1 rounded-[10px] text-xs font-semibold text-[var(--neu-accent)] flex items-center gap-1"
              >
                <RotateCcw className="w-3 h-3" />
                <span>{toast.undoLabel || 'Undo'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setToast(null)}
              aria-label="Dismiss notification"
              className="text-[var(--neu-text-muted)] hover:text-[var(--neu-text)]"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>

      {rotatedKeyOverlay}

      <EntryEditorModal
        open={editorOpen}
        initialEntry={editingEntry}
        defaultCategory={defaultNewCategory}
        prefillPassword={prefillPassword}
        existingTags={allTags}
        unlockedViaRecovery={unlockedViaRecovery}
        onSave={handleSaveEntry}
        onClose={() => {
          setEditorOpen(false);
          setEditingEntry(null);
          setPrefillPassword('');
        }}
        onCopy={handleCopyWithAutoClear}
      />

      <ConfirmDialog
        open={Boolean(confirmTrashEntry)}
        destructive
        title="Move Entry to Trash?"
        description={`"${confirmTrashEntry?.title}" will be moved to Trash. You can restore it anytime from the Trash section.`}
        confirmLabel="Move to Trash"
        onCancel={() => setConfirmTrashEntry(null)}
        onConfirm={() => {
          if (confirmTrashEntry) void handleMoveToTrash(confirmTrashEntry);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteEntry)}
        destructive
        title="Delete Forever?"
        description={`"${confirmDeleteEntry?.title}" will be permanently erased and cannot be undone.`}
        confirmLabel="Delete Forever"
        onCancel={() => setConfirmDeleteEntry(null)}
        onConfirm={() => {
          if (confirmDeleteEntry) void handleDeleteForever(confirmDeleteEntry);
        }}
      />

      <ConfirmDialog
        open={confirmEmptyTrash}
        destructive
        title="Empty Trash Permanently?"
        description={`All ${trashedEntries.length} items in Trash will be permanently erased and cannot be recovered.`}
        confirmLabel="Empty Trash"
        onCancel={() => setConfirmEmptyTrash(false)}
        onConfirm={() => void handleEmptyTrash()}
      />

      <ContextMenuProvider onCopy={handleCopyWithAutoClear} />
    </div>
  );
}
