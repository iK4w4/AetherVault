import React, { useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import {
  Download,
  Eye,
  EyeOff,
  FileUp,
  KeyRound,
  Loader2,
  Moon,
  Palette,
  RefreshCw,
  Shield,
  Sun,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  changeMasterPassword,
  createEncryptedBackup,
  decryptBackupFile,
  EncryptedBackupFile,
  regenerateRecoveryKey,
} from '../utils/crypto';
import {
  import1PasswordData,
  importBitwardenData,
  importGenericCsvData,
  importProtonData,
  ImportResult,
} from '../utils/importers';
import { exportBitwardenCsv } from '../utils/exporters';
import { normalizeDomain } from '../utils/audit';

import { VaultEntry, VaultSettings } from '../types/vault';
import { MasterPasswordPrompt } from './ConfirmDialog';
import { NeuCheckbox } from './NeuCheckbox';
import { NeuSelect } from './NeuSelect';
import { StrengthMeter } from './StrengthMeter';
import { ZoomSlider } from './ZoomSlider';
import { masterPasswordProblem } from '../utils/strength';
import { useScrollFade } from './useScrollFade';
import { CLASSIC_ID, CLASSIC_SWATCH, PALETTES } from '../utils/palettes';

type ImportSource = 'bitwarden' | '1password' | 'proton' | 'generic';

const IMPORT_SOURCE_LABELS: Record<ImportSource, string> = {
  bitwarden: 'Bitwarden',
  '1password': '1Password',
  proton: 'Proton Pass',
  generic: 'LastPass / KeePassXC / Chrome / Firefox',
};

interface SettingsViewProps {
  entries: VaultEntry[];
  settings: VaultSettings;
  unlockedViaRecovery: boolean;
  onUpdateSettings: (patch: Partial<VaultSettings>) => Promise<void>;
  onImportEntries: (imported: VaultEntry[], mode: 'merge' | 'replace') => Promise<boolean>;
  onWipeVault: (secret: string) => void;
  onMasterPasswordChanged: () => void;
  onNotify: (message: string) => void;
  /** A freshly rotated recovery key is shown by App, above
   * every section: the key used to live only in this view's
   * Security tab, and clicking another section unmounted the
   * view and destroyed the only copy of a key that had
   * already replaced the old one. */
  onRecoveryKeyRotated: (key: string) => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  entries,
  settings,
  unlockedViaRecovery,
  onUpdateSettings,
  onImportEntries,
  onWipeVault,
  onMasterPasswordChanged,
  onNotify,
  onRecoveryKeyRotated,
}) => {
  const scrollFadeRef = useScrollFade<HTMLDivElement>();
  const [slotInfo, setSlotInfo] = useState<{
    password_slot: string;
    recovery_slot: string | null;
    format_version: number;
  } | null>(null);

  const refreshSlotInfo = React.useCallback(() => {
    invoke('vault_slot_info')
      .then((info) => setSlotInfo(info as typeof slotInfo))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    refreshSlotInfo();
  }, [refreshSlotInfo]);

  // The tab survives leaving Settings (App unmounts this
  // view on section change, which used to reset it to
  // Security on every visit).
  const [tab, setTabState] = useState<'security' | 'appearance' | 'backup'>(() => {
    try {
      const saved = localStorage.getItem('aethervault_settings_tab');
      return saved === 'appearance' || saved === 'backup' ? saved : 'security';
    } catch {
      return 'security';
    }
  });

  const setTab = (next: 'security' | 'appearance' | 'backup') => {
    // Sensitive field state must not sit filled in an
    // unmounted tab indefinitely: leaving a tab clears its
    // password fields and show-toggles.
    if (next !== 'security') {
      setCurrentPw('');
      setNewPw('');
      setConfirmPw('');
      setShowPws(false);
      setPwError('');
      setPwSuccess('');
    }
    if (next !== 'backup') {
      setBackupExportPw('');
      setBackupExportConfirmPw('');
      setShowBackupExportPw(false);
      setBackupRestorePw('');
      setShowBackupRestorePw(false);
      setExportPw('');
      // Import state holds PLAINTEXT secrets from another
      // manager's export (the pasted text and every parsed
      // preview item): it must not survive a tab switch any
      // more than the password fields above do.
      setPasteText('');
      setPasteMode(null);
      setImportPreview(null);
      setPendingEncryptedExport(null);
      setImportError('');
    }
    setTabState(next);
    try {
      localStorage.setItem('aethervault_settings_tab', next);
    } catch {
      // Ignore storage errors.
    }
  };
  const [currentPw, setCurrentPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [showPws, setShowPws] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);
  const [currentPwError, setCurrentPwError] = useState('');
  const [newPwError, setNewPwError] = useState('');
  const [confirmPwError, setConfirmPwError] = useState('');
  const [pwError, setPwError] = useState('');
  const [pwSuccess, setPwSuccess] = useState('');
  const [pwBusy, setPwBusy] = useState(false);

  const [askPwForRecovery, setAskPwForRecovery] = useState(false);

  const [backupExportPw, setBackupExportPw] = useState('');
  const [backupExportConfirmPw, setBackupExportConfirmPw] = useState('');
  const [showBackupExportPw, setShowBackupExportPw] = useState(false);
  const [backupExportError, setBackupExportError] = useState('');
  const [backupExportBusy, setBackupExportBusy] = useState(false);

  const [pendingBackupData, setPendingBackupData] = useState<EncryptedBackupFile | null>(null);
  const [backupRestorePw, setBackupRestorePw] = useState('');
  const [showBackupRestorePw, setShowBackupRestorePw] = useState(false);
  const [backupRestoreError, setBackupRestoreError] = useState('');
  const [backupRestoreBusy, setBackupRestoreBusy] = useState(false);
  const backupInputRef = useRef<HTMLInputElement>(null);

  const [importSource, setImportSource] = useState<ImportSource | null>(null);
  const [pasteMode, setPasteMode] = useState<ImportSource | null>(null);
  const [pasteText, setPasteText] = useState('');
  const [importPreview, setImportPreview] = useState<{
    source: ImportSource;
    items: VaultEntry[];
    skipped: string[];
  } | null>(null);
  const [skipDuplicateImports, setSkipDuplicateImports] = useState(true);
  const [importError, setImportError] = useState('');
  const [importBusy, setImportBusy] = useState(false);
  const thirdPartyInputRef = useRef<HTMLInputElement>(null);
  // Password-protected Bitwarden export waiting for its password.
  const [pendingEncryptedExport, setPendingEncryptedExport] = useState<string | null>(null);
  const [exportPw, setExportPw] = useState('');
  const [exportPwError, setExportPwError] = useState('');
  const [askPwForCsvExport, setAskPwForCsvExport] = useState(false);

  const [confirmWipe, setConfirmWipe] = useState(false);

  const handleChangeMasterPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setCurrentPwError('');
    setNewPwError('');
    setConfirmPwError('');
    setPwError('');
    setPwSuccess('');

    let hasErr = false;
    if (!unlockedViaRecovery && !currentPw) {
      setCurrentPwError('Enter your current master password.');
      hasErr = true;
    }
    if (!unlockedViaRecovery && currentPw && newPw === currentPw) {
      setNewPwError('The new password is the same as the current one.');
      hasErr = true;
    }
    if (newPw !== confirmPw) {
      setConfirmPwError('New passwords do not match.');
      hasErr = true;
    }
    if (hasErr) return;
    // Same single zxcvbn gate as vault creation.
    const problem = await masterPasswordProblem(newPw, 'New master password');
    if (problem) {
      setNewPwError(problem);
      return;
    }

    setPwBusy(true);
    try {
      await changeMasterPassword(
        unlockedViaRecovery ? '' : currentPw,
        newPw,
        unlockedViaRecovery
      );
      setCurrentPw('');
      setNewPw('');
      setConfirmPw('');
      setPwSuccess('Master password updated and vault key re-encrypted.');
      onMasterPasswordChanged();
      refreshSlotInfo();
    } catch (err) {
      setPwError(err instanceof Error ? err.message : 'Failed to change master password.');
    } finally {
      setPwBusy(false);
    }
  };

  const handleExportEncryptedBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setBackupExportError('');
    if (backupExportPw !== backupExportConfirmPw) {
      // A single-entry password here meant one typo produced
      // an unrestorable backup that still toasted success.
      setBackupExportError('Backup passwords do not match.');
      return;
    }
    const problem = await masterPasswordProblem(backupExportPw, 'Backup password');
    if (problem) {
      setBackupExportError(problem);
      return;
    }
    setBackupExportBusy(true);
    try {
      const now = Date.now();
      const backupObj = await createEncryptedBackup(backupExportPw);
      const blob = new Blob([JSON.stringify(backupObj, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aethervault-backup-${new Date().toISOString().slice(0, 10)}.aevbackup`;
      a.click();
      // Revoking immediately can cancel the download in some
      // WebView2 timings — give it a second to start.
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setBackupExportPw('');
      setBackupExportConfirmPw('');
      // The file is downloaded at this point: recording the
      // date is bookkeeping, and its failure (already toasted
      // by the save path) must not rebrand a successful
      // export as "Export failed".
      try {
        await onUpdateSettings({ lastBackupAt: now });
      } catch {
        // The backup itself is safe on disk either way.
      }
      onNotify('Encrypted backup downloaded.');
    } catch (err) {
      setBackupExportError(err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setBackupExportBusy(false);
    }
  };

  const handleBackupFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    // Same read-size guard as the lock screen's picker.
    if (file.size > 32 * 1024 * 1024) {
      setBackupRestoreError('That file is too large to be a backup (32 MB limit).');
      return;
    }
    setBackupRestoreError('');
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as EncryptedBackupFile;
      if (
        parsed.app !== 'AetherVault' ||
        (parsed.format !== 'aev-backup-v1' && parsed.format !== 'aev-backup-v2')
      ) {
        setBackupRestoreError('Not a valid AetherVault .aevbackup file.');
        return;
      }
      setPendingBackupData(parsed);
      setBackupRestorePw('');
    } catch {
      setBackupRestoreError('Could not read backup file.');
    }
  };

  const handleRestoreBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingBackupData) return;
    setBackupRestoreError('');
    setBackupRestoreBusy(true);
    try {
      const restored = await decryptBackupFile(pendingBackupData, backupRestorePw);
      const saved = await onImportEntries(restored.entries || [], 'merge');
      if (!saved) {
        setBackupRestoreError('The backup decrypted, but the entries could not be saved to the vault file.');
        return;
      }
      setPendingBackupData(null);
      setBackupRestorePw('');
      onNotify(`Restored ${restored.entries?.length || 0} entries from encrypted backup.`);
    } catch (err) {
      setBackupRestoreError(
        err instanceof Error ? err.message : 'Incorrect backup password.'
      );
    } finally {
      setBackupRestoreBusy(false);
    }
  };

  const parseThirdPartyText = (source: ImportSource, text: string) => {
    // A new parse replaces any previous preview: a stale
    // preview surviving a failed parse left a live "Confirm
    // Import" for the OLD file next to the new error.
    setImportPreview(null);
    let parsed: ImportResult;
    try {
      parsed =
        source === 'bitwarden'
          ? importBitwardenData(text)
          : source === '1password'
            ? import1PasswordData(text)
            : source === 'proton'
              ? importProtonData(text)
              : importGenericCsvData(text);
    } catch (err) {
      if (err instanceof Error && err.message === 'ENCRYPTED_BITWARDEN_EXPORT') {
        // Password-protected export: ask for its password and
        // decrypt in the backend, then re-run the importer.
        setPendingEncryptedExport(text);
        setExportPw('');
        setExportPwError('');
        setPasteMode(null);
        setPasteText('');
        return;
      }
      throw err;
    }
    if (parsed.entries.length === 0) {
      setImportError(
        parsed.skipped.length > 0
          ? `No importable entries found. Skipped: ${parsed.skipped[0]}`
          : 'No importable entries found.'
      );
      return;
    }
    setImportPreview({ source, items: parsed.entries, skipped: parsed.skipped });
    setPasteMode(null);
    setPasteText('');
  };

  const handleDecryptExport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingEncryptedExport) return;
    setExportPwError('');
    setImportBusy(true);
    let plain: string;
    try {
      plain = await invoke<string>('decrypt_bitwarden_export', {
        jsonText: pendingEncryptedExport,
        password: exportPw,
      });
    } catch (err) {
      setExportPwError(
        err instanceof Error ? err.message : 'Could not decrypt the export.'
      );
      setImportBusy(false);
      return;
    }
    setPendingEncryptedExport(null);
    setExportPw('');
    setImportBusy(false);
    // Parsing runs OUTSIDE the decrypt try: a parse failure
    // of successfully decrypted content is not a password
    // problem and must not be reported under the password
    // field.
    try {
      parseThirdPartyText('bitwarden', plain);
    } catch (err) {
      setImportError(
        err instanceof Error ? err.message : 'Could not parse the decrypted export.'
      );
    }
  };

  const downloadCsvExport = () => {
    const csv = exportBitwardenCsv(entries);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aethervault-export.csv';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    onNotify('Exported an unencrypted CSV. Keep it somewhere safe and delete it when done.');
  };

  const handleThirdPartyFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !importSource) return;
    // Same read-size guard: the generic import path parses
    // entirely in JS, so no backend cap ever applies to it.
    if (file.size > 32 * 1024 * 1024) {
      setImportError('That file is too large to import (32 MB limit).');
      return;
    }
    setImportError('');
    setImportBusy(true);
    try {
      const text = await file.text();
      parseThirdPartyText(importSource, text);
      setImportSource(null);
    } catch (err) {
      setImportError(
        err instanceof Error ? err.message : 'Could not parse the selected export file.'
      );
    } finally {
      setImportBusy(false);
    }
  };

  const handleParsePasted = () => {
    if (!pasteMode || !pasteText.trim()) return;
    setImportError('');
    try {
      parseThirdPartyText(pasteMode, pasteText);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Could not parse pasted export text.');
    }
  };

  const confirmImportPreview = async () => {
    if (!importPreview) return;
    setImportBusy(true);
    try {
      let itemsToImport = importPreview.items;
      let skippedCount = 0;
      let updateCount = 0;
      if (skipDuplicateImports) {
        // The dedupe key includes the normalized site, not just
        // title+username: the same username on two different
        // sites is not a duplicate. A match with a DIFFERENT
        // password is not silently skipped either — it imports
        // as a new entry and is reported as a possible update,
        // because dropping it could lose a rotated password.
        const keyOf = (e: VaultEntry) =>
          `${e.category}|${normalizeDomain(e.url) || e.title.trim().toLowerCase()}|${(e.username || '').trim().toLowerCase()}`;
        const existingByKey = new Map<string, VaultEntry[]>();
        // Trashed entries count too: an item that exists only
        // in the Trash must not import as a fresh duplicate.
        for (const e of entries) {
          const k = keyOf(e);
          const list = existingByKey.get(k);
          if (list) list.push(e);
          else existingByKey.set(k, [e]);
        }
        // "Exact duplicate" needs an equality that fits the
        // category: logins compare passwords, but notes,
        // cards and identities have neither username nor
        // password — the old check compared '' === '' and
        // silently dropped any same-title note or card.
        const isExactDuplicate = (m: VaultEntry, item: VaultEntry): boolean => {
          if (item.category === 'login') {
            return (m.password || '') === (item.password || '');
          }
          return (
            (m.notes || '') === (item.notes || '') &&
            (m.cardNumber || '') === (item.cardNumber || '') &&
            (m.idNumber || '') === (item.idNumber || '') &&
            (m.email || '') === (item.email || '')
          );
        };
        const filtered: VaultEntry[] = [];
        for (const item of importPreview.items) {
          const matches = existingByKey.get(keyOf(item)) || [];
          if (matches.some((m) => isExactDuplicate(m, item))) {
            skippedCount++;
            continue;
          }
          if (matches.length > 0) updateCount++;
          filtered.push(item);
          matches.push(item);
          existingByKey.set(keyOf(item), matches);
        }
        itemsToImport = filtered;
      }

      if (itemsToImport.length > 0) {
        const saved = await onImportEntries(itemsToImport, 'merge');
        if (!saved) {
          // Keep the preview open so the import can be
          // retried; the save failure itself was already
          // toasted by the save path.
          setImportError('The entries could not be saved to the vault file. The preview is still here — try again.');
          return;
        }
      }
      onNotify(
        itemsToImport.length > 0
          ? `Imported ${itemsToImport.length} ${
              itemsToImport.length === 1 ? 'entry' : 'entries'
            } from ${IMPORT_SOURCE_LABELS[importPreview.source]}${
              skippedCount > 0 ? ` (${skippedCount} exact duplicate${skippedCount === 1 ? '' : 's'} skipped)` : ''
            }${updateCount > 0 ? ` — ${updateCount} look${updateCount === 1 ? 's' : ''} like updated versions of existing entries and were imported as new entries` : ''}.`
          : `All ${skippedCount} entries were already in your vault.`
      );
      setImportPreview(null);
    } catch (err) {
      setImportError(
        err instanceof Error ? err.message : 'Could not import the selected entries.'
      );
    } finally {
      setImportBusy(false);
    }
  };

  return (
    <div ref={scrollFadeRef} className="flex-1 h-full overflow-y-auto pr-1 neu-scroll-fade">
      <div className="max-w-3xl mx-auto space-y-6 pt-3 pb-10">
        {/* Settings tabs — one section at a time, no endless
            scroll. Same segmented geometry as the theme toggle,
            stretched to the column width. */}
        <div
          className="neu-inset-sm p-1.5 rounded-[16px] grid grid-cols-3 gap-1.5"
          role="tablist"
          aria-label="Settings sections"
          onKeyDown={(e) => {
            if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(e.key)) return;
            // preventDefault: an unswallowed arrow keypress
            // also scrolls the settings column behind the tab
            // switch.
            e.preventDefault();
            const order = ['security', 'appearance', 'backup'] as const;
            const idx = order.indexOf(tab);
            const next =
              e.key === 'Home'
                ? order[0]
                : e.key === 'End'
                  ? order[order.length - 1]
                  : order[(idx + (e.key === 'ArrowRight' ? 1 : order.length - 1)) % order.length];
            setTab(next);
            document.getElementById(`settings-tab-${next}`)?.focus();
          }}
        >
          {(
            [
              { id: 'security', label: 'Security', Icon: Shield },
              { id: 'appearance', label: 'Appearance', Icon: Palette },
              { id: 'backup', label: 'Backup & Import', Icon: FileUp },
            ] as const
          ).map(({ id, label, Icon }) => (
            <button
              key={id}
              id={`settings-tab-${id}`}
              type="button"
              role="tab"
              aria-selected={tab === id}
              aria-controls={`settings-panel-${id}`}
              tabIndex={tab === id ? 0 : -1}
              onClick={() => setTab(id)}
              className={`py-2.5 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                tab === id
                  ? 'neu-raised-xs text-[var(--neu-accent)]'
                  : 'text-[var(--neu-text-muted)] hover:text-[var(--neu-text)]'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span className="truncate">{label}</span>
            </button>
          ))}
        </div>

        {/* Security Section */}
        {tab === 'security' && (
        <section id="settings-panel-security" role="tabpanel" aria-labelledby="settings-tab-security" className="neu-raised rounded-[22px] p-6 lg:p-8 space-y-6">
          <div className="flex items-center gap-3">
            <div className="neu-inset-sm w-11 h-11 rounded-[14px] flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 text-[var(--neu-accent)]" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-[var(--neu-text)]">Security</h2>
              <p className="text-xs text-[var(--neu-text-muted)]">
                Master password, recovery key, and automatic locking
              </p>
            </div>
          </div>

          <form onSubmit={handleChangeMasterPassword} className="space-y-4 pt-2">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[var(--neu-text)]">
                {unlockedViaRecovery ? 'Set New Master Password' : 'Change Master Password'}
              </h3>
              <button
                type="button"
                onClick={() => setShowPws((v) => !v)}
                className="text-xs font-medium text-[var(--neu-text-muted)] hover:text-[var(--neu-text)] flex items-center gap-1"
              >
                {showPws ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span>{showPws ? 'Hide' : 'Show'}</span>
              </button>
            </div>

            {!unlockedViaRecovery && (
              <div className="space-y-1.5">
                <label htmlFor="settings-current-pw" className="block text-xs font-medium text-[var(--neu-text-muted)]">
                  Current Master Password
                </label>
                <input
                  id="settings-current-pw"
                  type={showPws ? 'text' : 'password'}
                  value={currentPw}
                  onKeyDown={(e) => setCapsLockOn(e.getModifierState('CapsLock'))}
                  onKeyUp={(e) => setCapsLockOn(e.getModifierState('CapsLock'))}
                  onChange={(e) => {
                    setCurrentPw(e.target.value);
                    if (currentPwError) setCurrentPwError('');
                    if (pwError) setPwError('');
                    if (pwSuccess) setPwSuccess('');
                  }}
                  placeholder="Enter current master password"
                  className={`neu-input w-full rounded-[14px] px-4 py-3 text-sm ${
                    currentPwError ? 'neu-input-error' : ''
                  }`}
                />
                {currentPwError && (
                  <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                    {currentPwError}
                  </p>
                )}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label htmlFor="settings-new-pw" className="block text-xs font-medium text-[var(--neu-text-muted)]">
                  New Master Password
                </label>
                <input
                  id="settings-new-pw"
                  type={showPws ? 'text' : 'password'}
                  value={newPw}
                  onKeyDown={(e) => setCapsLockOn(e.getModifierState('CapsLock'))}
                  onKeyUp={(e) => setCapsLockOn(e.getModifierState('CapsLock'))}
                  onChange={(e) => {
                    setNewPw(e.target.value);
                    if (newPwError) setNewPwError('');
                    if (pwError) setPwError('');
                    if (pwSuccess) setPwSuccess('');
                  }}
                  placeholder="Minimum 8 characters"
                  className={`neu-input w-full rounded-[14px] px-4 py-3 text-sm ${
                    newPwError ? 'neu-input-error' : ''
                  }`}
                />
                {newPwError && (
                  <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                    {newPwError}
                  </p>
                )}
              </div>
              <div className="space-y-1.5">
                <label htmlFor="settings-confirm-pw" className="block text-xs font-medium text-[var(--neu-text-muted)]">
                  Confirm New Password
                </label>
                <input
                  id="settings-confirm-pw"
                  type={showPws ? 'text' : 'password'}
                  value={confirmPw}
                  onKeyDown={(e) => setCapsLockOn(e.getModifierState('CapsLock'))}
                  onKeyUp={(e) => setCapsLockOn(e.getModifierState('CapsLock'))}
                  onChange={(e) => {
                    setConfirmPw(e.target.value);
                    if (confirmPwError) setConfirmPwError('');
                    if (pwError) setPwError('');
                    if (pwSuccess) setPwSuccess('');
                  }}
                  placeholder="Re-enter new password"
                  className={`neu-input w-full rounded-[14px] px-4 py-3 text-sm ${
                    confirmPwError ? 'neu-input-error' : ''
                  }`}
                />
                {confirmPwError && (
                  <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                    {confirmPwError}
                  </p>
                )}
              </div>
            </div>

            {capsLockOn && (
              <p className="text-xs font-medium text-[var(--neu-warning)]">
                Caps Lock is on
              </p>
            )}

            {newPw && <StrengthMeter password={newPw} />}

            {pwError && (
              <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                {pwError}
              </p>
            )}
            {pwSuccess && (
              <p className="text-xs font-medium text-[var(--neu-success)]">{pwSuccess}</p>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={pwBusy || !newPw || !confirmPw}
                className="neu-btn-primary px-5 py-2.5 rounded-[14px] text-xs font-semibold flex items-center gap-2 whitespace-nowrap shrink-0"
              >
                {pwBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                <span>Update Master Password</span>
              </button>
            </div>
          </form>

          <div className="border-t border-[var(--neu-divider)] pt-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-[var(--neu-text)] flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-[var(--neu-accent)]" />
                  <span>Emergency Recovery Key</span>
                </h3>
                <p className="text-xs text-[var(--neu-text-muted)] mt-0.5">
                  Rotates and replaces your previous recovery key immediately.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setAskPwForRecovery(true)}
                className="neu-btn px-4 py-2.5 rounded-[14px] text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Regenerate Recovery Key</span>
              </button>
            </div>
            <p className="text-[11px] text-[var(--neu-text-muted)] leading-relaxed">
              The new key is shown above everything else and stays there
              until you confirm you've saved it — navigating away can no
              longer lose it.
            </p>
          </div>

          <div className="border-t border-[var(--neu-divider)] pt-5 grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-2">
              <label htmlFor="autolock-select" className="block text-xs font-semibold text-[var(--neu-text)]">
                Auto-Lock After Inactivity
              </label>
              <NeuSelect
                id="autolock-select"
                value={settings.autoLockMinutes}
                options={[
                  { value: 1, label: '1 minute' },
                  { value: 5, label: '5 minutes' },
                  { value: 15, label: '15 minutes' },
                  { value: 30, label: '30 minutes' },
                  { value: 0, label: 'Never (manual lock only)' },
                ]}
                onChange={(v) => void onUpdateSettings({ autoLockMinutes: Number(v) })}
              />
            </div>

            <div className="space-y-2">
              <span className="block text-xs font-semibold text-[var(--neu-text)]">
                Unlock Strength (Argon2id)
              </span>
              <p className="text-xs text-[var(--neu-text-muted)] leading-relaxed">
                {slotInfo
                  ? `Master password: ${slotInfo.password_slot}${
                      slotInfo.recovery_slot
                        ? ` · Recovery key: ${slotInfo.recovery_slot}`
                        : ''
                    } · Vault format v${slotInfo.format_version}`
                  : '…'}
              </p>
            </div>

            <div className="space-y-2">
              <label htmlFor="clipboard-select" className="block text-xs font-semibold text-[var(--neu-text)]">
                Clear Clipboard After Copy
              </label>
              <NeuSelect
                id="clipboard-select"
                value={settings.clipboardClearSeconds}
                options={[
                  { value: 10, label: '10 seconds' },
                  { value: 20, label: '20 seconds (Default)' },
                  { value: 30, label: '30 seconds' },
                  { value: 60, label: '60 seconds' },
                ]}
                onChange={(v) => void onUpdateSettings({ clipboardClearSeconds: Number(v) })}
              />
            </div>
          </div>
        </section>

        )}

        {/* Appearance Section */}
        {tab === 'appearance' && (
        <section id="settings-panel-appearance" role="tabpanel" aria-labelledby="settings-tab-appearance" className="neu-raised rounded-[22px] p-6 lg:p-8 space-y-5">
          <div className="flex items-center gap-3">
            <div className="neu-inset-sm w-11 h-11 rounded-[14px] flex items-center justify-center shrink-0">
              <Palette className="w-5 h-5 text-[var(--neu-accent)]" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-[var(--neu-text)]">Appearance</h2>
              <p className="text-xs text-[var(--neu-text-muted)]">
                Tactile surface theme and interface scale
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-2">
              <span className="block text-xs font-semibold text-[var(--neu-text)]">Theme</span>
              <div className="neu-inset-sm p-1.5 rounded-[16px] grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => void onUpdateSettings({ theme: 'light' })}
                  className={`py-2.5 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                    settings.theme === 'light'
                      ? 'neu-raised-xs text-[var(--neu-accent)]'
                      : 'text-[var(--neu-text-muted)]'
                  }`}
                >
                  <Sun className="w-3.5 h-3.5" />
                  <span>Soft Light</span>
                </button>
                <button
                  type="button"
                  onClick={() => void onUpdateSettings({ theme: 'dark' })}
                  className={`py-2.5 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                    settings.theme === 'dark'
                      ? 'neu-raised-xs text-[var(--neu-accent)]'
                      : 'text-[var(--neu-text-muted)]'
                  }`}
                >
                  <Moon className="w-3.5 h-3.5" />
                  <span>Soft Dark</span>
                </button>
              </div>
            </div>

            <ZoomSlider
              zoom={settings.zoom}
              onCommit={(z) => void onUpdateSettings({ zoom: z })}
            />
          </div>

          <div className="space-y-2">
            <span className="block text-xs font-semibold text-[var(--neu-text)]">
              Color Palette
            </span>
            <p className="text-xs text-[var(--neu-text-muted)]">
              Sixteen color stacks. Every surface, shadow and accent is
              derived from the stack, in both light and dark.
            </p>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 pt-1">
              {[
                { id: CLASSIC_ID, name: 'Classic', swatch: CLASSIC_SWATCH },
                ...PALETTES.map((p) => ({ id: p.id, name: p.name, swatch: p.slots })),
              ].map(({ id, name, swatch }) => {
                const selected = settings.palette === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => void onUpdateSettings({ palette: id })}
                    aria-pressed={selected}
                    className={`neu-raised-xs rounded-[14px] p-3 text-left space-y-2 transition-all ${
                      selected ? 'outline-2 outline-[var(--neu-accent)] -outline-offset-2' : ''
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className="block h-2.5 rounded-full"
                      style={{
                        background: `linear-gradient(90deg, ${swatch.join(', ')})`,
                      }}
                    />
                    <span
                      className={`block text-xs font-semibold truncate ${
                        selected ? 'text-[var(--neu-accent)]' : 'text-[var(--neu-text)]'
                      }`}
                    >
                      {name}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </section>
        )}

        {/* Backup & Import/Export Section */}
        {tab === 'backup' && (
        <section id="settings-panel-backup" role="tabpanel" aria-labelledby="settings-tab-backup" className="neu-raised rounded-[22px] p-6 lg:p-8 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="neu-inset-sm w-11 h-11 rounded-[14px] flex items-center justify-center shrink-0">
                <FileUp className="w-5 h-5 text-[var(--neu-accent)]" />
              </div>
              <div>
                <h2 className="text-lg font-semibold text-[var(--neu-text)]">
                  Backup & Import
                </h2>
                <p className="text-xs text-[var(--neu-text-muted)]">
                  Encrypted offline backups and migration from other password managers
                </p>
              </div>
            </div>
            {settings.lastBackupAt && (
              <span className="text-xs text-[var(--neu-text-muted)] font-mono">
                Last backup: {new Date(settings.lastBackupAt).toLocaleDateString()}
              </span>
            )}
          </div>

          <form onSubmit={handleExportEncryptedBackup} className="space-y-3">
            <h3 className="text-sm font-semibold text-[var(--neu-text)]">
              Export Encrypted Backup (.aevbackup)
            </h3>
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <input
                  type={showBackupExportPw ? 'text' : 'password'}
                  value={backupExportPw}
                  onChange={(e) => {
                    setBackupExportPw(e.target.value);
                    setBackupExportError('');
                  }}
                  placeholder="Choose backup encryption password"
                  className={`neu-input w-full rounded-[14px] px-4 py-2.5 pr-10 text-sm ${
                    backupExportError ? 'neu-input-error' : ''
                  }`}
                />
                <button
                  type="button"
                  onClick={() => setShowBackupExportPw((v) => !v)}
                  aria-label={showBackupExportPw ? 'Hide backup password' : 'Show backup password'}
                  className="absolute right-2 top-1/2 -translate-y-1/2 w-8 h-8 rounded-[10px] flex items-center justify-center text-[var(--neu-text-muted)]"
                >
                  {showBackupExportPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <button
                type="submit"
                disabled={backupExportBusy || !backupExportPw || !backupExportConfirmPw}
                className="neu-btn px-5 py-2.5 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
              >
                {backupExportBusy ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Download className="w-4 h-4 text-[var(--neu-accent)]" />
                )}
                <span>Export Backup</span>
              </button>
            </div>
            <input
              type={showBackupExportPw ? 'text' : 'password'}
              value={backupExportConfirmPw}
              onChange={(e) => {
                setBackupExportConfirmPw(e.target.value);
                setBackupExportError('');
              }}
              placeholder="Confirm backup password"
              autoComplete="new-password"
              className="neu-input w-full rounded-[14px] px-4 py-2.5 text-sm"
            />
            {backupExportError && (
              <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                {backupExportError}
              </p>
            )}
          </form>

          <div className="border-t border-[var(--neu-divider)] pt-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-[var(--neu-text)]">
                  Restore Encrypted Backup
                </h3>
                <p className="text-xs text-[var(--neu-text-muted)]">
                  Decrypts and merges entries from a previous .aevbackup file
                </p>
              </div>
              <input
                ref={backupInputRef}
                type="file"
                accept=".aevbackup,.json"
                onChange={handleBackupFileSelected}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => backupInputRef.current?.click()}
                className="neu-btn px-4 py-2.5 rounded-[14px] text-xs font-semibold flex items-center gap-2 whitespace-nowrap shrink-0"
              >
                <Upload className="w-4 h-4 text-[var(--neu-accent)]" />
                <span>Choose .aevbackup File</span>
              </button>
            </div>

            {pendingBackupData && (
              <form onSubmit={handleRestoreBackup} className="neu-inset-sm rounded-[16px] p-4 space-y-3">
                <div className="text-xs font-medium text-[var(--neu-text)]">
                  Backup from{' '}
                  {Number.isNaN(Date.parse(pendingBackupData.exportedAt))
                    ? 'an unknown date'
                    : new Date(pendingBackupData.exportedAt).toLocaleString()}{' '}
                  — enter backup password:
                </div>
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <div className="relative flex-1">
                    <input
                      type={showBackupRestorePw ? 'text' : 'password'}
                      value={backupRestorePw}
                      onChange={(e) => {
                        setBackupRestorePw(e.target.value);
                        setBackupRestoreError('');
                      }}
                      placeholder="Backup password"
                      className={`neu-input w-full rounded-[14px] px-3.5 py-2.5 pr-9 text-sm ${
                        backupRestoreError ? 'neu-input-error' : ''
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowBackupRestorePw((v) => !v)}
                      aria-label={showBackupRestorePw ? 'Hide backup password' : 'Show backup password'}
                      className="absolute right-1.5 top-1/2 -translate-y-1/2 w-7 h-7 rounded-[9px] flex items-center justify-center text-[var(--neu-text-muted)]"
                    >
                      {showBackupRestorePw ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                  <button
                    type="submit"
                    disabled={backupRestoreBusy || !backupRestorePw}
                    className="neu-btn-primary px-4 py-2.5 rounded-[14px] text-xs font-semibold whitespace-nowrap shrink-0"
                  >
                    {backupRestoreBusy ? 'Decrypting...' : 'Restore Entries'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingBackupData(null);
                      setBackupRestorePw('');
                      setBackupRestoreError('');
                    }}
                    className="neu-btn px-3 py-2.5 rounded-[14px] text-xs font-medium"
                  >
                    Cancel
                  </button>
                </div>
                {backupRestoreError && (
                  <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                    {backupRestoreError}
                  </p>
                )}
              </form>
            )}
            {!pendingBackupData && backupRestoreError && (
              <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                {backupRestoreError}
              </p>
            )}
          </div>

          <div className="border-t border-[var(--neu-divider)] pt-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-[var(--neu-text)]">
                Import from another password manager
              </h3>
              <div className="flex items-center gap-3 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setPasteMode(pasteMode === 'bitwarden' ? null : 'bitwarden');
                    setImportError('');
                  }}
                  className="text-[var(--neu-accent)] hover:underline font-medium"
                >
                  Paste Bitwarden text
                </button>
                <span aria-hidden="true" className="text-[var(--neu-text-subtle)]">·</span>
                <button
                  type="button"
                  onClick={() => {
                    setPasteMode(pasteMode === '1password' ? null : '1password');
                    setImportError('');
                  }}
                  className="text-[var(--neu-accent)] hover:underline font-medium"
                >
                  Paste 1Password text
                </button>
                <span aria-hidden="true" className="text-[var(--neu-text-subtle)]">·</span>
                <button
                  type="button"
                  onClick={() => {
                    setPasteMode(pasteMode === 'proton' ? null : 'proton');
                    setImportError('');
                  }}
                  className="text-[var(--neu-accent)] hover:underline font-medium"
                >
                  Paste Proton text
                </button>
                <span aria-hidden="true" className="text-[var(--neu-text-subtle)]">·</span>
                <button
                  type="button"
                  onClick={() => {
                    setPasteMode(pasteMode === 'generic' ? null : 'generic');
                    setImportError('');
                  }}
                  className="text-[var(--neu-accent)] hover:underline font-medium"
                >
                  Paste CSV text
                </button>
              </div>
            </div>

            <input
              ref={thirdPartyInputRef}
              type="file"
              accept=".json,.csv,.1pux"
              onChange={handleThirdPartyFile}
              className="hidden"
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                disabled={importBusy}
                onClick={() => {
                  setImportSource('bitwarden');
                  setImportError('');
                  thirdPartyInputRef.current?.click();
                }}
                className="neu-btn px-4 py-3 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-2"
              >
                <Upload className="w-4 h-4 text-[var(--neu-accent)]" />
                <span>Upload Bitwarden (JSON / CSV)</span>
              </button>
              <button
                type="button"
                disabled={importBusy}
                onClick={() => {
                  setImportSource('1password');
                  setImportError('');
                  thirdPartyInputRef.current?.click();
                }}
                className="neu-btn px-4 py-3 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-2"
              >
                <Upload className="w-4 h-4 text-[var(--neu-accent)]" />
                <span>Upload 1Password (JSON / CSV)</span>
              </button>
              <button
                type="button"
                disabled={importBusy}
                onClick={() => {
                  setImportSource('proton');
                  setImportError('');
                  thirdPartyInputRef.current?.click();
                }}
                className="neu-btn px-4 py-3 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-2"
              >
                <Upload className="w-4 h-4 text-[var(--neu-accent)]" />
                <span>Upload Proton Pass (JSON)</span>
              </button>
              <button
                type="button"
                disabled={importBusy}
                onClick={() => {
                  setImportSource('generic');
                  setImportError('');
                  thirdPartyInputRef.current?.click();
                }}
                className="neu-btn px-4 py-3 rounded-[14px] text-xs font-semibold flex items-center justify-center gap-2"
              >
                <Upload className="w-4 h-4 text-[var(--neu-accent)]" />
                <span>Upload LastPass / KeePassXC / Chrome / Firefox (CSV)</span>
              </button>
            </div>

            {pasteMode && (
              <div className="neu-inset-sm rounded-[16px] p-4 space-y-3">
                <div className="text-xs font-semibold text-[var(--neu-text)]">
                  Paste {IMPORT_SOURCE_LABELS[pasteMode]} JSON or CSV export
                </div>
                <textarea
                  rows={4}
                  value={pasteText}
                  onChange={(e) => setPasteText(e.target.value)}
                  placeholder="Paste exported JSON or CSV contents here..."
                  spellCheck={false}
                  autoComplete="off"
                  className="neu-input w-full rounded-[14px] p-3 font-mono text-xs"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setPasteMode(null);
                      setPasteText('');
                    }}
                    className="neu-btn px-3.5 py-1.5 rounded-[10px] text-xs font-medium"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={!pasteText.trim()}
                    onClick={handleParsePasted}
                    className="neu-btn-primary px-4 py-1.5 rounded-[10px] text-xs font-semibold"
                  >
                    Preview Import
                  </button>
                </div>
              </div>
            )}

            {importPreview && (
              <div className="neu-inset-sm rounded-[16px] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="text-xs space-y-0.5">
                    <div className="font-semibold text-[var(--neu-text)]">
                      Ready to import {importPreview.items.length} items from{' '}
                      {IMPORT_SOURCE_LABELS[importPreview.source]}
                    </div>
                    <div className="text-[var(--neu-text-muted)]">
                      Logins: {importPreview.items.filter((i) => i.category === 'login').length} · Cards:{' '}
                      {importPreview.items.filter((i) => i.category === 'card').length} · Notes:{' '}
                      {importPreview.items.filter((i) => i.category === 'note').length} · Identities:{' '}
                      {importPreview.items.filter((i) => i.category === 'identity').length}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setImportPreview(null)}
                      disabled={importBusy}
                      className="neu-btn px-3.5 py-2 rounded-[14px] text-xs font-medium"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={confirmImportPreview}
                      disabled={importBusy}
                      className="neu-btn-primary px-4 py-2 rounded-[14px] text-xs font-semibold"
                    >
                      {importBusy ? 'Importing...' : 'Confirm Import'}
                    </button>
                  </div>
                </div>
                <NeuCheckbox
                  checked={skipDuplicateImports}
                  onChange={setSkipDuplicateImports}
                  label="Skip exact duplicates (same site, username and password)"
                />
                {importPreview.skipped.length > 0 && (
                  <div className="text-xs text-[var(--neu-text-muted)] space-y-1">
                    <div className="font-semibold text-[var(--neu-text)]">
                      {importPreview.skipped.length} item{importPreview.skipped.length === 1 ? '' : 's'} could not be imported:
                    </div>
                    <ul className="list-disc pl-4 space-y-0.5">
                      {importPreview.skipped.slice(0, 5).map((s, i) => (
                        <li key={`${i}-${s}`}>{s}</li>
                      ))}
                      {importPreview.skipped.length > 5 && (
                        <li>…and {importPreview.skipped.length - 5} more.</li>
                      )}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {pendingEncryptedExport && (
              <form onSubmit={handleDecryptExport} className="neu-inset-sm rounded-[16px] p-4 space-y-3">
                <div className="text-xs space-y-0.5">
                  <div className="font-semibold text-[var(--neu-text)]">
                    This Bitwarden export is password-protected
                  </div>
                  <div className="text-[var(--neu-text-muted)]">
                    Enter the password you set when exporting. It is only used to
                    decrypt the file on this device.
                  </div>
                </div>
                <input
                  type="password"
                  value={exportPw}
                  onChange={(e) => setExportPw(e.target.value)}
                  placeholder="Export password"
                  autoComplete="off"
                  className="neu-input w-full rounded-[14px] p-3 text-sm"
                />
                {exportPwError && (
                  <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                    {exportPwError}
                  </p>
                )}
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setPendingEncryptedExport(null);
                      setExportPw('');
                    }}
                    className="neu-btn px-3.5 py-1.5 rounded-[10px] text-xs font-medium"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={importBusy || !exportPw}
                    className="neu-btn-primary px-4 py-1.5 rounded-[10px] text-xs font-semibold"
                  >
                    {importBusy ? 'Decrypting...' : 'Decrypt & Preview'}
                  </button>
                </div>
              </form>
            )}

            {importError && (
              <p className="text-xs font-medium text-[var(--neu-danger)]" role="alert">
                {importError}
              </p>
            )}
          </div>

          <div className="border-t border-[var(--neu-divider)] pt-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-[var(--neu-text)]">
                  Export unencrypted CSV
                </h3>
                <p className="text-xs text-[var(--neu-text-muted)] mt-0.5">
                  A plain-text Bitwarden-format CSV of every entry — readable by
                  anyone who gets the file. For moving to another password
                  manager; delete it as soon as you're done. The format can't
                  carry everything: only the first tag, and no card PINs,
                  password history, or hidden-field masking; custom fields
                  are written as one "label: value" line each, so a label
                  containing ": " or a value containing line breaks won't
                  survive a re-import intact — use an encrypted
                  backup above for a complete copy.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setAskPwForCsvExport(true)}
                className="neu-btn px-4 py-2.5 rounded-[14px] text-xs font-semibold flex items-center gap-1.5 shrink-0"
              >
                <FileUp className="w-3.5 h-3.5" />
                <span>Export CSV…</span>
              </button>
            </div>
          </div>

          <div className="border-t border-[var(--neu-divider)] pt-5 flex flex-wrap items-center justify-end gap-3">
            <button
              type="button"
              onClick={() => setConfirmWipe(true)}
              className="neu-btn px-4 py-2.5 rounded-[14px] text-xs font-semibold flex items-center gap-1.5"
              style={{ color: 'var(--neu-danger)' }}
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Erase Local Vault</span>
            </button>
          </div>
        </section>
        )}
      </div>

      <MasterPasswordPrompt
        open={askPwForCsvExport}
        title="Verify Master Password"
        description="Confirm your master password before exporting every entry as an unencrypted CSV file."
        actionLabel="Export CSV"
        allowRecoveryFallback={unlockedViaRecovery}
        onCancel={() => setAskPwForCsvExport(false)}
        onVerified={async () => {
          setAskPwForCsvExport(false);
          downloadCsvExport();
        }}
      />

      <MasterPasswordPrompt
        open={askPwForRecovery}
        title="Verify Master Password"
        description="Confirm your master password before generating a new recovery key."
        actionLabel="Generate Key"
        allowRecoveryFallback={unlockedViaRecovery}
        onCancel={() => setAskPwForRecovery(false)}
        onVerified={async () => {
          const key = await regenerateRecoveryKey();
          setAskPwForRecovery(false);
          refreshSlotInfo();
          onRecoveryKeyRotated(key);
        }}
      />

      <MasterPasswordPrompt
        open={confirmWipe}
        title="Erase Local Vault?"
        description="This permanently deletes all encrypted entries and keys stored on this device. Export a backup first if you want to keep your data. The backend verifies this credential again before erasing."
        actionLabel="Erase Everything"
        allowRecoveryFallback={unlockedViaRecovery}
        onCancel={() => setConfirmWipe(false)}
        onVerified={async (secret) => {
          setConfirmWipe(false);
          onWipeVault(secret);
        }}
      />
    </div>
  );
};
