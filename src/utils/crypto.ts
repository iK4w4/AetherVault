import { invoke } from '@tauri-apps/api/core';
import { VaultPayload, VaultSettings } from '../types/vault';

export const DEFAULT_SETTINGS: VaultSettings = {
  theme: 'light',
  palette: 'classic',
  zoom: 1,
  autoLockMinutes: 5,
  clipboardClearSeconds: 20,
};

/**
 * Thin invoke wrapper: Rust commands throw plain strings on error, so
 * rethrow as Error to keep every existing `err instanceof Error` call site
 * surfacing the real backend message.
 */
async function invokeCmd<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (err) {
    if (err instanceof Error) throw err;
    throw new Error(typeof err === 'string' ? err : 'Vault operation failed.');
  }
}

export function formatRecoveryKeyInput(raw: string): string {
  const upper = raw.toUpperCase();
  const clean = upper.replace(/[^A-Z0-9]/g, '');
  if (!clean) return '';
  if (clean === 'A' || clean === 'AE' || clean === 'AEV') {
    return clean;
  }
  const hasPrefix =
    upper.trimStart().startsWith('AEV-') ||
    clean.length > 24 ||
    (clean.startsWith('AEV') && clean.length !== 24);
  const body = hasPrefix && clean.startsWith('AEV') ? clean.slice(3) : clean;
  const chunks = body.slice(0, 24).match(/.{1,4}/g) || [];
  return chunks.length > 0 ? `AEV-${chunks.join('-')}` : '';
}

export async function hasLocalVaultAsync(): Promise<boolean> {
  return invokeCmd<boolean>('vault_exists');
}

export async function createNewVault(
  masterPassword: string,
  initialPayload: VaultPayload
): Promise<{ recoveryKey: string }> {
  const { recovery_key } = await invokeCmd<{ recovery_key: string }>('create_vault', {
    password: masterPassword,
  });
  try {
    await invokeCmd('save_vault', { payload: initialPayload });
  } catch (err) {
    // Creation is two steps on the backend: if the initial payload
    // never lands, the vault on disk is the empty default — and its
    // recovery key was never shown. Erase it so the user can retry
    // instead of being stranded with an unusable vault.
    try {
      // erase_vault REQUIRES the credential (the backend
      // verifies it, throttled, before erasing). Calling it
      // with no arguments always rejected, which made this
      // rollback dead code — the stranded vault stayed.
      await invokeCmd('erase_vault', { secret: masterPassword });
    } catch {
      // Best effort only; the original error is the one to surface.
    }
    throw err;
  }
  return { recoveryKey: recovery_key };
}

export interface UnlockResult {
  payload: VaultPayload;
  /** One-time backend note (e.g. the vault file was upgraded to
   * the current format at this unlock); null when nothing to say. */
  notice: string | null;
}

export async function unlockVaultWithPassword(
  masterPassword: string
): Promise<UnlockResult> {
  const res = await invokeCmd<{ payload: VaultPayload; notice: string | null }>(
    'unlock_vault',
    { password: masterPassword }
  );
  return { payload: res.payload, notice: res.notice ?? null };
}

export async function unlockVaultWithRecoveryKey(
  recoveryKeyInput: string
): Promise<UnlockResult> {
  const res = await invokeCmd<{ payload: VaultPayload; notice: string | null }>(
    'unlock_with_recovery_key',
    { key: recoveryKeyInput }
  );
  return { payload: res.payload, notice: res.notice ?? null };
}

/** Unlock-throttle state for the lock screen's countdown. */
export interface ThrottleStatus {
  failed_attempts: number;
  locked_until_unix: number;
  remaining_secs: number;
}

export async function getThrottleStatus(): Promise<ThrottleStatus> {
  return invokeCmd<ThrottleStatus>('throttle_status');
}

export async function verifyMasterPassword(masterPassword: string): Promise<boolean> {
  return invokeCmd<boolean>('verify_master_password', { password: masterPassword });
}

export async function verifyRecoveryKey(recoveryKeyInput: string): Promise<boolean> {
  return invokeCmd<boolean>('verify_recovery_key', { key: recoveryKeyInput });
}

export async function persistVaultPayload(payload: VaultPayload): Promise<void> {
  await invokeCmd('save_vault', { payload });
}

export async function changeMasterPassword(
  currentPassword: string,
  newMasterPassword: string,
  viaRecovery: boolean
): Promise<void> {
  await invokeCmd('change_password', {
    current: currentPassword,
    newPassword: newMasterPassword,
    viaRecovery: viaRecovery,
  });
}

export async function regenerateRecoveryKey(): Promise<string> {
  return invokeCmd<string>('regenerate_recovery_key');
}

export interface EncryptedBackupFile {
  app: 'AetherVault';
  format: 'aev-backup-v1' | 'aev-backup-v2';
  exportedAt: string;
  salt: string;
  iv: string;
  ciphertext: string;
  /** v2 only: the Argon2id parameters stored with the file. */
  kdf?: { mKib: number; t: number; p: number };
}

/**
 * Exports the session's last-saved vault via the Rust backend. The backup
 * password encrypts the vault in Rust; the returned JSON string is parsed
 * into the same EncryptedBackupFile shape the UI already handles.
 */
export async function createEncryptedBackup(
  backupPassword: string
): Promise<EncryptedBackupFile> {
  const json = await invokeCmd<string>('export_backup', { password: backupPassword });
  return JSON.parse(json) as EncryptedBackupFile;
}

export async function decryptBackupFile(
  backup: EncryptedBackupFile,
  backupPassword: string
): Promise<VaultPayload> {
  if (
    backup.app !== 'AetherVault' ||
    (backup.format !== 'aev-backup-v1' && backup.format !== 'aev-backup-v2') ||
    !backup.salt ||
    !backup.iv ||
    !backup.ciphertext
  ) {
    throw new Error('Unsupported or malformed backup file format.');
  }
  const payload = await invokeCmd<VaultPayload>('import_backup', {
    backupJson: JSON.stringify(backup),
    password: backupPassword,
  });
  if (!payload || !Array.isArray(payload.entries)) {
    throw new Error('Invalid vault payload inside backup.');
  }
  // Coerce the array-shaped fields before this payload is
  // written into a new vault or merged: an older or hand-built
  // backup can carry entries whose tags/customFields/
  // passwordHistory are missing or not arrays, and the vault
  // file would persist that shape verbatim. The coercion goes
  // one level in as well: non-object ITEMS inside those
  // arrays are dropped, and settings only spreads when it is
  // a plain object — spreading a string or array would smear
  // its indices in as settings keys. (The unlock path's
  // deeper per-field normalization still runs on top.)
  const isRecord = (v: unknown): v is Record<string, unknown> =>
    typeof v === 'object' && v !== null && !Array.isArray(v);
  // Non-object ELEMENTS of entries itself are dropped, not
  // coerced: spreading a string smeared its characters in as
  // indexed keys and spreading null produced an empty object —
  // both became phantom entries with no title or category
  // that then got persisted into the vault.
  const entries = payload.entries.filter(isRecord).map((e) => ({
    ...e,
    tags: Array.isArray(e?.tags) ? e.tags : [],
    customFields: Array.isArray(e?.customFields) ? e.customFields.filter(isRecord) : [],
    passwordHistory: Array.isArray(e?.passwordHistory)
      ? e.passwordHistory.filter(isRecord)
      : [],
  }));
  return {
    entries,
    settings: { ...DEFAULT_SETTINGS, ...(isRecord(payload.settings) ? payload.settings : {}) },
  };
}

export async function clearLocalVault(secret: string): Promise<void> {
  // The backend verifies the credential (throttled) before it
  // erases anything — the prompt alone is not the gate.
  await invokeCmd('erase_vault', { secret });
}
