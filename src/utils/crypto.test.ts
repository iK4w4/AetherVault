import { describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { decryptBackupFile, EncryptedBackupFile } from './crypto';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (command: string) => {
    if (command === 'import_backup') {
      return {
        entries: [
          {
            id: 'ok1',
            category: 'login',
            title: 'Real Entry',
            favorite: false,
            tags: ['t'],
            notes: '',
            customFields: [],
            createdAt: 1,
            updatedAt: 1,
          },
          null,
          'a string is not an entry',
          42,
          ['an', 'array'],
        ],
        settings: { theme: 'dark' },
      };
    }
    throw new Error(`unexpected command ${command}`);
  }),
}));

const backup: EncryptedBackupFile = {
  app: 'AetherVault',
  format: 'aev-backup-v2',
  exportedAt: '2026-01-01T00:00:00.000Z',
  salt: 'c2FsdA==',
  iv: 'aXY=',
  ciphertext: 'Y2lwaGVy',
};

describe('decryptBackupFile', () => {
  it('drops non-object entry elements instead of persisting phantom entries', async () => {
    void vi.mocked(invoke);
    const payload = await decryptBackupFile(backup, 'pw');
    expect(payload.entries).toHaveLength(1);
    expect(payload.entries[0].title).toBe('Real Entry');
    expect(payload.settings.theme).toBe('dark');
  });
});
