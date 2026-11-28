/**
 * Browser-download helpers, shared by the lock screen and
 * Settings (the recovery-key file builder lived in both with
 * divergent copy — "Created:" in one, "Rotated:" in the
 * other — and the object-URL boilerplate was pasted 4 times).
 */

export function downloadTextFile(filename: string, text: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  // Revoking immediately can cancel the download in some
  // WebView2 timings — give it a second to start.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** The recovery-key .txt content: one builder for both the
 * vault-creation flow and the rotation flow; only the verb
 * differs. */
export function buildRecoveryKeyText(key: string, when: 'Created' | 'Rotated'): string {
  return [
    'AetherVault Emergency Recovery Key',
    '===================================',
    '',
    'Store this key offline in a safe place (printed or hardware-backed).',
    'It replaces any previous recovery key for this local vault.',
    '',
    `Recovery Key: ${key}`,
    `${when}: ${new Date().toISOString()}`,
  ].join('\n');
}

export function downloadRecoveryKeyFile(key: string, when: 'Created' | 'Rotated'): void {
  downloadTextFile('aethervault-recovery-key.txt', buildRecoveryKeyText(key, when));
}
