import { describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { generateTotpCode, isValidTotpSecret, parseTotpInput } from './totp';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async () => ({ code: '123456', remaining_secs: 10, step: 41 })),
}));

describe('parseTotpInput', () => {
  it('parses a standard otpauth URI', () => {
    const p = parseTotpInput('otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60');
    expect(p.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(p.digits).toBe(8);
    expect(p.period).toBe(60);
    expect(p.counterBased).toBeUndefined();
  });

  it('flags counter-based (HOTP) URIs instead of pretending the secret is empty', () => {
    const p = parseTotpInput('otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1');
    expect(p.counterBased).toBe(true);
    expect(isValidTotpSecret('otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1')).toBe(false);
  });

  it('rejects a non-integer digits parameter back to 6', () => {
    // The 1.0.9 bug class: digits=7.5 must not downgrade or
    // round — it is broken input and falls back to 6.
    const p = parseTotpInput('otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=7.5');
    expect(p.digits).toBe(6);
  });

  it('accepts a bare base32 secret', () => {
    const p = parseTotpInput('JBSWY3DPEHPK3PXP');
    expect(p.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(isValidTotpSecret('JBSWY3DPEHPK3PXP')).toBe(true);
    expect(isValidTotpSecret('not a secret!!')).toBe(false);
  });
});

describe('isValidTotpSecret — Steam secrets', () => {
  it('accepts a base32 Steam secret via steam:// and otpauth://steam', () => {
    expect(isValidTotpSecret('steam://63BEDWCQZKTQWPESARIERL5DTTQFCJTK')).toBe(true);
    expect(
      isValidTotpSecret('otpauth://steam/Steam?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK')
    ).toBe(true);
  });

  it('accepts a base64 Steam shared secret (the shape Steam itself issues)', () => {
    // Base64 of bytes 0..19 — the old base32-only validation
    // rejected every real Steam shared secret in the editor.
    const shared = 'AAECAwQFBgcICQoLDA0ODxAREhM=';
    expect(isValidTotpSecret(`steam://${shared}`)).toBe(true);
    expect(isValidTotpSecret(`otpauth://steam/Steam?secret=${shared}`)).toBe(true);
  });

  it('still rejects too-short Steam secrets in either encoding', () => {
    expect(isValidTotpSecret('steam://QUJD')).toBe(false); // base64 "ABC", 3 bytes
    expect(isValidTotpSecret('steam://JBSWY3DP')).toBe(false); // base32, 5 bytes
    expect(isValidTotpSecret('steam://')).toBe(false);
  });
});

describe('generateTotpCode caller defaults', () => {
  it('honors the caller period/digits for a bare secret (they used to be dead)', async () => {
    const mockInvoke = vi.mocked(invoke);
    mockInvoke.mockClear();
    await generateTotpCode('JBSWY3DPEHPK3PXP', 60, 8);
    expect(mockInvoke).toHaveBeenCalledWith(
      'totp_code',
      expect.objectContaining({ period: 60, digits: 8 })
    );
  });

  it('URI-specified period/digits win over caller defaults', async () => {
    const mockInvoke = vi.mocked(invoke);
    mockInvoke.mockClear();
    await generateTotpCode(
      'otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=45&digits=7',
      60,
      8
    );
    expect(mockInvoke).toHaveBeenCalledWith(
      'totp_code',
      expect.objectContaining({ period: 45, digits: 7 })
    );
  });
});
