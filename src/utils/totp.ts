import { invoke } from '@tauri-apps/api/core';

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

export interface ParsedTotpUri {
  secret: string;
  period: number;
  digits: number;
  algorithm: TotpAlgorithm;
  /** Steam Guard: 5-character codes from the Steam alphabet. */
  steam: boolean;
  /** True for otpauth://hotp URIs: counter-based codes are
   * not supported (no counter is stored), and the empty
   * secret in that parse must not be reported as one. */
  counterBased?: boolean;
  /** True when an otpauth URI actually carried the parameter
   * (so generateTotpCode can tell a URI-specified value from
   * the built-in fallback and honor caller defaults). */
  periodSpecified?: boolean;
  digitsSpecified?: boolean;
}

function normalizeAlgorithm(raw?: string | null): TotpAlgorithm {
  const upper = (raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (upper === 'SHA256') return 'SHA-256';
  if (upper === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

export function parseTotpInput(input: string): ParsedTotpUri {
  const trimmed = input.trim();
  if (trimmed.toLowerCase().startsWith('steam://')) {
    return {
      secret: cleanTotpSecret(trimmed.slice('steam://'.length)),
      period: 30,
      digits: 5,
      algorithm: 'SHA-1',
      steam: true,
    };
  }
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const url = new URL(trimmed);
      const host = url.hostname.toLowerCase();
      if (host === 'hotp') {
        return { secret: '', period: 30, digits: 6, algorithm: 'SHA-1', steam: false, counterBased: true };
      }
      const secret = url.searchParams.get('secret') || '';
      if (host === 'steam') {
        return {
          secret: cleanTotpSecret(secret),
          period: 30,
          digits: 5,
          algorithm: 'SHA-1',
          steam: true,
        };
      }
      const rawPeriod = Math.floor(Number(url.searchParams.get('period')) || 30);
      const period = rawPeriod >= 5 && rawPeriod <= 300 ? rawPeriod : 30;
      const rawDigits = Number(url.searchParams.get('digits'));
      // Whole numbers only: digits=7.5 is broken input, not a
      // request for 7 or 8 digits.
      const digits =
        Number.isInteger(rawDigits) && rawDigits >= 6 && rawDigits <= 8
          ? rawDigits
          : 6;
      const algorithm = normalizeAlgorithm(url.searchParams.get('algorithm'));
      return {
        secret: cleanTotpSecret(secret),
        period,
        digits,
        algorithm,
        steam: false,
        periodSpecified: url.searchParams.has('period'),
        digitsSpecified: url.searchParams.has('digits'),
      };
    } catch {
      return { secret: '', period: 30, digits: 6, algorithm: 'SHA-1', steam: false };
    }
  }
  return {
    secret: cleanTotpSecret(trimmed),
    period: 30,
    digits: 6,
    algorithm: 'SHA-1',
    steam: false,
  };
}

export function cleanTotpSecret(secret: string): string {
  // Same parse-time cleanup as the Rust backend: drop spaces and
  // hyphens, uppercase, and map the classic confusables
  // 0→O, 1→L, 8→B. The stored value is never rewritten — this
  // only shapes what validation and display see.
  return secret
    .replace(/[\s-]+/g, '')
    .replace(/=+$/, '')
    .toUpperCase()
    .replace(/0/g, 'O')
    .replace(/1/g, 'L')
    .replace(/8/g, 'B');
}

/**
 * What gets stored is what the user pasted — verbatim (trimmed).
 * Re-synthesizing a URI here used to throw away the issuer and
 * account label of every non-default URI on every save.
 */
export function formatTotpStorage(input: string): string {
  return input.trim();
}

/** Bytes a base32 string decodes to (padding bits are dropped, as in RFC 4648). */
export function decodedSecretBytes(secret: string): number {
  return Math.floor((secret.length * 5) / 8);
}

/** The RAW secret of a Steam input (steam:// remainder or the
 * secret param of an otpauth://steam URI), uncleaned: real
 * Steam shared secrets are base64, and cleanTotpSecret would
 * destroy them (uppercasing, confusable mapping, padding
 * strip) before validation ever saw them. */
function rawSteamSecret(input: string): string | null {
  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('steam://')) return trimmed.slice('steam://'.length).trim();
  if (lower.startsWith('otpauth://')) {
    try {
      const url = new URL(trimmed);
      if (url.hostname.toLowerCase() === 'steam') {
        return (url.searchParams.get('secret') || '').trim();
      }
    } catch {
      return null;
    }
  }
  return null;
}

function isValidBase32Secret(secret: string): boolean {
  if (!/^[A-Z2-7]+$/.test(secret)) return false;
  // Base32 can only encode 0, 2, 4, 5 or 7 leftover bits per 8 characters.
  const remainder = secret.length % 8;
  if (remainder === 1 || remainder === 3 || remainder === 6) return false;
  // Mirrors the Rust backend: at least 10 decoded bytes (80 bits).
  return decodedSecretBytes(secret) >= 10;
}

export function isValidTotpSecret(input: string): boolean {
  const parsed = parseTotpInput(input);
  if (parsed.counterBased) return false;
  if (parsed.steam) {
    // Steam secrets come in two shapes: base32 (what the
    // backend's Steam path decodes) and base64 (the shared
    // secret Steam itself issues). The old base32-only check
    // rejected every base64 Steam secret at the editor, so a
    // working Steam Guard entry could not even be saved.
    if (isValidBase32Secret(parsed.secret)) return true;
    const raw = (rawSteamSecret(input) ?? '').replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(raw) && raw.length % 4 !== 1) {
      const padding = raw.endsWith('==') ? 2 : raw.endsWith('=') ? 1 : 0;
      const bytes = Math.floor((raw.length * 3) / 4) - padding;
      return bytes >= 10;
    }
    return false;
  }
  return isValidBase32Secret(parsed.secret);
}

export function getTotpCountdown(period = 30, nowMs = Date.now()): {
  remaining: number;
  progress: number;
} {
  const epochSeconds = Math.floor(nowMs / 1000);
  const elapsed = epochSeconds % period;
  const remaining = period - elapsed;
  const progress = remaining / period;
  return { remaining, progress };
}

export interface TotpCodeResult {
  code: string;
  /** Seconds left in the code's window, from the SAME clock
   * sample the backend generated the code with — the countdown
   * anchors to this instead of free-running from a second clock. */
  remainingSecs: number;
  step: number;
}

export async function generateTotpCode(
  input: string,
  defaultPeriod = 30,
  defaultDigits = 6,
  _nowMs = Date.now()
): Promise<TotpCodeResult> {
  // The RAW stored field goes to the backend (bare secret,
  // otpauth URI, or steam:// value): the Rust parser is the
  // single owner of generation semantics. The TS-parsed values
  // ride along as fallbacks for parameters a URI doesn't carry.
  const parsed = parseTotpInput(input);
  // Caller defaults used to be dead code: parseTotpInput always
  // returns a period/digits (its own 30/6 fallbacks), so
  // `parsed.period || defaultPeriod` never reached the default.
  // A caller default now applies whenever the input itself did
  // not specify the parameter; Steam's fixed 30 s / 5 digits
  // always win for Steam inputs.
  const period = parsed.steam
    ? parsed.period
    : parsed.periodSpecified
      ? parsed.period
      : defaultPeriod;
  const digits = parsed.steam
    ? parsed.digits
    : parsed.digitsSpecified
      ? parsed.digits
      : defaultDigits;
  if (parsed.counterBased) {
    // The secret is present; saying "empty" would send the
    // user off to re-paste a perfectly good URI.
    throw new Error('Counter-based (HOTP) codes are not supported — this authenticator uses timed (TOTP) codes only.');
  }
  if (!parsed.secret) {
    throw new Error('Empty TOTP secret');
  }
  try {
    const res = await invoke<{ code: string; remaining_secs: number; step: number }>(
      'totp_code',
      {
        secret: input,
        period,
        digits,
        algorithm: parsed.algorithm,
      }
    );
    return { code: res.code, remainingSecs: res.remaining_secs, step: res.step };
  } catch (err) {
    if (err instanceof Error) throw err;
    throw new Error(typeof err === 'string' ? err : 'Failed to generate TOTP code.');
  }
}

export interface EntryTotpCodeResult extends TotpCodeResult {
  steam: boolean;
}

/**
 * TOTP code for a saved entry, by id: the backend reads the
 * stored secret out of its own session cache, so the raw
 * secret never crosses into the WebView for display.
 */
export async function generateTotpCodeForEntry(
  entryId: string
): Promise<EntryTotpCodeResult> {
  try {
    const res = await invoke<{
      code: string;
      remaining_secs: number;
      step: number;
      steam: boolean;
    }>('totp_code_for_entry', { entryId });
    return {
      code: res.code,
      remainingSecs: res.remaining_secs,
      step: res.step,
      steam: res.steam,
    };
  } catch (err) {
    if (err instanceof Error) throw err;
    throw new Error(typeof err === 'string' ? err : 'Failed to generate TOTP code.');
  }
}
