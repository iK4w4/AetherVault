import { invoke } from '@tauri-apps/api/core';

// Password STRENGTH evaluation lives in ./strength (zxcvbn).
// This module is generation wrappers + card helpers only.

export interface PasswordGenOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export interface PassphraseGenOptions {
  wordCount: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export interface GeneratedValue {
  value: string;
  /** The backend's EXACT entropy for this generated value —
   * shown as-is; generated output is never re-graded by a
   * strength meter (the old flow displayed 264 fake bits for a
   * 73-bit passphrase). */
  entropyBits: number;
}

export async function generateRandomPassword(
  options: PasswordGenOptions
): Promise<GeneratedValue> {
  try {
    const res = await invoke<{ password: string; entropy_bits: number }>(
      'generate_password',
      {
        opts: {
          length: options.length,
          uppercase: options.uppercase,
          lowercase: options.lowercase,
          digits: options.numbers,
          symbols: options.symbols,
          exclude_ambiguous: options.excludeAmbiguous,
        },
      }
    );
    return { value: res.password, entropyBits: res.entropy_bits };
  } catch (err) {
    if (err instanceof Error) throw err;
    throw new Error(typeof err === 'string' ? err : 'Failed to generate password.');
  }
}

export async function generatePassphrase(
  options: PassphraseGenOptions
): Promise<GeneratedValue> {
  try {
    // Styling (separator / capitalize / number) happens in the
    // backend now, so the returned entropy is the entropy of
    // the exact string the user gets.
    const res = await invoke<{ passphrase: string; entropy_bits: number }>(
      'generate_passphrase',
      {
        opts: {
          word_count: options.wordCount,
          separator: options.separator,
          capitalize: options.capitalize,
          include_number: options.includeNumber,
        },
      }
    );
    return { value: res.passphrase, entropyBits: res.entropy_bits };
  } catch (err) {
    if (err instanceof Error) throw err;
    throw new Error(typeof err === 'string' ? err : 'Failed to generate passphrase.');
  }
}

export function detectCardBrand(cardNumber?: string): string | null {
  const digits = (cardNumber || '').replace(/\D/g, '');
  if (!digits) return null;
  if (/^4/.test(digits)) return 'Visa';
  if (/^(5[1-5]|2[2-7])/.test(digits)) return 'Mastercard';
  if (/^3[47]/.test(digits)) return 'Amex';
  if (/^6(?:011|5)/.test(digits)) return 'Discover';
  return 'Card';
}

export function isValidLuhnCard(cardNumber?: string): boolean {
  const digits = (cardNumber || '').replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = parseInt(digits[i], 10);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function formatCardNumberGroups(cardNumber: string): string {
  const digits = cardNumber.replace(/\D/g, '');
  if (!digits) return '';
  if (/^3[47]/.test(digits)) {
    return [digits.slice(0, 4), digits.slice(4, 10), digits.slice(10, 15)]
      .filter(Boolean)
      .join(' ');
  }
  return digits.match(/.{1,4}/g)?.join(' ') || digits;
}

export function formatCardNumberMasked(cardNumber: string): string {
  const digits = cardNumber.replace(/\D/g, '');
  if (digits.length < 4) return '•••• ••••';
  return `•••• •••• •••• ${digits.slice(-4)}`;
}
