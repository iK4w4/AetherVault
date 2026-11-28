/**
 * Plaintext export — Bitwarden CSV layout, so the file can be
 * imported by Bitwarden and most other managers.
 *
 * Every cell passes the OWASP spreadsheet-formula
 * sanitization: a value starting with =, +, -, @ (or tab/CR
 * before one) would execute as a formula when the CSV is
 * opened in Excel/Sheets, so it gets a leading apostrophe.
 * Round-trips stay faithful because the CSV importer strips
 * exactly this marker back off (see unsanitizeCsvCell in
 * importers.ts) — without that inverse step, a password like
 * "=abc123" would come back as "'=abc123" forever.
 */

import { VaultEntry } from '../types/vault';

/** True when `value` starts (after optional whitespace) with
 * a spreadsheet-formula character. */
function startsWithFormulaChar(value: string): boolean {
  return /^[\s]*[=+\-@\t\r]/.test(value);
}

/** True when the importer would strip a leading apostrophe
 * from `value` (see unsanitizeCsvCell in importers.ts, its
 * exact mirror): an apostrophe followed by a formula start,
 * recursively — "'=abc", "''=abc", "'  =abc" all qualify. */
function importerWouldStrip(value: string): boolean {
  if (!value.startsWith("'")) return false;
  const rest = value.slice(1);
  return startsWithFormulaChar(rest) || importerWouldStrip(rest);
}

export function sanitizeCsvCell(value: string): string {
  // Escape two cases with one added apostrophe:
  // 1. the value itself starts with a formula character (the
  //    spreadsheet-execution guard), and
  // 2. the value ALREADY starts with an apostrophe in front
  //    of a formula character ("'=abc"): unescaped, the
  //    importer's inverse strip would eat that genuine
  //    apostrophe on re-import and hand back "=abc". With
  //    the extra apostrophe added here, the strip removes
  //    exactly the added one — sanitize/unsanitize are exact
  //    inverses for every input.
  if (startsWithFormulaChar(value) || importerWouldStrip(value)) {
    return `'${value}`;
  }
  return value;
}

function isSsnShaped(value: string): boolean {
  const s = value.trim();
  return /^\d{3}-\d{2}-\d{4}$/.test(s) || /^\d{9}$/.test(s);
}

/** Split a stored card expiry into (month, 4-digit year),
 * tolerating MM/YY, MM/YYYY and YYYY-MM. Anything else
 * exports as-is in the month slot with no year, rather than
 * inventing digits. */
function splitExpiry(raw: string): { month: string; year: string } {
  const s = raw.trim();
  const monthYear = s.match(/^(\d{1,2})[/-](\d{2,4})$/);
  if (monthYear) {
    const y = monthYear[2];
    return {
      month: monthYear[1].padStart(2, '0'),
      year: y.length === 2 ? `20${y}` : y,
    };
  }
  const yearMonth = s.match(/^(\d{4})-(\d{1,2})$/);
  if (yearMonth) {
    return { month: yearMonth[2].padStart(2, '0'), year: yearMonth[1] };
  }
  return { month: s, year: '' };
}

function csvEscape(value: string): string {
  const v = sanitizeCsvCell(value ?? '');
  if (/[",\n\r]/.test(v)) {
    return `"${v.replace(/"/g, '""')}"`;
  }
  return v;
}

const HEADERS = [
  'folder',
  'favorite',
  'type',
  'name',
  'notes',
  'fields',
  'reprompt',
  'login_uri',
  'login_username',
  'login_password',
  'login_totp',
  'card_cardholdername',
  'card_brand',
  'card_number',
  'card_expmonth',
  'card_expyear',
  'card_code',
  'identity_title',
  'identity_firstname',
  'identity_lastname',
  'identity_username',
  'identity_email',
  'identity_phone',
  'identity_address1',
  'identity_city',
  'identity_state',
  'identity_postalcode',
  'identity_ssn',
  'identity_passportnumber',
];

export function exportBitwardenCsv(entries: VaultEntry[]): string {
  const lines: string[] = [HEADERS.join(',')];
  for (const e of entries) {
    if (e.trashedAt) continue;
    const type =
      e.category === 'login'
        ? 'login'
        : e.category === 'card'
          ? 'card'
          : e.category === 'identity'
            ? 'identity'
            : 'note';
    const fields = (e.customFields || [])
      .map((f) => `${f.label}: ${f.value}`)
      .join('\n');
    // Stored expiry is MM/YY, but older imports could leave
    // MM/YYYY or YYYY-MM behind; assuming exactly MM/YY here
    // built nonsense years ("202030") or dropped the year.
    const expiry = splitExpiry(e.cardExpiry || '');
    const row: Record<string, string> = {
      folder: e.tags?.[0] || '',
      favorite: e.favorite ? '1' : '0',
      type,
      name: e.title || '',
      notes: e.notes || '',
      fields,
      reprompt: '0',
      login_uri: e.url || '',
      login_username: e.username || '',
      login_password: e.password || '',
      login_totp: e.totpSecret || '',
      card_cardholdername: e.cardholderName || '',
      card_brand: '',
      card_number: e.cardNumber || '',
      card_expmonth: expiry.month,
      card_expyear: expiry.year,
      card_code: e.cardCvv || '',
      identity_title: '',
      identity_firstname: e.fullName || '',
      identity_lastname: '',
      identity_username: '',
      identity_email: e.email || '',
      identity_phone: e.phone || '',
      identity_address1: e.address || '',
      identity_city: '',
      identity_state: '',
      identity_postalcode: '',
      // The entry's single idNumber slot is unlabelled, but an
      // SSN-shaped value (###-##-#### or 9 bare digits) must
      // not be exported under the passport column — a
      // re-import would then present the person's SSN as
      // their passport number. Passport-shaped values keep
      // the passport column.
      identity_ssn: isSsnShaped(e.idNumber || '') ? e.idNumber || '' : '',
      identity_passportnumber: isSsnShaped(e.idNumber || '') ? '' : e.idNumber || '',
    };
    lines.push(HEADERS.map((h) => csvEscape(row[h] ?? '')).join(','));
  }
  return lines.join('\r\n');
}
