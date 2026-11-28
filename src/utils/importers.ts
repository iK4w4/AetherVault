import { CustomField, VaultEntry } from '../types/vault';
import { formatTotpStorage } from './totp';

export function createId(): string {
  return crypto.randomUUID
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

/** Every importer returns the entries it could read plus a
 * plain-words list of what it skipped and why — an import that
 * silently drops rows is how passwords get lost. */
export interface ImportResult {
  entries: VaultEntry[];
  skipped: string[];
}

/** Sniff the delimiter from the header line: exports come with
 * commas, semicolons (Excel locales) and tabs, and a comma-only
 * parser mangles the other two into one giant column. */
function sniffDelimiter(text: string): string {
  const firstLine = text.split(/\r?\n/, 1)[0] || '';
  let best = ',';
  let bestCount = 0;
  for (const d of [',', ';', '\t']) {
    let count = 0;
    let inQ = false;
    for (const ch of firstLine) {
      if (ch === '"') inQ = !inQ;
      else if (ch === d && !inQ) count++;
    }
    if (count > bestCount) {
      bestCount = count;
      best = d;
    }
  }
  return best;
}

interface CsvParse {
  rows: string[][];
  /** True when the text ended inside a quoted field — the
   * opening quote (at `quoteStart`) was never closed. */
  endedInQuotes: boolean;
  quoteStart: number;
}

function parseCsvOnce(
  text: string,
  delim: string,
  literalQuotes: ReadonlySet<number>
): CsvParse {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let quoteStart = -1;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else {
      if (ch === '"' && field === '' && !literalQuotes.has(i)) {
        // A quote opens a quoted field ONLY as the field's
        // first character. A quote anywhere else (a password
        // like my"pass, a title like 12" Monitor) is a literal
        // character — treating it as an opener swallows every
        // following row into this one field.
        inQuotes = true;
        quoteStart = i;
      } else if (ch === delim) {
        row.push(field);
        field = '';
      } else if (ch === '\r' && next === '\n') {
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
        i++;
      } else if (ch === '\n' || ch === '\r') {
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
      } else {
        field += ch;
      }
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return { rows, endedInQuotes: inQuotes, quoteStart };
}

function parseCsvRows(raw: string, opts?: { unsanitize?: boolean }): string[][] {
  const text = raw.replace(/^\uFEFF/, '');
  const delim = sniffDelimiter(text);
  // An unterminated quote used to swallow the whole tail of
  // the file into one field, silently. Multi-line quoted
  // fields are legitimate, so the parser can't just close at
  // a newline — instead, when the text ends inside a quote,
  // re-parse with that opening quote demoted to a literal
  // character: the field keeps its quote, and every following
  // row is recovered. Each retry demotes one more quote, so
  // the loop always terminates.
  const literalQuotes = new Set<number>();
  let parsed = parseCsvOnce(text, delim, literalQuotes);
  while (parsed.endedInQuotes && parsed.quoteStart >= 0 && !literalQuotes.has(parsed.quoteStart)) {
    literalQuotes.add(parsed.quoteStart);
    parsed = parseCsvOnce(text, delim, literalQuotes);
  }
  const kept = parsed.rows.filter((r) => r.some((cell) => cell.trim() !== ''));
  // The apostrophe strip is the inverse of THIS app's own
  // exporter sanitization, so it applies only on the
  // Bitwarden path (the format our exporter writes). On
  // foreign exports it would eat a genuine leading
  // apostrophe from values like "'@home".
  return opts?.unsanitize ? kept.map((r) => r.map(unsanitizeCsvCell)) : kept;
}

/** Inverse of the exporter's spreadsheet-formula
 * sanitization (exporters.ts sanitizeCsvCell): a cell that
 * starts with an apostrophe followed by (optional whitespace
 * and) one of = + - @ had that apostrophe ADDED to stop
 * Excel/Sheets executing it as a formula. Strip exactly one
 * leading apostrophe in exactly that case, or a password
 * like "=abc123" round-trips as "'=abc123" forever. */
function unsanitizeCsvCell(value: string): string {
  // Mirror of importerWouldStrip in exporters.ts: strip
  // exactly one apostrophe when what follows it is a formula
  // start — or another strippable apostrophe (the exporter
  // adds one in front of a value that already carried one,
  // so "'=abc" the VALUE exports as "''=abc" and must come
  // back as "'=abc", not "=abc").
  const strippable = (v: string): boolean => {
    if (!v.startsWith("'")) return false;
    const rest = v.slice(1);
    return /^[\s]*[=+\-@\t\r]/.test(rest) || strippable(rest);
  };
  return strippable(value) ? value.slice(1) : value;
}

/** Parse a source timestamp (ISO string, or epoch in
 * seconds / milliseconds / microseconds) to epoch ms.
 * Returns null for anything unparseable or implausible, so
 * callers fall back to the import time. */
export function parseImportedTime(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value) && value !== 0) {
    if (value > 1e14) return Math.floor(value / 1000); // microseconds
    if (value > 1e11) return Math.floor(value); // milliseconds
    if (value >= 1e8) return Math.floor(value * 1000); // seconds (1973+)
    // Negative epochs are seconds too — a birthdate field for
    // someone born before 1970 is a small negative number,
    // and dropping it was the date-field bug above.
    if (value < 0 && value > -1e10) return Math.floor(value * 1000);
    return null;
  }
  if (typeof value === 'string') {
    const s = value.trim();
    if (!s) return null;
    if (/^\d+$/.test(s)) return parseImportedTime(Number(s));
    const parsed = Date.parse(s);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

function normalizeTotpImport(raw?: string): string {
  if (!raw || !raw.trim()) return '';
  if (raw.trim().toLowerCase().startsWith('otpauth://')) {
    return formatTotpStorage(raw);
  }
  return raw.trim();
}

const MAX_IMPORT_BYTES = 10 * 1024 * 1024;

function checkImportSize(rawText: string): void {
  if (new TextEncoder().encode(rawText).length > MAX_IMPORT_BYTES) {
    throw new Error('Import file is too large (10 MB limit).');
  }
}

export function importBitwardenData(rawText: string): ImportResult {
  checkImportSize(rawText);
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('The Bitwarden export is empty.');
  }
  const now = Date.now();
  const results: VaultEntry[] = [];
  const skipped: string[] = [];

  if (trimmed.startsWith('{')) {
    let data: Record<string, unknown>;
    try {
      data = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      throw new Error('Invalid JSON syntax in Bitwarden export. Check that the full file was pasted.');
    }
    if (data.encrypted === true) {
      // The Settings flow catches this exact message, asks for
      // the export password, decrypts in Rust, and re-runs the
      // importer on the plaintext.
      throw new Error('ENCRYPTED_BITWARDEN_EXPORT');
    }
    const folderMap = new Map<string, string>();
    if (Array.isArray(data.folders)) {
      for (const f of data.folders as Array<{ id?: string; name?: string }>) {
        if (f?.id && f?.name) folderMap.set(f.id, f.name);
      }
    }

    const items = Array.isArray(data.items) ? data.items : [];
    for (const item of items) {
      // One garbage element must not abort the whole import:
      // hand-edited or third-party exports can carry nulls.
      if (!item || typeof item !== 'object') {
        skipped.push('Skipped an unreadable item in the export.');
        continue;
      }
      // Items the source vault had already trashed stay
      // trashed — a deletedDate means the user deleted it
      // there; resurrecting it as a live entry would undo
      // that on every import. (Official exports usually omit
      // trashed items entirely; CLI/third-party ones don't.)
      if ((item as { deletedDate?: unknown }).deletedDate) {
        skipped.push(`Skipped "${item.name || 'Untitled'}" — it was in the trash in the source vault.`);
        continue;
      }
      const folderTag = item.folderId ? folderMap.get(item.folderId) : undefined;
      const tags = folderTag ? [folderTag] : [];
      // A null (or otherwise non-object) element inside
      // `fields` used to throw on f.name and abort the whole
      // import — filter to real field objects first.
      const customFields: CustomField[] = Array.isArray(item.fields)
        ? item.fields
            .filter(
              (f: unknown): f is { name?: string; value?: string; type?: number } =>
                Boolean(f) && typeof f === 'object'
            )
            .map((f: { name?: string; value?: string; type?: number }) => ({
              id: createId(),
              label: f.name || 'Field',
              value: f.value || '',
              hidden: f.type === 1,
            }))
        : [];
      // Source timestamps survive the import when the export
      // carries them (creationDate / revisionDate); stamping
      // every entry with the import time destroyed the
      // vault's real age ordering.
      const itemCreated = parseImportedTime(item.creationDate) ?? now;
      const itemUpdated = parseImportedTime(item.revisionDate) ?? itemCreated;

      if (item.type === 2) {
        results.push({
          id: createId(),
          category: 'note',
          title: item.name || 'Imported Note',
          favorite: Boolean(item.favorite),
          tags,
          notes: item.notes || '',
          customFields,
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else if (item.type === 3 && item.card) {
        results.push({
          id: createId(),
          category: 'card',
          title: item.name || 'Imported Card',
          favorite: Boolean(item.favorite),
          tags,
          notes: item.notes || '',
          customFields,
          cardholderName: item.card.cardholderName || '',
          cardNumber: item.card.number || '',
          cardExpiry:
            item.card.expMonth && item.card.expYear
              ? `${String(item.card.expMonth).padStart(2, '0')}/${String(item.card.expYear).slice(-2)}`
              : '',
          cardCvv: item.card.code || '',
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else if (item.type === 4 && item.identity) {
        const id = item.identity;
        // Identity fields with no dedicated slot are kept as
        // custom fields instead of being dropped.
        const identityFields = [...customFields];
        const extra: Array<[string, unknown]> = [
          ['Title', id.title],
          ['Company', id.company],
          ['Username', id.username],
          ['License Number', id.licenseNumber],
          ['Address 2', id.address2],
          ['Address 3', id.address3],
          ['Country', id.country],
        ];
        for (const [label, value] of extra) {
          if (typeof value === 'string' && value) {
            identityFields.push({ id: createId(), label, value, hidden: false });
          }
        }
        // The model has one idNumber slot, but an identity
        // holding BOTH a passport and an SSN keeps both: the
        // second goes to a custom field instead of vanishing.
        if (id.passportNumber && id.ssn) {
          identityFields.push({ id: createId(), label: 'SSN', value: id.ssn, hidden: true });
        }
        results.push({
          id: createId(),
          category: 'identity',
          title: item.name || 'Imported Identity',
          favorite: Boolean(item.favorite),
          tags,
          notes: item.notes || '',
          customFields: identityFields,
          fullName: [id.firstName, id.middleName, id.lastName].filter(Boolean).join(' '),
          email: id.email || '',
          phone: id.phone || '',
          address: [id.address1, id.city, id.state, id.postalCode].filter(Boolean).join(', '),
          idNumber: id.passportNumber || id.ssn || '',
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else if (item.type === 1 || item.login) {
        const uris = item.login?.uris;
        const firstUri = Array.isArray(uris) && uris[0] ? uris[0].uri || '' : '';
        // Every URI after the first used to be dropped. Keep
        // them as custom fields so no sign-in page is lost.
        const loginFields = [...customFields];
        if (Array.isArray(uris)) {
          uris.slice(1).forEach((u: { uri?: string }, i: number) => {
            if (u?.uri) {
              loginFields.push({
                id: createId(),
                label: i === 0 ? 'Additional URL' : `Additional URL ${i + 1}`,
                value: u.uri,
                hidden: false,
              });
            }
          });
        }
        const history = Array.isArray(item.passwordHistory)
          ? (item.passwordHistory as Array<{ password?: string; lastUsedDate?: string }>)
              .filter((h) => Boolean(h?.password))
              .map((h) => ({
                password: String(h.password),
                changedAt: h.lastUsedDate ? Date.parse(h.lastUsedDate) || now : now,
              }))
              .slice(0, 15)
          : [];
        results.push({
          id: createId(),
          category: 'login',
          title: item.name || 'Imported Login',
          favorite: Boolean(item.favorite),
          tags,
          notes: item.notes || '',
          customFields: loginFields,
          username: item.login?.username || '',
          password: item.login?.password || '',
          passwordUpdatedAt: itemUpdated,
          passwordHistory: history,
          url: firstUri,
          totpSecret: normalizeTotpImport(item.login?.totp),
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else {
        skipped.push(
          `"${item.name || 'Untitled item'}" — unsupported Bitwarden item type ${String(item.type)}.`
        );
      }
    }
    return { entries: results, skipped };
  }

  // Parse the UNtrimmed text: trim() would eat a trailing
  // space that is part of the last row's last field (a
  // password ending in a space). Emptiness was checked on the
  // trimmed string above; the parser strips BOM and ignores
  // blank rows itself.
  const rows = parseCsvRows(rawText, { unsanitize: true });
  if (rows.length < 2) throw new Error('Unrecognized Bitwarden export format.');
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const idx = (name: string) => headers.indexOf(name);
  if (idx('name') === -1 && idx('login_username') === -1 && idx('login_password') === -1) {
    throw new Error('CSV headers do not match a Bitwarden export.');
  }

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    const type = (r[idx('type')] || 'login').toLowerCase();
    const name = r[idx('name')] || 'Imported Item';
    const notes = r[idx('notes')] || '';
    const folder = (r[idx('folder')] || '').trim();
    const tags = folder ? [folder] : [];
    const fav = r[idx('favorite')] === '1' || r[idx('favorite')]?.toLowerCase() === 'true';
    const fieldsRaw = r[idx('fields')] || '';
    const customFields: CustomField[] = fieldsRaw
      ? fieldsRaw
          .split('\n')
          .map((line) => {
            // Bitwarden writes "name: value" per line
            // (format!("{}: {}", name, value)), so the faithful
            // split is the FIRST ": " — splitting on the last
            // one moves the head of any value containing ": "
            // into the label and loses it. Never trim the
            // value — a password or code with meaningful
            // spaces must import byte-exact.
            const sep = line.indexOf(': ');
            if (sep === -1) return null;
            return {
              id: createId(),
              label: line.slice(0, sep).trim() || 'Field',
              value: line.slice(sep + 2),
              hidden: false,
            };
          })
          .filter((f): f is CustomField => Boolean(f))
      : [];

    if (type === 'note') {
      results.push({
        id: createId(),
        category: 'note',
        title: name,
        favorite: fav,
        tags,
        notes,
        customFields,
        createdAt: now,
        updatedAt: now,
      });
    } else if (type === 'card') {
      // Bitwarden CSV carries the card fields in card_* columns;
      // mirror the JSON branch's mapping exactly. (These used to
      // be dropped, importing every card as an empty shell.)
      const expMonth = r[idx('card_expmonth')] || '';
      const expYear = r[idx('card_expyear')] || '';
      results.push({
        id: createId(),
        category: 'card',
        title: name,
        favorite: fav,
        tags,
        notes,
        customFields,
        cardholderName: r[idx('card_cardholdername')] || '',
        cardNumber: r[idx('card_number')] || '',
        cardExpiry:
          expMonth && expYear
            ? `${expMonth.padStart(2, '0')}/${expYear.slice(-2)}`
            : '',
        cardCvv: r[idx('card_code')] || '',
        createdAt: now,
        updatedAt: now,
      });
    } else if (type === 'identity') {
      // Mirror the JSON branch's fidelity: middle name into
      // the full name, address lines 2/3 + country and the
      // remaining identity columns kept as custom fields, and
      // a passport + SSN pair keeps both. The CSV export
      // carries all of these — dropping them made the same
      // vault import worse just for choosing CSV.
      const identityFields = [...customFields];
      const extraCols: Array<[string, string]> = [
        ['Title', 'identity_title'],
        ['Company', 'identity_company'],
        ['Username', 'identity_username'],
        ['License Number', 'identity_licensenumber'],
        ['Address 2', 'identity_address2'],
        ['Address 3', 'identity_address3'],
        ['Country', 'identity_country'],
      ];
      for (const [label, col] of extraCols) {
        const v = idx(col) >= 0 ? r[idx(col)] : '';
        if (v) identityFields.push({ id: createId(), label, value: v, hidden: false });
      }
      const passport = r[idx('identity_passportnumber')] || '';
      const ssn = r[idx('identity_ssn')] || '';
      if (passport && ssn) {
        identityFields.push({ id: createId(), label: 'SSN', value: ssn, hidden: true });
      }
      results.push({
        id: createId(),
        category: 'identity',
        title: name,
        favorite: fav,
        tags,
        notes,
        customFields: identityFields,
        fullName: [
          r[idx('identity_firstname')],
          r[idx('identity_middlename')],
          r[idx('identity_lastname')],
        ]
          .filter(Boolean)
          .join(' '),
        email: r[idx('identity_email')] || '',
        phone: r[idx('identity_phone')] || '',
        address: [
          r[idx('identity_address1')],
          r[idx('identity_city')],
          r[idx('identity_state')],
          r[idx('identity_postalcode')],
        ]
          .filter(Boolean)
          .join(', '),
        idNumber: passport || ssn || '',
        createdAt: now,
        updatedAt: now,
      });
    } else {
      // Bitwarden's exporter joins multiple URIs into the
      // single login_uri cell with "," — storing the whole
      // cell as one URL breaks the link, the domain, the
      // audit's 2FA check and the dedupe key. First URI is
      // the entry URL; the rest become custom fields, exactly
      // like the JSON branch.
      const uriParts = (r[idx('login_uri')] || '')
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean);
      const loginFields = [
        ...customFields,
        ...uriParts.slice(1).map((u, i) => ({
          id: createId(),
          label: i === 0 ? 'Additional URL' : `Additional URL ${i + 1}`,
          value: u,
          hidden: false,
        })),
      ];
      results.push({
        id: createId(),
        category: 'login',
        title: name,
        favorite: fav,
        tags,
        notes,
        customFields: loginFields,
        url: uriParts[0] || '',
        username: r[idx('login_username')] || '',
        password: r[idx('login_password')] || '',
        totpSecret: normalizeTotpImport(r[idx('login_totp')]),
        passwordUpdatedAt: now,
        passwordHistory: [],
        createdAt: now,
        updatedAt: now,
      });
    }
  }
  return { entries: results, skipped };
}

interface ProtonItem {
  /** 1 = active, 2 = trashed (Proton marks deleted items
   * instead of omitting them). */
  state?: number;
  favorite?: boolean;
  data?: {
    type?: string;
    metadata?: { name?: string; note?: string };
    content?: Record<string, unknown>;
    extraFields?: unknown[];
  };
}

/** Normalize a card expiry from another manager's format to
 * the app's MM/YY. Proton stores values like "12/2030" or
 * "2030-12" verbatim; the exporter assumes exactly MM/YY and
 * would build nonsense years ("202030") from anything else.
 * Unrecognized shapes pass through unchanged. */
function normalizeExpiry(raw: string): string {
  const s = raw.trim();
  const monthYear = s.match(/^(\d{1,2})[/-](\d{2,4})$/);
  if (monthYear) {
    return `${monthYear[1].padStart(2, '0')}/${monthYear[2].slice(-2)}`;
  }
  const yearMonth = s.match(/^(\d{4})-(\d{1,2})$/);
  if (yearMonth) {
    return `${yearMonth[2].padStart(2, '0')}/${yearMonth[1].slice(-2)}`;
  }
  // Compact forms other managers emit: YYYYMM (1Password
  // card expiry) and MMYY.
  const yyyymm = s.match(/^(\d{4})(\d{2})$/);
  if (yyyymm && Number(yyyymm[2]) >= 1 && Number(yyyymm[2]) <= 12) {
    return `${yyyymm[2]}/${yyyymm[1].slice(-2)}`;
  }
  const mmyy = s.match(/^(\d{2})(\d{2})$/);
  if (mmyy && Number(mmyy[1]) >= 1 && Number(mmyy[1]) <= 12) {
    return `${mmyy[1]}/${mmyy[2]}`;
  }
  return raw;
}

/** Proton Pass JSON export. Items live either at the top level
 * (`items`) or nested under `vaults.<id>.items`, depending on
 * the export version — both are read. */
export function importProtonData(rawText: string): ImportResult {
  checkImportSize(rawText);
  const trimmed = rawText.trim();
  if (!trimmed) throw new Error('The Proton export is empty.');
  let data: Record<string, unknown>;
  try {
    data = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    throw new Error('Invalid JSON syntax in Proton export. Check that the full file was pasted.');
  }
  if (data.encrypted === true) {
    throw new Error(
      'This Proton export is encrypted (PGP). In Proton Pass, export as unencrypted JSON instead.'
    );
  }
  const items: ProtonItem[] = [];
  if (Array.isArray(data.items)) items.push(...(data.items as ProtonItem[]));
  if (data.vaults && typeof data.vaults === 'object') {
    for (const v of Object.values(data.vaults as Record<string, { items?: ProtonItem[] }>)) {
      if (Array.isArray(v?.items)) items.push(...v.items);
    }
  }
  if (items.length === 0) {
    throw new Error('No items found in this Proton export.');
  }
  const now = Date.now();
  const results: VaultEntry[] = [];
  const skipped: string[] = [];
  const asStr = (v: unknown): string => (typeof v === 'string' ? v : '');

  for (const item of items) {
    // Same guard as the other JSON importers: one garbage
    // element must not abort the whole import.
    if (!item || typeof item !== 'object') {
      skipped.push('Skipped an unreadable item in the export.');
      continue;
    }
    const d = item.data || {};
    const c = d.content || {};
    const title = d.metadata?.name || 'Imported Item';
    const note = d.metadata?.note || '';
    // Trashed in Proton stays trashed: state 2 items were
    // deleted there and must not resurrect here as live
    // entries. They are reported, not silently dropped.
    if (item.state === 2) {
      skipped.push(`"${title}" — was in Proton's trash.`);
      continue;
    }
    const favorite = item.favorite === true;
    const itemCreated =
      parseImportedTime((item as { createTime?: unknown }).createTime) ?? now;
    const itemUpdated =
      parseImportedTime((item as { modifyTime?: unknown }).modifyTime) ?? itemCreated;
    // Proton custom fields live in data.extraFields; read the
    // string-shaped ones instead of dropping them silently.
    const extraFields: CustomField[] = [];
    // A totp-typed extra field is a 2FA secret, not a note:
    // it used to land as a VISIBLE plain custom field (and
    // never filled the entry's totpSecret). It is consumed
    // into totpSecret on logins; on other item types it is
    // kept only as a hidden field.
    let protonTotp = '';
    const hiddenTotpFields: CustomField[] = [];
    if (Array.isArray(d.extraFields)) {
      for (const ef of d.extraFields) {
        if (!ef || typeof ef !== 'object') continue;
        const rec = ef as Record<string, unknown>;
        const dataRec =
          rec.data && typeof rec.data === 'object'
            ? (rec.data as Record<string, unknown>)
            : {};
        const value =
          asStr(rec.value) || asStr(rec.content) || asStr(dataRec.content) || asStr(rec.text);
        if (!value) continue;
        if (rec.type === 'totp') {
          if (!protonTotp) protonTotp = value;
          hiddenTotpFields.push({
            id: createId(),
            label: asStr(rec.name) || asStr(rec.title) || '2FA secret',
            value,
            hidden: true,
          });
          continue;
        }
        extraFields.push({
          id: createId(),
          label: asStr(rec.name) || asStr(rec.title) || 'Field',
          value,
          hidden: rec.type === 'hidden',
        });
      }
    }
    if (d.type === 'login') {
      const urls = Array.isArray(c.urls) ? (c.urls as unknown[]).map(asStr).filter(Boolean) : [];
      const fields: CustomField[] = [
        ...urls.slice(1).map((u, i) => ({
          id: createId(),
          label: i === 0 ? 'Additional URL' : `Additional URL ${i + 1}`,
          value: u,
          hidden: false,
        })),
        ...extraFields,
      ];
      results.push({
        id: createId(),
        category: 'login',
        title,
        favorite,
        tags: [],
        notes: note,
        customFields: fields,
        // Real Proton exports (contentFormatVersion 6) name
        // these itemUsername/itemEmail — the plain
        // username/email keys do not exist there, and reading
        // only them imported every login with no username.
        username: asStr(c.itemUsername) || asStr(c.username) || asStr(c.itemEmail) || asStr(c.email),
        password: asStr(c.password),
        url: urls[0] || '',
        totpSecret: normalizeTotpImport(asStr(c.totpUri) || protonTotp),
        passwordUpdatedAt: itemUpdated,
        passwordHistory: [],
        createdAt: itemCreated,
        updatedAt: itemUpdated,
      });
    } else if (d.type === 'note') {
      results.push({
        id: createId(),
        category: 'note',
        title,
        favorite,
        tags: [],
        notes: asStr(c.note) || note,
        customFields: [...extraFields, ...hiddenTotpFields],
        createdAt: itemCreated,
        updatedAt: itemUpdated,
      });
    } else if (d.type === 'creditCard') {
      results.push({
        id: createId(),
        category: 'card',
        title,
        favorite,
        tags: [],
        notes: note,
        customFields: [...extraFields, ...hiddenTotpFields],
        cardholderName: asStr(c.cardholderName),
        cardNumber: asStr(c.number),
        cardExpiry: normalizeExpiry(asStr(c.expirationDate)),
        cardCvv: asStr(c.verificationNumber),
        cardPin: asStr(c.pin),
        createdAt: itemCreated,
        updatedAt: itemUpdated,
      });
    } else if (d.type === 'identity') {
      // Identity content the dedicated slots don't cover is
      // swept into custom fields (the Bitwarden pattern):
      // license, birthdate and company used to be dropped,
      // the country silently fell off the address, and a
      // passport + SSN pair lost one of the two.
      const identityFields = [...extraFields, ...hiddenTotpFields];
      const sweep: Array<[string, unknown]> = [
        ['Birthdate', c.birthdate],
        ['Company', c.company],
      ];
      for (const [label, v] of sweep) {
        if (typeof v === 'string' && v) {
          identityFields.push({ id: createId(), label, value: v, hidden: false });
        }
      }
      const passport = asStr(c.passportNumber);
      const ssn = asStr(c.socialSecurityNumber);
      const license = asStr(c.licenseNumber);
      if (passport && ssn) {
        identityFields.push({ id: createId(), label: 'SSN', value: ssn, hidden: true });
      }
      // The single idNumber slot takes passport, then SSN,
      // then license — a license that lost that race used to
      // vanish entirely whenever a passport or SSN existed.
      // It is kept as a custom field instead.
      const chosenId = passport || ssn || license;
      if (license && license !== chosenId) {
        identityFields.push({
          id: createId(),
          label: 'License Number',
          value: license,
          hidden: false,
        });
      }
      results.push({
        id: createId(),
        category: 'identity',
        title,
        favorite,
        tags: [],
        notes: note,
        customFields: identityFields,
        fullName: asStr(c.fullName),
        email: asStr(c.email),
        phone: asStr(c.phoneNumber),
        address: [
          asStr(c.streetAddress),
          asStr(c.city),
          asStr(c.stateOrProvince),
          asStr(c.zipOrPostalCode),
          asStr(c.countryOrRegion),
        ]
          .filter(Boolean)
          .join(', '),
        idNumber: chosenId,
        createdAt: itemCreated,
        updatedAt: itemUpdated,
      });
    } else {
      skipped.push(`"${title}" — unsupported Proton item type ${String(d.type)}.`);
    }
  }
  return { entries: results, skipped };
}

/** One importer for the CSV exports of LastPass, KeePassXC,
 * Chrome and Firefox — told apart by their header rows, which
 * the user shouldn't have to know about. */
export function importGenericCsvData(rawText: string): ImportResult {
  checkImportSize(rawText);
  const trimmed = rawText.trim();
  if (!trimmed) throw new Error('The CSV file is empty.');
  const rows = parseCsvRows(rawText);
  if (rows.length < 2) throw new Error('Unrecognized CSV format.');
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const idx = (name: string) => headers.indexOf(name);
  const has = (...names: string[]) => names.some((n) => idx(n) !== -1);

  type Cols = {
    source: string;
    title: string;
    url: string;
    username: string;
    password: string;
    notes: string;
    totp: string;
    group: string;
    fav: string;
  };
  let cols: Cols | null = null;
  if (has('group', 'title', 'username', 'password', 'url') && idx('group') !== -1 && idx('title') !== -1) {
    // KeePassXC: Group, Title, Username, Password, URL, Notes, TOTP, ...
    cols = { source: 'KeePassXC', title: 'title', url: 'url', username: 'username', password: 'password', notes: 'notes', totp: 'totp', group: 'group', fav: '' };
  } else if (idx('url') !== -1 && idx('extra') !== -1 && idx('grouping') !== -1) {
    // LastPass: url, username, password, extra, name, grouping, fav
    cols = { source: 'LastPass', title: 'name', url: 'url', username: 'username', password: 'password', notes: 'extra', totp: '', group: 'grouping', fav: 'fav' };
  } else if (idx('title') !== -1 && idx('url') !== -1 && idx('username') !== -1 && idx('password') !== -1 && idx('otpauth') !== -1) {
    // Safari / Apple Passwords: Title, URL, Username, Password,
    // Notes, OTPAuth. Without this branch the file matched
    // NOTHING (no name/group/extra/httprealm column) and was
    // refused outright — TOTP secrets included in the export
    // never even got the chance to import.
    cols = { source: 'Safari', title: 'title', url: 'url', username: 'username', password: 'password', notes: 'notes', totp: 'otpauth', group: '', fav: '' };
  } else if (
    idx('title') !== -1 && idx('url') !== -1 && idx('username') !== -1 && idx('password') !== -1 &&
    idx('username2') === -1 && idx('name') === -1
  ) {
    // Safari / Apple Passwords WITHOUT the OTPAuth column
    // (older exports): the branch above requires otpauth, and
    // without it these files matched nothing and were refused
    // outright. The username2/name guards keep Dashlane and
    // Chrome files on their own branches.
    cols = { source: 'Safari', title: 'title', url: 'url', username: 'username', password: 'password', notes: 'notes', totp: '', group: '', fav: '' };
  } else if (idx('name') !== -1 && idx('url') !== -1 && idx('username') !== -1 && idx('password') !== -1) {
    // Chrome / Chromium: name, url, username, password, note
    cols = { source: 'Chrome', title: 'name', url: 'url', username: 'username', password: 'password', notes: 'note', totp: '', group: '', fav: '' };
  } else if (idx('title') !== -1 && idx('username2') !== -1 && idx('url') !== -1 && idx('password') !== -1) {
    // Dashlane: username, username2, username3, title, password,
    // note, url, category, otpSecret. The TOTP column is NOT
    // named "totp" in any real export — older files call it
    // otpSecret, newer ones otpUrl; mapping 'totp' silently
    // dropped every Dashlane 2FA secret. Resolve whichever
    // name this file actually carries.
    const totpCol = ['otpsecret', 'otpurl', 'totp'].find((n) => idx(n) !== -1) || '';
    cols = { source: 'Dashlane', title: 'title', url: 'url', username: 'username', password: 'password', notes: 'note', totp: totpCol, group: 'category', fav: '' };
  } else if (idx('url') !== -1 && idx('username') !== -1 && idx('password') !== -1 && idx('httprealm') !== -1) {
    // Firefox: url, username, password, httpRealm, formActionOrigin, ...
    // The httpRealm column is REQUIRED: the old guard tested
    // the mixed-case name 'httpRealm' against the lowercased
    // header array, which never matches, so this branch was a
    // vacuous catch-all that mis-mapped any other manager's
    // CSV (Dashlane lost its titles, notes and TOTP secrets
    // this way) instead of mapping or refusing it.
    cols = { source: 'Firefox', title: '', url: 'url', username: 'username', password: 'password', notes: '', totp: '', group: '', fav: '' };
  }
  if (!cols) {
    throw new Error(
      'CSV headers do not match LastPass, KeePassXC, Chrome, Firefox, Dashlane or Safari exports. Bitwarden and 1Password have their own buttons above.'
    );
  }

  const now = Date.now();
  const results: VaultEntry[] = [];
  const skipped: string[] = [];
  const get = (r: string[], name: string) => (name ? r[idx(name)] || '' : '');

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    const username = get(r, cols.username);
    const password = get(r, cols.password);
    const url = get(r, cols.url);
    if (!username && !password && !url) {
      skipped.push(`Row ${i + 1} — empty (no username, password or URL).`);
      continue;
    }
    let title = get(r, cols.title);
    if (!title) {
      // Firefox has no name column: use the host.
      try {
        title = new URL(url).hostname || url || 'Imported Login';
      } catch {
        title = url || 'Imported Login';
      }
    }
    const group = get(r, cols.group).trim();
    // Dashlane stores up to three usernames per item; the
    // second/third commonly hold the actual sign-in email.
    // Keep them as custom fields instead of dropping them.
    const extraFields: CustomField[] = [];
    if (cols.source === 'Dashlane') {
      const u2 = get(r, 'username2');
      const u3 = get(r, 'username3');
      if (u2) extraFields.push({ id: createId(), label: 'Secondary username', value: u2, hidden: false });
      if (u3) extraFields.push({ id: createId(), label: 'Third username', value: u3, hidden: false });
    }
    // Source timestamps where the format carries them
    // (Firefox: timeCreated / timeLastUsed /
    // timePasswordChanged, epoch ms) instead of stamping
    // every row with the import time.
    const rowCreated =
      (idx('timecreated') !== -1 ? parseImportedTime(get(r, 'timecreated')) : null) ?? now;
    const rowUpdated =
      (idx('timelastused') !== -1 ? parseImportedTime(get(r, 'timelastused')) : null) ??
      rowCreated;
    const rowPwUpdated =
      (idx('timepasswordchanged') !== -1
        ? parseImportedTime(get(r, 'timepasswordchanged'))
        : null) ?? rowUpdated;
    results.push({
      id: createId(),
      category: 'login',
      title,
      favorite: get(r, cols.fav) === '1' || get(r, cols.fav).toLowerCase() === 'true',
      tags: group ? [group] : [],
      notes: get(r, cols.notes),
      customFields: extraFields,
      username,
      password,
      url,
      totpSecret: normalizeTotpImport(get(r, cols.totp)),
      passwordUpdatedAt: rowPwUpdated,
      passwordHistory: [],
      createdAt: rowCreated,
      updatedAt: rowUpdated,
    });
  }
  return { entries: results, skipped };
}

export function import1PasswordData(rawText: string): ImportResult {
  checkImportSize(rawText);
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('The 1Password export is empty.');
  }
  if (trimmed.startsWith('PK\u0003\u0004')) {
    throw new Error(
      'This .1pux archive is compressed. Extract export.data from the .1pux archive or export as CSV/JSON from 1Password.'
    );
  }
  const now = Date.now();
  const results: VaultEntry[] = [];
  const skipped: string[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let data: Record<string, unknown> | Record<string, unknown>[];
    try {
      data = JSON.parse(trimmed) as Record<string, unknown> | Record<string, unknown>[];
    } catch {
      throw new Error('Invalid JSON syntax in 1Password export. Check that the full file was pasted.');
    }
    const rawItems: Record<string, unknown>[] = [];
    if (Array.isArray(data)) {
      rawItems.push(...data);
    } else if (Array.isArray(data.accounts)) {
      for (const acc of data.accounts as Array<{ vaults?: Array<{ items?: Record<string, unknown>[] }> }>) {
        for (const v of acc?.vaults || []) {
          for (const item of v?.items || []) rawItems.push(item);
        }
      }
    } else if (Array.isArray(data.items)) {
      rawItems.push(...(data.items as Record<string, unknown>[]));
    }

    for (const item of rawItems) {
      // Same guard as the other JSON importers.
      if (!item || typeof item !== 'object') {
        skipped.push('Skipped an unreadable item in the export.');
        continue;
      }
      const overview = (item.overview as Record<string, unknown>) || {};
      const details = (item.details as Record<string, unknown>) || {};
      const title = String(overview.title || item.title || 'Imported Item');
      const url = String(overview.url || item.url || '');
      const tags = Array.isArray(overview.tags) ? overview.tags.map(String) : [];
      const catHint = String(item.categoryUuid || item.templateUuid || item.category || '').toUpperCase();

      let username = '';
      let password = '';
      let totpSecret = '';
      // Malformed nested elements must not crash the import:
      // loginFields / sections / fields can each carry null
      // elements in hand-edited or third-party exports, and
      // reading .designation / .fields / .value off a null
      // threw and aborted everything. Non-object elements
      // are filtered out at every level.
      const isObj = (v: unknown): v is Record<string, unknown> =>
        Boolean(v) && typeof v === 'object';
      const loginFields = (
        Array.isArray(details.loginFields) ? details.loginFields : []
      ).filter(isObj) as Array<{ designation?: string; value?: string }>;
      for (const f of loginFields) {
        if (f.designation === 'username') username = f.value || '';
        if (f.designation === 'password') password = f.value || '';
      }
      // 1pux items carry unix-second createdAt / updatedAt.
      const itemCreated = parseImportedTime(item.createdAt) ?? now;
      const itemUpdated = parseImportedTime(item.updatedAt) ?? itemCreated;

      type SectionField = {
        id?: string;
        title?: string;
        value?: {
          totp?: string;
          string?: string;
          concealed?: string;
          email?: string;
          url?: string;
          phone?: string;
          menu?: string;
          date?: number;
        };
      };
      const sections = (
        Array.isArray(details.sections) ? details.sections : []
      ).filter(isObj) as Array<{ fields?: unknown }>;
      let cardNumber = '';
      let cardholderName = '';
      let cardExpiry = '';
      let cardCvv = '';
      // Every section field, kept verbatim: identities (004)
      // carry all their data here, and dropping whatever the
      // keyword mapping below doesn't recognize would import
      // them as empty shells.
      const allFields: Array<{ label: string; value: string }> = [];

      for (const s of sections) {
        const fields = (Array.isArray(s.fields) ? s.fields : []).filter(
          isObj
        ) as SectionField[];
        for (const f of fields) {
          if (f.value?.totp) totpSecret = normalizeTotpImport(f.value.totp);
          const fieldTitle = (f.title || f.id || '').toLowerCase();
          // Section-field values are a union by field type:
          // email/URL/phone/menu fields carry their text under
          // their own key, not string/concealed — reading only
          // those two made typed fields (an identity's email
          // above all) vanish completely. Date-typed fields
          // carry an epoch under `date` and were dropped
          // entirely; they import as an ISO calendar date.
          const dateMs =
            typeof f.value?.date === 'number' ? parseImportedTime(f.value.date) : null;
          const val =
            f.value?.string ||
            f.value?.concealed ||
            f.value?.email ||
            f.value?.url ||
            f.value?.phone ||
            f.value?.menu ||
            (dateMs !== null ? new Date(dateMs).toISOString().slice(0, 10) : '') ||
            '';
          if (val) allFields.push({ label: f.title || f.id || 'Field', value: val });
          if (fieldTitle.includes('card number') || f.id === 'ccnum') cardNumber = val;
          else if (fieldTitle.includes('cardholder') || f.id === 'cardholder') cardholderName = val;
          else if (fieldTitle.includes('expiry') || f.id === 'expiry') cardExpiry = val;
          else if (fieldTitle.includes('verification') || fieldTitle.includes('cvv') || f.id === 'cvv') cardCvv = val;
        }
      }
      const fieldByTitle = (...needles: string[]): string => {
        const hit = allFields.find((f) =>
          needles.some((n) => f.label.toLowerCase().includes(n))
        );
        return hit?.value || '';
      };

      const isFav = Boolean(overview.favorite) || item.favIndex === 1;

      if (catHint === '003' || catHint.includes('NOTE')) {
        results.push({
          id: createId(),
          category: 'note',
          title,
          favorite: isFav,
          tags,
          notes: String(details.notesPlain || ''),
          customFields: [],
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else if (catHint === '004' || catHint.includes('IDENTITY')) {
        // Identity items have no login fields at all — the
        // catch-all login branch used to import them as empty
        // shells. Map the common fields by title and keep
        // every section field as a custom field, so nothing
        // is silently lost.
        const firstName = fieldByTitle('first name', 'given name');
        const lastName = fieldByTitle('last name', 'family name', 'surname');
        results.push({
          id: createId(),
          category: 'identity',
          title,
          favorite: isFav,
          tags,
          notes: String(details.notesPlain || ''),
          customFields: allFields.map((f) => ({
            id: createId(),
            label: f.label,
            value: f.value,
            hidden: false,
          })),
          fullName:
            [firstName, lastName].filter(Boolean).join(' ') ||
            fieldByTitle('full name', 'name'),
          email: fieldByTitle('email', 'e-mail'),
          phone: fieldByTitle('phone', 'mobile', 'cell'),
          address: fieldByTitle('address', 'street'),
          idNumber: fieldByTitle('passport', 'social security', 'national id', 'driver'),
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else if (catHint === '002' || catHint.includes('CREDIT_CARD') || cardNumber) {
        results.push({
          id: createId(),
          category: 'card',
          title,
          favorite: isFav,
          tags,
          notes: String(details.notesPlain || ''),
          customFields: [],
          cardholderName,
          cardNumber,
          // 1Password stores expiry compactly (YYYYMM);
          // normalize to the app's MM/YY like every other
          // importer instead of storing the raw digits.
          cardExpiry: normalizeExpiry(cardExpiry),
          cardCvv,
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      } else {
        results.push({
          id: createId(),
          category: 'login',
          title,
          favorite: isFav,
          tags,
          notes: String(details.notesPlain || ''),
          // Section fields on a login (security questions,
          // PINs, extra usernames…) were collected into
          // allFields but never used by this branch — every
          // one was silently dropped. Keep them all, like
          // the identity branch does.
          customFields: allFields.map((f) => ({
            id: createId(),
            label: f.label,
            value: f.value,
            hidden: false,
          })),
          username,
          password,
          url,
          totpSecret,
          passwordUpdatedAt: itemUpdated,
          passwordHistory: [],
          createdAt: itemCreated,
          updatedAt: itemUpdated,
        });
      }
    }
    return { entries: results, skipped };
  }

  const rows = parseCsvRows(rawText);
  if (rows.length < 2) throw new Error('Unrecognized 1Password export format.');
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const idx = (name: string) => headers.indexOf(name);
  if (idx('title') === -1 && idx('username') === -1 && idx('password') === -1) {
    throw new Error('CSV headers do not match a 1Password export.');
  }

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    const title = r[idx('title')] || 'Imported Login';
    const url = r[idx('url')] || r[idx('website')] || '';
    const username = r[idx('username')] || '';
    const password = r[idx('password')] || '';
    const otpRaw = r[idx('otpauth')] || r[idx('one-time password')] || '';
    const totpSecret = normalizeTotpImport(otpRaw);
    const tagsRaw = r[idx('tags')] || '';
    const tags = tagsRaw ? tagsRaw.split(/[;,]/).map((t) => t.trim()).filter(Boolean) : [];
    const notes = r[idx('notes')] || '';
    const typeCol = (r[idx('type')] || '').toLowerCase();

    if (
      (typeCol.includes('credit') || typeCol.includes('card') || typeCol.includes('identity')) &&
      !username &&
      !password
    ) {
      // 1Password CSV exports include card/identity rows, but
      // the CSV carries almost none of their data (that's in
      // the JSON export). Importing them as logins created
      // empty shells the user had to hand-delete; report them
      // instead and point at the format that keeps the data.
      skipped.push(
        `"${title}" — ${typeCol.includes('identity') ? 'an identity' : 'a card'} row; 1Password CSV doesn't include its details. Import the 1Password JSON export to keep them.`
      );
    } else if (typeCol.includes('note') && !username && !password) {
      results.push({
        id: createId(),
        category: 'note',
        title,
        favorite: (r[idx('favorite')] || '').toLowerCase() === 'true',
        tags,
        notes,
        customFields: [],
        createdAt: now,
        updatedAt: now,
      });
    } else {
      results.push({
        id: createId(),
        category: 'login',
        title,
        favorite: (r[idx('favorite')] || '').toLowerCase() === 'true',
        tags,
        notes,
        customFields: [],
        username,
        password,
        url,
        totpSecret,
        passwordUpdatedAt: now,
        passwordHistory: [],
        createdAt: now,
        updatedAt: now,
      });
    }
  }
  return { entries: results, skipped };
}
