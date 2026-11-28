/**
 * Vault search.
 *
 * The old filter was a single substring test: the whole query
 * had to appear verbatim in one field, accents and Arabic/
 * Persian letter variants never matched, and typing two words
 * ("git" "john") found nothing unless a field contained the
 * exact phrase. This version:
 *
 * - splits the query into tokens and requires EVERY token to
 *   match somewhere in the entry (multi-token AND);
 * - folds diacritics (é → e) and unifies Arabic ي/ك with
 *   Persian ی/ک, and folds Arabic-Indic digits to Latin;
 * - ranks by where tokens hit (title > username/site > tags >
 *   other fields), so the best match floats up instead of the
 *   list staying in edit-date order;
 * - never indexes what the UI keeps masked: hidden custom
 *   field values, full card numbers (last 4 only), CVV/PIN,
 *   passwords, TOTP secrets, identity numbers.
 */

import { VaultEntry } from '../types/vault';

export function normalizeForSearch(input: string): string {
  return (input || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '') // combining diacritics
    .replace(/ي/g, 'ی') // Arabic yeh → Persian yeh
    .replace(/ك/g, 'ک') // Arabic kaf → Persian kaf
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x660)) // Arabic-Indic digits
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x6f0)) // Persian digits
    .toLowerCase();
}

interface IndexedField {
  text: string;
  weight: number;
}

function indexEntry(e: VaultEntry): IndexedField[] {
  const fields: IndexedField[] = [];
  const add = (text: string | undefined, weight: number) => {
    if (text) fields.push({ text: normalizeForSearch(text), weight });
  };
  add(e.title, 5);
  add(e.username, 3);
  // Index the URL without its scheme (and leading www.): the
  // raw "https://" made the token "https" substring-match
  // every entry that has a URL, so a nonsense query returned
  // the whole vault.
  add((e.url || '').replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^www\./i, ''), 3);
  add(e.email, 3);
  for (const t of e.tags || []) add(t, 3);
  add(e.cardholderName, 2);
  add(e.fullName, 2);
  add(e.phone, 2);
  add(e.address, 1);
  add(e.notes, 1);
  // Only the last 4 of a card number are searchable — the full
  // number is a masked secret in the UI and stays out of the
  // index for the same reason.
  const digits = (e.cardNumber || '').replace(/\D/g, '');
  if (digits.length >= 4) add(digits.slice(-4), 2);
  for (const f of e.customFields || []) {
    add(f.label, 2);
    // Hidden fields are hidden on purpose; their values are
    // not search-indexed (a match would leak them by oracle).
    if (!f.hidden) add(f.value, 1);
  }
  return fields;
}

/** Score one entry against the tokens; -1 when any token misses. */
function scoreEntry(fields: IndexedField[], tokens: string[]): number {
  let total = 0;
  for (const token of tokens) {
    let best = -1;
    for (const f of fields) {
      if (f.text.includes(token)) {
        // Prefix hits on strong fields rank above buried ones.
        const bonus = f.weight >= 5 && f.text.startsWith(token) ? 3 : 0;
        best = Math.max(best, f.weight + bonus);
      }
    }
    if (best < 0) return -1;
    total += best;
  }
  return total;
}

/** Per-entry index cache, keyed by the entry OBJECT: the
 * vault re-renders search on every keystroke, and indexing
 * (normalize every field of every entry) was redone for the
 * whole vault each time. Entries are replaced, not mutated,
 * on edit, so an object-keyed WeakMap stays correct and lets
 * removed entries be collected. */
const indexCache = new WeakMap<VaultEntry, IndexedField[]>();

function indexedFields(e: VaultEntry): IndexedField[] {
  const hit = indexCache.get(e);
  if (hit) return hit;
  const fields = indexEntry(e);
  indexCache.set(e, fields);
  return fields;
}

/**
 * Filter + rank `entries` for `query`. Returns the matches in
 * relevance order; ties keep the caller's order (stable sort).
 * An empty query returns the input untouched.
 */
export function searchEntries(entries: VaultEntry[], query: string): VaultEntry[] {
  const tokens = normalizeForSearch(query).split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return entries;
  const scored: Array<{ e: VaultEntry; score: number; idx: number }> = [];
  entries.forEach((e, idx) => {
    const score = scoreEntry(indexedFields(e), tokens);
    if (score >= 0) scored.push({ e, score, idx });
  });
  scored.sort((a, b) => b.score - a.score || a.idx - b.idx);
  return scored.map((s) => s.e);
}
