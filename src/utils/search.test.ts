import { describe, expect, it } from 'vitest';
import { VaultEntry } from '../types/vault';
import { normalizeForSearch, searchEntries } from './search';

let seq = 0;
function entry(partial: Partial<VaultEntry>): VaultEntry {
  seq += 1;
  return {
    id: `s${seq}`,
    category: 'login',
    title: `Entry ${seq}`,
    favorite: false,
    tags: [],
    notes: '',
    customFields: [],
    createdAt: seq,
    updatedAt: seq,
    trashedAt: null,
    ...partial,
  };
}

describe('normalizeForSearch', () => {
  it('folds diacritics and case', () => {
    expect(normalizeForSearch('Café Über')).toBe('cafe uber');
  });
  it('unifies Arabic yeh/kaf to Persian', () => {
    expect(normalizeForSearch('علي كريم')).toBe(normalizeForSearch('علی کریم'));
  });
  it('folds Arabic-Indic and Persian digits', () => {
    expect(normalizeForSearch('١٢٣ ۴۵۶')).toBe('123 456');
  });
});

describe('searchEntries', () => {
  it('multi-token AND across different fields', () => {
    const a = entry({ title: 'GitHub', username: 'john' });
    const b = entry({ title: 'GitLab', username: 'jane' });
    const out = searchEntries([a, b], 'git john');
    expect(out.map((e) => e.id)).toEqual([a.id]);
  });

  it('ranks title hits above notes hits', () => {
    const inNotes = entry({ title: 'Other', notes: 'my bank login' });
    const inTitle = entry({ title: 'Bank' });
    const out = searchEntries([inNotes, inTitle], 'bank');
    expect(out.map((e) => e.id)).toEqual([inTitle.id, inNotes.id]);
  });

  it('does not index hidden custom field values or full card numbers', () => {
    const secret = entry({
      title: 'Vault',
      customFields: [{ id: 'f1', label: 'Recovery', value: 'hidden-treasure', hidden: true }],
    });
    expect(searchEntries([secret], 'hidden-treasure')).toHaveLength(0);
    expect(searchEntries([secret], 'recovery')).toHaveLength(1); // label is indexed

    const card = entry({
      category: 'card',
      title: 'Visa',
      cardNumber: '4111 1111 1111 1111',
    });
    expect(searchEntries([card], '4111111111111111')).toHaveLength(0);
    expect(searchEntries([card], '1111')).toHaveLength(1); // last 4 searchable
  });

  it('does not match the URL scheme as a token', () => {
    const e = entry({ title: 'Site', url: 'https://github.com/login' });
    expect(searchEntries([e], 'https')).toHaveLength(0);
    expect(searchEntries([e], 'github')).toHaveLength(1);
  });

  it('never indexes passwords', () => {
    const e = entry({ title: 'Site', password: 'supersecretvalue' });
    expect(searchEntries([e], 'supersecretvalue')).toHaveLength(0);
  });

  it('matches Persian text typed with Arabic letters', () => {
    const e = entry({ title: 'بانک ملی', username: 'کاوه' });
    expect(searchEntries([e], 'بانك')).toHaveLength(1);
  });

  it('cached index stays correct across repeated searches and entry replacement', () => {
    const e = entry({ title: 'Alpha Bank', username: 'john' });
    expect(searchEntries([e], 'alpha')).toHaveLength(1);
    expect(searchEntries([e], 'alpha')).toHaveLength(1);
    expect(searchEntries([e], 'gamma')).toHaveLength(0);
    // Edits replace the entry object, so a same-id replacement
    // is indexed fresh — the cache is keyed by object, not id.
    const edited = { ...e, title: 'Gamma Bank' };
    expect(searchEntries([edited], 'gamma')).toHaveLength(1);
    expect(searchEntries([edited], 'alpha')).toHaveLength(0);
  });

  it('empty query returns input order untouched', () => {
    const a = entry({});
    const b = entry({});
    expect(searchEntries([a, b], '  ')).toEqual([a, b]);
  });
});
