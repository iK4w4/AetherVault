import { describe, expect, it } from 'vitest';
import { VaultEntry } from '../types/vault';
import {
  clearStrengthCache,
  computeAudit,
  domainSupportsTotp,
  normalizeDomain,
} from './audit';

let seq = 0;
function login(partial: Partial<VaultEntry>): VaultEntry {
  seq += 1;
  return {
    id: `e${seq}`,
    category: 'login',
    title: `Site ${seq}`,
    favorite: false,
    tags: [],
    notes: '',
    customFields: [],
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_000_000,
    trashedAt: null,
    username: 'user',
    password: 'X9$kQ!2mZp#8vL4nW7',
    ...partial,
  };
}

describe('normalizeDomain', () => {
  it('parses hosts like the old Rust audit did', () => {
    expect(normalizeDomain('https://WWW.GitHub.com/settings')).toBe('github.com');
    expect(normalizeDomain('github.com')).toBe('github.com');
    expect(normalizeDomain('https://user:pw@sub.example.com:8080/x?y=1#z')).toBe(
      'sub.example.com'
    );
    expect(normalizeDomain('')).toBeNull();
    expect(normalizeDomain(undefined)).toBeNull();
  });
});

describe('domainSupportsTotp', () => {
  it('matches parents by suffix walk', () => {
    expect(domainSupportsTotp('github.com')).toBe(true);
    expect(domainSupportsTotp('mail.github.com')).toBe(true);
    expect(domainSupportsTotp('definitely-not-a-real-site-xyz.example')).toBe(false);
  });
});

describe('clearStrengthCache', () => {
  it('clears cached plaintext-keyed strength results; audit still works after', async () => {
    const entries = [login({ title: 'Cached', password: 'password', url: '' })];
    const before = await computeAudit(entries);
    expect(before.weakCount).toBe(1);
    // Locking calls this: no throw, and a later audit (next
    // unlock) recomputes the same verdicts from scratch.
    clearStrengthCache();
    const after = await computeAudit(entries);
    expect(after.weakCount).toBe(1);
    expect(after.score).toBe(before.score);
  });
});

describe('computeAudit', () => {
  it('flags weak, reused, insecure-url and no-2fa; charges each entry once', async () => {
    const entries = [
      login({ title: 'GitHub', password: 'password', url: 'https://github.com' }),
      login({ title: 'GitLab', password: 'password', url: 'http://gitlab.com' }),
      login({ title: 'Bank', password: 'X9$kQ!2mZp#8vL4nW7', url: 'https://github.com' }),
    ];
    const report = await computeAudit(entries);
    expect(report.totalLogins).toBe(3);
    expect(report.weakCount).toBe(2);
    expect(report.reusedCount).toBe(2);
    expect(report.insecureUrlCount).toBe(1);
    // github.com + gitlab.com both support TOTP; no entry has a secret.
    expect(report.noTwoFactorCount).toBe(3);
    // Worst-per-entry: e1 weak 12, e2 weak 12, e3 no-2fa 5 → 29 / 36.
    expect(report.score).toBe(Math.round(100 * (1 - 29 / 36)));
    expect(report.issues.some((i) => (i.type as string) === 'old')).toBe(false);
  });

  it('an old but strong password produces no finding (age is not audited)', async () => {
    const old = Date.now() - 400 * 24 * 60 * 60 * 1000;
    const entries = [
      login({ title: 'Old', password: 'correct-horse-battery-staple-9', url: '', createdAt: old, updatedAt: old }),
    ];
    const report = await computeAudit(entries);
    expect(report.issues).toHaveLength(0);
    expect(report.score).toBe(100);
  });

  it('muted entries are reported separately and do not affect the score', async () => {
    const entries = [
      login({ title: 'Muted', password: 'password', url: 'https://example.com', auditMuted: true }),
      login({ title: 'Fine', password: 'X9$kQ!2mZp#8vL4nW7', url: '' }),
    ];
    const report = await computeAudit(entries);
    expect(report.weakCount).toBe(0);
    expect(report.mutedIssues.length).toBeGreaterThan(0);
    expect(report.score).toBe(100);
  });

  it('muted entries leave the score denominator entirely', async () => {
    // One muted weak entry + one unmuted weak entry. If the
    // muted entry still counted in the denominator, the score
    // would be 50; excluded, the single counted entry's worst
    // charge (weak, 12) fills its whole 12-point share → 0.
    const entries = [
      login({ title: 'Muted', password: 'password', url: '', auditMuted: true }),
      login({ title: 'Weak', password: 'password', url: '' }),
    ];
    const report = await computeAudit(entries);
    expect(report.score).toBe(0);
    expect(report.weakCount).toBe(1);
  });

  it('groups duplicates by domain and by title+username when URL-less', async () => {
    const entries = [
      login({ title: 'GH 1', url: 'https://github.com/a', totpSecret: 'JBSWY3DPEHPK3PXP' }),
      login({ title: 'GH 2', url: 'https://www.github.com/b', totpSecret: 'JBSWY3DPEHPK3PXP' }),
      login({ title: 'Router', url: '', username: 'admin' }),
      login({ title: 'Router', url: '', username: 'admin' }),
    ];
    const report = await computeAudit(entries);
    expect(report.duplicates).toHaveLength(2);
    const gh = report.duplicates.find((g) => g.domain === 'github.com');
    expect(gh?.entries).toHaveLength(2);
    // Passwords are stripped from the report, lengths kept.
    expect(gh?.entries[0].password).toBeUndefined();
    expect(gh?.entries[0].passwordLength).toBeGreaterThan(0);
    // So is every other live secret the redacted copies carry.
    expect(gh?.entries[0].totpSecret).toBeUndefined();
    expect(gh?.entries[0].passwordHistory).toBeUndefined();
  });

  it('empty vault scores 100 with no findings', async () => {
    const report = await computeAudit([]);
    expect(report.score).toBe(100);
    expect(report.totalLogins).toBe(0);
    expect(report.issues).toHaveLength(0);
  });

  it('trashed and non-login entries are ignored', async () => {
    const entries = [
      login({ title: 'Trashed', password: 'password', trashedAt: 1_700_000_000_000 }),
      login({ title: 'Note', category: 'note', password: 'password' }),
    ];
    const report = await computeAudit(entries);
    expect(report.totalLogins).toBe(0);
    expect(report.issues).toHaveLength(0);
  });

  it('flags site problems on passwordless logins too', async () => {
    // Passkey-only / username-only entries have no password
    // to grade, but their site's transport and 2FA posture
    // still matter — and they count in the score denominator.
    const entries = [
      login({ title: 'Passkey Bank', password: '', url: 'http://github.com/login' }),
    ];
    const report = await computeAudit(entries);
    expect(report.totalLogins).toBe(1);
    expect(report.insecureUrlCount).toBe(1);
    expect(report.noTwoFactorCount).toBe(1);
    expect(report.weakCount).toBe(0);
    // Worst charge is no-2fa (5) of a 12-point entry budget.
    expect(report.score).toBe(Math.round(100 * (1 - 5 / 12)));
  });

  it('marks duplicate copies with hasTotp instead of the secret', async () => {
    const entries = [
      login({ title: 'A', password: 'Str0ng!Passphrase-2026-x', url: 'https://dup.example.com', totpSecret: 'JBSWY3DPEHPK3PXP' }),
      login({ title: 'B', password: 'An0ther!Passphrase-2026-y', url: 'https://dup.example.com' }),
    ];
    const report = await computeAudit(entries);
    expect(report.duplicates).toHaveLength(1);
    const [first, second] = report.duplicates[0].entries;
    expect(first.hasTotp).toBe(true);
    expect(second.hasTotp).toBe(false);
    expect(first.totpSecret).toBeUndefined();
  });
});
