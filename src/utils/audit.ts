/**
 * Vault health audit — runs entirely in the frontend now.
 *
 * It moved out of Rust because honest weak-password detection
 * needs zxcvbn (dictionary/l33t/date/sequence matchers), which
 * lives here; the old Rust audit graded with the same pool×length
 * estimator that called "correct horse battery staple" strong,
 * and it also penalized password AGE — NIST SP 800-63B says not
 * to force periodic changes, so the "old/aging" finding class is
 * retired entirely.
 *
 * Finding classes:
 * - weak: zxcvbn score ≤ 1 (with the entry's title + username as
 *   user inputs, so "mybank-jdoe-2024" scores honestly).
 * - reused: the same password on 2+ active logins.
 * - insecure-url: the entry URL is plain http://.
 * - no-2fa: the site supports TOTP (2FA Directory snapshot) but
 *   the entry has no TOTP secret stored.
 *
 * The site-level checks (insecure-url, no-2fa) run over ALL
 * active logins, including passwordless ones — passkey-only
 * and username-only entries still have a site whose transport
 * and 2FA posture matter. Weak/reused inherently need a
 * password. The score denominator counts every non-muted
 * active login, since any of them can now be charged.
 *
 * Score: every entry is charged ONCE, at its worst finding's
 * weight (weak 12, reused 9, no-2fa 5, insecure-url 3), and the
 * score is 100 × (1 − charged / (12 × totalLogins)), clamped to
 * [0, 100]. An empty vault scores 100.
 *
 * Entries the user muted (`auditMuted`) are audited but reported
 * separately in `mutedIssues` and excluded from counts + score.
 * Duplicates: active logins grouped by normalized domain; entries
 * without a URL group by title+username instead, so URL-less
 * duplicates surface too. Duplicate entries in the report carry
 * `passwordLength` instead of the password, like before.
 */

import {
  AuditIssue,
  DuplicateGroup,
  HealthReport,
  VaultEntry,
} from '../types/vault';
import { evaluatePasswordStrength } from './strength';
import { TWOFA_DOMAINS } from './twofa-domains';

const WEIGHTS = { weak: 12, reused: 9, 'no-2fa': 5, 'insecure-url': 3 } as const;

export function normalizeDomain(rawUrl?: string): string | null {
  const raw = (rawUrl || '').trim();
  if (!raw) return null;
  const noScheme = raw.includes('://') ? raw.split('://')[1] : raw;
  let host = noScheme.split(/[/?#]/)[0];
  const at = host.lastIndexOf('@');
  if (at >= 0) host = host.slice(at + 1);
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    host = end >= 0 ? host.slice(0, end + 1) : host;
  } else {
    const colon = host.lastIndexOf(':');
    if (colon >= 0) host = host.slice(0, colon);
  }
  host = host.toLowerCase();
  if (host.startsWith('www.')) host = host.slice(4);
  return host || null;
}

/** True when `domain` or any parent domain is in the 2FA set. */
export function domainSupportsTotp(domain: string): boolean {
  let d = domain.toLowerCase();
  for (;;) {
    if (TWOFA_DOMAINS.has(d)) return true;
    const dot = d.indexOf('.');
    if (dot < 0) return false;
    d = d.slice(dot + 1);
  }
}

function isTrashed(e: VaultEntry): boolean {
  return e.trashedAt != null && e.trashedAt !== 0;
}

/** Strength results cached by password + user inputs: the
 * audit re-runs on every entries change, and without this
 * every small edit re-scored EVERY password in the vault
 * through zxcvbn. Bounded — cleared wholesale when full. */
const strengthCache = new Map<string, Awaited<ReturnType<typeof evaluatePasswordStrength>>>();

/** Drop every cached plaintext password + strength result.
 * Called when the vault locks: the cache keys ARE passwords,
 * so leaving it populated keeps up to 500 of them in memory
 * for the whole locked session. */
export function clearStrengthCache(): void {
  strengthCache.clear();
}

async function evaluateCached(
  password: string,
  userInputs: string[]
): Promise<Awaited<ReturnType<typeof evaluatePasswordStrength>>> {
  const key = `${password}\n${userInputs.join('\n')}`;
  const hit = strengthCache.get(key);
  if (hit) return hit;
  const result = await evaluatePasswordStrength(password, userInputs);
  if (strengthCache.size >= 500) strengthCache.clear();
  strengthCache.set(key, result);
  return result;
}

export async function computeAudit(entries: VaultEntry[]): Promise<HealthReport> {
  const activeLogins = entries.filter(
    (e) => !isTrashed(e) && e.category === 'login'
  );
  const withPassword = activeLogins.filter((e) => (e.password || '').length > 0);
  // Muted entries are audited (their findings are reported
  // separately) but excluded from the score AND its
  // denominator, per the contract in the header: counting
  // them in `total` while never charging them would inflate
  // the score just for muting things.
  const total = activeLogins.filter((e) => !e.auditMuted).length;

  const issues: AuditIssue[] = [];
  const mutedIssues: AuditIssue[] = [];
  const worstWeight = new Map<string, number>();
  const usedIds = new Set<string>();
  const uid = (base: string): string => {
    if (!usedIds.has(base)) {
      usedIds.add(base);
      return base;
    }
    let n = 2;
    while (usedIds.has(`${base}-${n}`)) n++;
    usedIds.add(`${base}-${n}`);
    return `${base}-${n}`;
  };

  const push = (e: VaultEntry, issue: Omit<AuditIssue, 'id' | 'entryId' | 'entryTitle' | 'username' | 'url'>) => {
    const full: AuditIssue = {
      ...issue,
      id: uid(`${e.id}-${issue.type}`),
      entryId: e.id,
      entryTitle: e.title,
      username: e.username,
      url: e.url,
    };
    if (e.auditMuted) {
      mutedIssues.push(full);
    } else {
      issues.push(full);
      const w = WEIGHTS[issue.type];
      if (w > (worstWeight.get(e.id) ?? 0)) worstWeight.set(e.id, w);
    }
  };

  // Reuse groups first (exact password match among active logins).
  const byPassword = new Map<string, VaultEntry[]>();
  for (const e of withPassword) {
    const key = e.password as string;
    const group = byPassword.get(key);
    if (group) group.push(e);
    else byPassword.set(key, [e]);
  }
  for (const group of byPassword.values()) {
    if (group.length < 2) continue;
    group.forEach((e, i) => {
      const others = group.filter((_, j) => j !== i).map((g) => g.title);
      let desc = `Shared with ${others.slice(0, 2).join(', ')}`;
      if (others.length > 2) desc += ` +${others.length - 2} more`;
      desc += '. Give each account its own password.';
      push(e, {
        type: 'reused',
        severity: 'high',
        title: 'Reused Password',
        description: desc,
      });
    });
  }

  // Password checks (these inherently need a password).
  for (const e of withPassword) {
    const strength = await evaluateCached(e.password as string, [
      e.title,
      e.username || '',
    ]);
    if (strength.score <= 1) {
      push(e, {
        type: 'weak',
        severity: 'high',
        title: 'Weak Password',
        description: `About ${strength.entropyBits} bits against a guessing attack. ${strength.feedback}`,
      });
    }
  }

  // Site checks: about the site, not the password, so they
  // run over every active login — a passwordless entry on
  // plain http:// was previously invisible to the audit.
  for (const e of activeLogins) {
    if ((e.url || '').trim().toLowerCase().startsWith('http://')) {
      push(e, {
        type: 'insecure-url',
        severity: 'medium',
        title: 'Insecure Website Address',
        description:
          'This login uses plain http://, which sends the sign-in page unencrypted. Switch it to https:// if the site supports it.',
      });
    }
    const domain = normalizeDomain(e.url);
    if (domain && !(e.totpSecret || '').trim() && domainSupportsTotp(domain)) {
      push(e, {
        type: 'no-2fa',
        severity: 'medium',
        title: 'Two-Factor Authentication Not Set Up',
        description: `${domain} supports authenticator-app codes, but this entry has none stored. Turn on 2FA at the site, then save the secret here.`,
      });
    }
  }

  // Duplicates: by domain, or by title+username when URL-less.
  const groups = new Map<string, { label: string; entries: VaultEntry[] }>();
  for (const e of activeLogins) {
    const domain = normalizeDomain(e.url);
    const key = domain
      ? `domain:${domain}`
      : `account:${e.title.trim().toLowerCase()}|${(e.username || '').trim().toLowerCase()}`;
    if (!domain && !e.title.trim()) continue;
    const label = domain ?? `${e.title} (no website address)`;
    // Redaction must cover every secret on the entry, not
    // just the password: the report object is display data,
    // and TOTP secrets, card codes, password history and
    // hidden custom fields have no business riding along.
    const redacted: VaultEntry = { ...e };
    if (redacted.password) {
      redacted.passwordLength = [...redacted.password].length;
      delete redacted.password;
    }
    // The secret itself is deleted, but whether one EXISTS
    // is exactly what the merge dialog needs to show.
    redacted.hasTotp = Boolean((e.totpSecret || '').trim());
    delete redacted.totpSecret;
    delete redacted.cardCvv;
    delete redacted.cardPin;
    delete redacted.passwordHistory;
    if (redacted.customFields) {
      redacted.customFields = redacted.customFields.map((f) =>
        f.hidden ? { ...f, value: '' } : f
      );
    }
    const group = groups.get(key);
    if (group) group.entries.push(redacted);
    else groups.set(key, { label, entries: [redacted] });
  }
  const duplicates: DuplicateGroup[] = [...groups.values()]
    .filter((g) => g.entries.length > 1)
    .map((g) => ({ domain: g.label, entries: g.entries }))
    .sort((a, b) => b.entries.length - a.entries.length);

  const severityRank = (s: AuditIssue['severity']) =>
    s === 'critical' ? 0 : s === 'high' ? 1 : 2;
  const byRisk = (a: AuditIssue, b: AuditIssue) =>
    severityRank(a.severity) - severityRank(b.severity) ||
    a.entryTitle.localeCompare(b.entryTitle);
  issues.sort(byRisk);
  mutedIssues.sort(byRisk);

  const count = (list: AuditIssue[], t: AuditIssue['type']) =>
    list.filter((i) => i.type === t).length;

  let score = 100;
  if (total > 0) {
    let charged = 0;
    for (const w of worstWeight.values()) charged += w;
    score = Math.round(100 * (1 - charged / (WEIGHTS.weak * total)));
    score = Math.max(0, Math.min(100, score));
  }

  return {
    score,
    totalLogins: total,
    weakCount: count(issues, 'weak'),
    reusedCount: count(issues, 'reused'),
    insecureUrlCount: count(issues, 'insecure-url'),
    noTwoFactorCount: count(issues, 'no-2fa'),
    issues,
    mutedIssues,
    duplicates,
  };
}
