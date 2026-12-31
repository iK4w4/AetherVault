//! Vault health audit — port of 1.1.0's `audit.ts`.
//!
//! Findings: weak (zxcvbn score ≤ 1, title + username as user
//! inputs), reused (same password on 2+ active logins), insecure
//! URL (plain http://), no-2FA (the site supports TOTP but the
//! entry stores none), invalid-2FA (a saved setup key that does
//! not decode). Site checks run over every active login,
//! passwordless ones included. Each entry is charged once at its
//! worst finding (weak 12, reused 9, no-2FA 5, insecure 3); score =
//! 100·(1 − charged / max-chargeable), where an entry's maximum is
//! 12 with a password and 5 without one (a passwordless login can
//! only be charged for site findings, so it must not dilute the
//! denominator as if it could be weak). Muted entries are reported
//! separately and leave the score, its denominator and the
//! TOTP-protected count. A stored TOTP secret only counts when it
//! actually validates. Duplicates: by normalised domain+username,
//! else by title+username (two accounts on one site are not
//! duplicates of each other).

use std::collections::{HashMap, HashSet};

use super::strength::StrengthCache;
use super::twofa_domains::TWOFA_DOMAINS;
use crate::model::{Category, VaultEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueKind {
    Weak,
    Reused,
    InsecureUrl,
    NoTwoFactor,
    InvalidTotp,
    ExpiredCard,
    ExpiringSoonCard,
    InvalidCardExpiry,
    InvalidCardNumber,
}

impl IssueKind {
    fn weight(self) -> u32 {
        match self {
            IssueKind::Weak => 12,
            IssueKind::Reused => 9,
            IssueKind::NoTwoFactor => 5,
            // A saved setup key that cannot decode is no protection
            // at all, so it charges the same as no 2FA.
            IssueKind::InvalidTotp => 5,
            IssueKind::InsecureUrl => 3,
            // Cards are not logins, so they are outside the score
            // denominator — an expired or expiring-soon card is
            // flagged, never charged against the health score.
            IssueKind::ExpiredCard => 0,
            IssueKind::ExpiringSoonCard => 0,
            IssueKind::InvalidCardExpiry => 0,
            IssueKind::InvalidCardNumber => 0,
        }
    }

    fn slug(self) -> &'static str {
        match self {
            IssueKind::Weak => "weak",
            IssueKind::Reused => "reused",
            IssueKind::InsecureUrl => "insecure-url",
            IssueKind::NoTwoFactor => "no-2fa",
            IssueKind::InvalidTotp => "invalid-totp",
            IssueKind::ExpiredCard => "expired-card",
            IssueKind::ExpiringSoonCard => "expiring-soon-card",
            IssueKind::InvalidCardExpiry => "invalid-card-expiry",
            IssueKind::InvalidCardNumber => "invalid-card-number",
        }
    }

    /// Plain-words filter heading.
    pub fn heading(self) -> &'static str {
        match self {
            IssueKind::Weak => "Weak Passwords",
            IssueKind::Reused => "Reused Passwords",
            IssueKind::NoTwoFactor => "Logins Without 2FA",
            IssueKind::InvalidTotp => "Logins With an Invalid 2FA Key",
            IssueKind::InsecureUrl => "Logins on Unsafe Websites",
            IssueKind::ExpiredCard => "Expired Cards",
            IssueKind::ExpiringSoonCard => "Cards Expiring Soon",
            IssueKind::InvalidCardExpiry => "Cards With an Invalid Expiry",
            IssueKind::InvalidCardNumber => "Cards With an Invalid Number",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    pub id: String,
    pub entry_id: String,
    pub entry_title: String,
    pub username: String,
    pub kind: IssueKind,
    pub severity: Severity,
    pub title: &'static str,
    pub description: String,
}

/// A duplicate-group member: display data only, no secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct DuplicateMember {
    pub id: String,
    pub title: String,
    pub username: String,
    pub updated_at: i64,
    pub has_totp: bool,
    /// `None` when the entry has no password.
    pub password_length: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DuplicateGroup {
    pub label: String,
    pub members: Vec<DuplicateMember>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct HealthReport {
    pub score: u32,
    pub total_logins: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub insecure_url_count: usize,
    pub no_two_factor_count: usize,
    pub invalid_totp_count: usize,
    pub expired_count: usize,
    pub expiring_soon_count: usize,
    pub invalid_expiry_count: usize,
    pub invalid_card_number_count: usize,
    pub totp_protected: usize,
    pub issues: Vec<Issue>,
    pub muted_issues: Vec<Issue>,
    pub duplicates: Vec<DuplicateGroup>,
}

impl HealthReport {
    pub fn count(&self, kind: IssueKind) -> usize {
        match kind {
            IssueKind::Weak => self.weak_count,
            IssueKind::Reused => self.reused_count,
            IssueKind::InsecureUrl => self.insecure_url_count,
            IssueKind::NoTwoFactor => self.no_two_factor_count,
            IssueKind::InvalidTotp => self.invalid_totp_count,
            IssueKind::ExpiredCard => self.expired_count,
            IssueKind::ExpiringSoonCard => self.expiring_soon_count,
            IssueKind::InvalidCardExpiry => self.invalid_expiry_count,
            IssueKind::InvalidCardNumber => self.invalid_card_number_count,
        }
    }
}

/// Invisible formatting marks pasted from web/RTL text (the
/// same set search::normalize strips): a zero-width space
/// inside a host ("gith\u{200b}ub.com") is not whitespace, so
/// `trim()` misses it and the audit groups that entry under a
/// different domain than the clean one — duplicate-domain and
/// TOTP checks then miss it.
fn is_invisible_format(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{200b}'
                | '\u{200c}'
                | '\u{200d}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2060}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{feff}'
        )
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2061}'..='\u{2064}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || ('\u{fe00}'..='\u{fe0f}').contains(&c)
        || ('\u{e0100}'..='\u{e01ef}').contains(&c)
}

/// Strip invisible paste marks from a comparison key
/// (usernames, titles) before grouping duplicates: the domain
/// half already goes through `normalize_domain`, but the
/// username/title halves only `trim()`ed, so "alice" and
/// "ali\u{200c}ce" (ZWNJ, typed constantly in Persian text)
/// formed two groups for the same account and the health
/// report missed the duplicate. Passwords are NOT stripped
/// here — a pasted invisible mark in a password is a real,
/// different credential.
fn strip_invisible_marks(s: &str) -> String {
    s.chars().filter(|c| !is_invisible_format(*c)).collect()
}

/// Duplicate-grouping key form: invisible marks stripped,
/// trimmed, lowercased — one allocation in the common case
/// (nothing to strip, already trimmed and lowercase) instead
/// of a strip pass plus a lowercase pass.
fn comparison_key(s: &str) -> String {
    let stripped;
    let base = if s.chars().any(is_invisible_format) {
        stripped = strip_invisible_marks(s);
        &stripped
    } else {
        s
    };
    let trimmed = base.trim();
    if trimmed.chars().any(char::is_uppercase) {
        trimmed.to_lowercase()
    } else {
        trimmed.to_string()
    }
}

pub fn normalize_domain(raw_url: &str) -> Option<String> {
    let raw: String = raw_url
        .chars()
        .filter(|c| !is_invisible_format(*c))
        .collect();
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // The authority part of a hierarchical URL, or None for an
    // opaque scheme. Backslash is a delimiter everywhere a
    // slash is: browsers treat "https://example.com\\reset?token=…"
    // and "https:\\\\example.com" as host + path, so splitting
    // only on '/' glued the secret path onto the "host" — and
    // search indexed it. Opaque schemes (mailto:, data:,
    // javascript:, tel:, otpauth: without //, …) have no host
    // at all: their body can be a secret, so they yield None
    // instead of a fake domain like "mailto".
    const OPAQUE_SCHEMES: &[&str] = &[
        "mailto",
        "data",
        "javascript",
        "vbscript",
        "tel",
        "sms",
        "about",
        "chrome",
        "blob",
        "file",
        "urn",
        "geo",
        "bitcoin",
        "magnet",
        "view-source",
        "otpauth",
        "steam",
    ];
    const SPECIAL_SCHEMES: &[&str] = &["http", "https", "ws", "wss", "ftp", "ftps"];
    let rest: &str = if let Some(r) = raw
        .strip_prefix("//")
        .or_else(|| raw.strip_prefix("\\\\"))
        .or_else(|| raw.strip_prefix("/\\"))
        .or_else(|| raw.strip_prefix("\\/"))
    {
        r
    } else if let Some(colon) = raw.find(':') {
        let scheme = &raw[..colon];
        let after = &raw[colon + 1..];
        let scheme_shaped = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
        if !scheme_shaped {
            raw
        } else {
            let scheme_lower = scheme.to_lowercase();
            if OPAQUE_SCHEMES.contains(&scheme_lower.as_str()) {
                return None;
            }
            // "example.com:8080/path" / "localhost:8080" is a
            // host with a port, not a scheme: digits after the
            // colon, then a delimiter or the end.
            let port_like = {
                let digits = after.bytes().take_while(u8::is_ascii_digit).count();
                digits > 0
                    && after[digits..]
                        .chars()
                        .next()
                        .is_none_or(|c| matches!(c, '/' | '\\' | '?' | '#'))
            };
            if port_like && !SPECIAL_SCHEMES.contains(&scheme_lower.as_str()) {
                raw
            } else if SPECIAL_SCHEMES.contains(&scheme_lower.as_str()) {
                // Browsers fold every leading slash/backslash
                // run for special schemes: "https:////host"
                // is host, not an empty authority. Checked
                // before the generic two-delimiter branch.
                after.trim_start_matches(['/', '\\'])
            } else if after.starts_with("//")
                || after.starts_with("\\\\")
                || after.starts_with("/\\")
                || after.starts_with("\\/")
            {
                &after[2..]
            } else {
                // scheme:path with no authority — opaque.
                return None;
            }
        }
    } else {
        raw
    };
    let mut host = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    if let Some(at) = host.rfind('@') {
        host = &host[at + 1..];
    }
    let host = if host.starts_with('[') {
        let end = host.find(']')?;
        // Validate the tail: "[::1]junk" / "[::1]:not-a-port"
        // must not normalize to the valid "[::1]".
        let tail = &host[end + 1..];
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        &host[..=end]
    } else {
        match host.find(':') {
            Some(colon) => {
                let port = &host[colon + 1..];
                if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                &host[..colon]
            }
            None => host,
        }
    };
    let host = host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    // A trailing dot is the same host ("github.com." == "github.com").
    let host = host.trim_end_matches('.').to_string();
    if host.is_empty()
        || host.chars().any(|c| {
            c.is_whitespace() || matches!(c, '"' | '<' | '>' | '`' | '^' | '{' | '}' | '|')
        })
    {
        return None;
    }
    Some(host)
}

/// True when `domain` or any parent domain supports TOTP.
pub fn domain_supports_totp(domain: &str) -> bool {
    // Fast path, no allocation: a domain from normalize_domain
    // is already lowercase with no trailing dot, so the suffix
    // walk can binary-search slices of the input. Anything else
    // (uppercase, trailing dots) takes the allocating fold.
    if !domain.ends_with('.') && !domain.chars().any(char::is_uppercase) {
        let mut d = domain;
        loop {
            if TWOFA_DOMAINS.binary_search(&d).is_ok() {
                return true;
            }
            match d.find('.') {
                Some(dot) => d = &d[dot + 1..],
                None => return false,
            }
        }
    }
    let mut d = domain.to_lowercase().trim_end_matches('.').to_string();
    loop {
        if TWOFA_DOMAINS.binary_search(&d.as_str()).is_ok() {
            return true;
        }
        match d.find('.') {
            Some(dot) => d = d[dot + 1..].to_string(),
            None => return false,
        }
    }
}

/// A TOTP secret only protects the entry when it validates —
/// a stored typo is not 2FA.
fn has_valid_totp(e: &VaultEntry) -> bool {
    !e.totp().trim().is_empty() && super::totp_input::is_valid(e.totp())
}

struct Collector {
    issues: Vec<Issue>,
    muted: Vec<Issue>,
    /// Worst charge per entry INSTANCE (pointer identity): two
    /// entries sharing an id (damaged/merged vault) are charged
    /// separately, matching the denominator that counts both.
    worst: HashMap<usize, u32>,
    used_ids: HashSet<String>,
    next_suffix: HashMap<String, usize>,
}

impl Collector {
    fn uid(&mut self, base: String) -> String {
        if self.used_ids.insert(base.clone()) {
            self.next_suffix.insert(base.clone(), 2);
            return base;
        }
        // Resume from the last suffix tried for this base:
        // restarting at 2 made duplicate-id vaults quadratic.
        let mut n = *self.next_suffix.get(&base).unwrap_or(&2);
        loop {
            let candidate = format!("{base}-{n}");
            n += 1;
            if self.used_ids.insert(candidate.clone()) {
                self.next_suffix.insert(base, n);
                return candidate;
            }
        }
    }

    fn push(
        &mut self,
        e: &VaultEntry,
        kind: IssueKind,
        severity: Severity,
        title: &'static str,
        description: String,
    ) {
        let issue = Issue {
            id: self.uid(format!("{}-{}", e.id, kind.slug())),
            entry_id: e.id.clone(),
            entry_title: e.title.clone(),
            username: e.username.clone(),
            kind,
            severity,
            title,
            description,
        };
        if e.audit_muted == Some(true) {
            self.muted.push(issue);
        } else {
            self.issues.push(issue);
            let w = self
                .worst
                .entry(std::ptr::from_ref(e) as usize)
                .or_insert(0);
            *w = (*w).max(kind.weight());
        }
    }
}

pub fn compute(entries: &[VaultEntry], cache: &StrengthCache) -> HealthReport {
    let active: Vec<&VaultEntry> = entries
        .iter()
        .filter(|e| !e.is_trashed() && e.category == Category::Login)
        .collect();
    let with_password: Vec<&VaultEntry> = active
        .iter()
        .copied()
        .filter(|e| !e.password().is_empty())
        .collect();
    let total = active
        .iter()
        .filter(|e| e.audit_muted != Some(true))
        .count();
    // Per-entry facts the loops below each used to recompute:
    // normalize_domain ran twice per login (site checks, then
    // duplicate grouping) and TOTP validity up to three times
    // (invalid-key check, duplicate member, protected count).
    // Computed once, aligned with `active`.
    let domains: Vec<Option<String>> = active.iter().map(|e| normalize_domain(&e.url)).collect();
    let valid_totp: Vec<bool> = active.iter().map(|e| has_valid_totp(e)).collect();
    let mut c = Collector {
        issues: Vec::new(),
        muted: Vec::new(),
        worst: HashMap::new(),
        used_ids: HashSet::new(),
        next_suffix: HashMap::new(),
    };

    // Reuse groups, in first-seen order.
    let mut order: Vec<&str> = Vec::new();
    let mut by_password: HashMap<&str, Vec<&VaultEntry>> = HashMap::new();
    for e in &with_password {
        let group = by_password.entry(e.password()).or_default();
        if group.is_empty() {
            order.push(e.password());
        }
        group.push(e);
    }
    for pw in &order {
        let group = &by_password[pw];
        if group.len() < 2 {
            continue;
        }
        for (i, e) in group.iter().enumerate() {
            // Only the first two others and the count are shown;
            // collecting every other title per member made a
            // large reuse group quadratic.
            let mut shown: Vec<&str> = Vec::with_capacity(2);
            for (j, g) in group.iter().enumerate() {
                if j != i {
                    shown.push(g.title.as_str());
                    if shown.len() == 2 {
                        break;
                    }
                }
            }
            let others_len = group.len() - 1;
            let mut desc = format!("Same password as {}", shown.join(", "));
            if others_len > 2 {
                desc.push_str(&format!(" +{} more", others_len - 2));
            }
            desc.push_str(". If one site leaks it, the others are at risk, so give each account its own password.");
            c.push(
                e,
                IssueKind::Reused,
                Severity::High,
                "Reused Password",
                desc,
            );
        }
    }

    for e in &with_password {
        let strength = cache.get(e.password(), &[&e.title, &e.username]);
        if strength.score <= 1 {
            c.push(
                e,
                IssueKind::Weak,
                Severity::High,
                "Weak Password",
                format!(
                    "This password would be too easy to guess. {}",
                    strength.feedback
                ),
            );
        }
    }

    for (i, e) in active.iter().enumerate() {
        // Scheme from the cleaned URL, like normalize_domain:
        // "http:host", "http:/host", backslash forms and
        // invisible marks in the prefix are the same
        // unencrypted address a browser would open.
        let cleaned: String = e.url.chars().filter(|c| !is_invisible_format(*c)).collect();
        let url = cleaned.trim();
        if url
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("http:"))
            && normalize_domain(url).is_some()
        {
            c.push(
                e,
                IssueKind::InsecureUrl,
                Severity::Medium,
                "Unsafe Website Address",
                "This address starts with http:// instead of https://, so the connection isn't private. If the site offers https://, update the address here.".to_string(),
            );
        }
        if e.has_totp() && !valid_totp[i] {
            // A saved key that cannot decode is not "no 2FA" — the
            // user thinks the entry is protected, and the old
            // NoTwoFactor finding told them they had saved no key
            // at all. Flagged on any domain, not just the 2FA
            // directory: a broken key produces no codes anywhere.
            c.push(
                e,
                IssueKind::InvalidTotp,
                Severity::Medium,
                "Invalid 2FA Setup Key",
                "The saved 2FA setup key doesn't decode, so this entry can't produce sign-in codes. Replace it with a fresh setup key from the site.".to_string(),
            );
        } else if let Some(domain) = &domains[i] {
            if !valid_totp[i] && domain_supports_totp(domain) {
                c.push(
                    e,
                    IssueKind::NoTwoFactor,
                    Severity::Medium,
                    "2FA Not Turned On",
                    format!("{domain} offers 2FA sign-in codes, but you haven't saved a setup key here. Turn on 2FA on the site, then add the setup key to this entry."),
                );
            }
        }
    }

    // Expired cards: the detail view, list row, editor and search
    // already flag them (runs 98–102), but the health audit never
    // did — `compute` takes no "now", and none existed until
    // `card::current_year_month`. Cards are not logins,
    // so they stay out of the score denominator; the issue
    // carries weight 0 and never charges the score.
    let (year, month) = super::card::current_year_month();
    for e in entries
        .iter()
        .filter(|e| !e.is_trashed() && e.category == Category::Card)
    {
        if let Some(exp) = e.card_expiry.as_deref() {
            if super::card::expiry_is_expired(exp, year, month) {
                c.push(
                e,
                IssueKind::ExpiredCard,
                Severity::Medium,
                "Expired Card",
                format!("This card expired {exp}. Update the expiry date, or remove the card if you no longer use it."),
            );
            } else if super::card::expiry_is_expiring_soon(exp, year, month) {
                // Else-if with the expired branch, so an expired
                // card never carries both findings.
                c.push(
                    e,
                    IssueKind::ExpiringSoonCard,
                    Severity::Medium,
                    "Card Expiring Soon",
                    format!("This card expires {exp}. Update the expiry date before it lapses, or remove the card if you no longer use it."),
                );
            } else if !exp.is_empty() && !super::card::expiry_has_valid_format(exp) {
                // Unparseable: `expiry_is_expired` and
                // `expiry_is_expiring_soon` both read it as
                // not-expired, so a card imported with one
                // ("13/29", "28.12" — `normalize_expiry` leaves
                // shapes it cannot read raw) got no finding at
                // all. Empty means no expiry set, not invalid.
                c.push(
                    e,
                    IssueKind::InvalidCardExpiry,
                    Severity::Medium,
                    "Invalid Card Expiry",
                    format!("This card's expiry date \"{exp}\" isn't a real month/year. Fix the expiry date, or remove the card if you no longer use it."),
                );
            }
        }
        // Separate if, not else-if: a bad number and a bad expiry
        // are independent findings, and a card can carry both.
        // The editor warns on a failing Luhn (editor.rs) but only
        // while editing — an imported card with a mistyped number
        // got no finding anywhere. Same 13-digit floor as the
        // editor: shorter numbers are partial/legacy, not a
        // failed checksum.
        if super::card::number_is_invalid(&e.card_number) {
            c.push(
                e,
                IssueKind::InvalidCardNumber,
                Severity::Medium,
                "Invalid Card Number",
                "This card number fails its checksum — it was probably mistyped. Check the number, or remove the card if you no longer use it."
                    .to_string(),
            );
        }
    }

    // Duplicates, in first-seen order.
    let mut group_order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, DuplicateGroup> = HashMap::new();
    for (i, e) in active.iter().enumerate() {
        let domain = &domains[i];
        // Same strip as the no-URL key below: a title of only
        // invisible paste marks reads as blank, so the entry has
        // no identity to group under (editor/import now refuse
        // such titles, but older vaults can still hold one).
        if domain.is_none() && strip_invisible_marks(&e.title).trim().is_empty() {
            continue;
        }
        let username_key = comparison_key(&e.username);
        // The title key is only needed for URL-less entries;
        // computing it for every login was a wasted strip +
        // lowercase per entry.
        let key = match domain {
            Some(d) => format!("domain:{d}|{username_key}"),
            None => format!("account:{}|{username_key}", comparison_key(&e.title)),
        };
        let member = DuplicateMember {
            id: e.id.clone(),
            title: e.title.clone(),
            username: e.username.clone(),
            updated_at: e.updated_at,
            has_totp: valid_totp[i],
            password_length: e
                .password
                .as_ref()
                // An invisible-only password (old vaults can still
                // hold one — the editor refuses them )
                // is no usable credential, so it reads as "No
                // password" instead of "· 8 chars": `is_empty`
                // misses zero-width/BOM marks, none of which is
                // whitespace.
                .filter(|p| !super::validate::has_no_visible_characters(p))
                .map(|p| p.chars().count()),
        };
        // The label is built only when a group is first seen,
        // not cloned/formatted for every member.
        use std::collections::hash_map::Entry;
        match groups.entry(key) {
            Entry::Occupied(mut slot) => slot.get_mut().members.push(member),
            Entry::Vacant(slot) => {
                group_order.push(slot.key().clone());
                slot.insert(DuplicateGroup {
                    label: match domain {
                        Some(d) => d.clone(),
                        None => format!("{} (no website address)", e.title),
                    },
                    members: vec![member],
                });
            }
        }
    }
    let mut duplicates: Vec<DuplicateGroup> = group_order
        .iter()
        .filter_map(|k| groups.remove(k))
        .filter(|g| g.members.len() > 1)
        .collect();
    duplicates.sort_by_key(|g| std::cmp::Reverse(g.members.len()));

    // Same order as severity, then compare_titles — but the
    // folded title is computed once per issue, not once per
    // comparison (compare_titles normalizes both sides, so the
    // comparator form re-folded every title O(log n) times).
    let risk_key = |i: &Issue| {
        (
            i.severity,
            title_fold(&i.entry_title),
            i.entry_title.clone(),
        )
    };
    c.issues.sort_by_cached_key(risk_key);
    c.muted.sort_by_cached_key(risk_key);

    let count = |k: IssueKind| c.issues.iter().filter(|i| i.kind == k).count();
    // Denominator: each counted entry's maximum possible charge.
    let max_chargeable: u32 = active
        .iter()
        .filter(|e| e.audit_muted != Some(true))
        .map(|e| if e.password().is_empty() { 5 } else { 12 })
        .sum();
    let score = if max_chargeable > 0 {
        let charged: u32 = c.worst.values().sum();
        let s = (100.0 * (1.0 - f64::from(charged) / f64::from(max_chargeable))).round();
        s.clamp(0.0, 100.0) as u32
    } else {
        100
    };
    HealthReport {
        score,
        total_logins: total,
        weak_count: count(IssueKind::Weak),
        reused_count: count(IssueKind::Reused),
        insecure_url_count: count(IssueKind::InsecureUrl),
        no_two_factor_count: count(IssueKind::NoTwoFactor),
        invalid_totp_count: count(IssueKind::InvalidTotp),
        expired_count: count(IssueKind::ExpiredCard),
        expiring_soon_count: count(IssueKind::ExpiringSoonCard),
        invalid_expiry_count: count(IssueKind::InvalidCardExpiry),
        invalid_card_number_count: count(IssueKind::InvalidCardNumber),
        // Same population as total_logins (non-muted), so the
        // protected/total pair can never read e.g. 3/2.
        totp_protected: active
            .iter()
            .zip(&valid_totp)
            .filter(|(e, valid)| e.audit_muted != Some(true) && **valid)
            .count(),
        issues: c.issues,
        muted_issues: c.muted,
        duplicates,
    }
}

/// Locale-style title comparison (case-insensitive first, then
/// exact), close to `localeCompare` for the strings titles hold.
/// The sort key `compare_titles` folds a title to, exposed so
/// list sorts can compute it once per entry
/// (`sort_by_cached_key`) instead of re-normalizing both
/// titles on every comparison.
pub fn title_fold(s: &str) -> String {
    // A title with no visible characters folds to "" via
    // search::normalize, so it sorted before every real title
    // — while the list row displays it as "Untitled Entry"
    // (ui/vault/list.rs). Sort it where it shows.
    if super::validate::has_no_visible_characters(s) {
        // Same fallback the list row displays, normalized
        // like every other title so case folds match.
        super::search::normalize("Untitled Entry")
    } else {
        super::search::normalize(s)
    }
}

pub fn compare_titles(a: &str, b: &str) -> std::cmp::Ordering {
    title_fold(a).cmp(&title_fold(b)).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    //! Ported from audit.test.ts.
    use super::*;

    fn login(f: impl FnOnce(&mut VaultEntry)) -> VaultEntry {
        let mut e = VaultEntry::new(Category::Login, 1_700_000_000_000);
        e.title = "Site".into();
        e.username = "user".into();
        e.password = Some("X9$kQ!2mZp#8vL4nW7".into());
        f(&mut e);
        e
    }

    fn audit(entries: &[VaultEntry]) -> HealthReport {
        compute(entries, &StrengthCache::default())
    }

    #[test]
    fn parses_hosts_like_the_old_rust_audit_did() {
        assert_eq!(
            normalize_domain("https://WWW.GitHub.com/settings").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("github.com").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://user:pw@sub.example.com:8080/x?y=1#z").as_deref(),
            Some("sub.example.com")
        );
        assert_eq!(normalize_domain(""), None);
    }

    #[test]
    fn normalize_domain_backslash_and_opaque_schemes() {
        // Backslash is a path delimiter to browsers: the secret
        // path must not glue onto the host.
        for url in [
            r"https://example.com\reset?token=sekrit",
            r"https:\\example.com\login",
            r"https:\example.com",
            r"\\example.com\share",
            "https:example.com/login",
            "//example.com/login",
            "example.com:8080/login",
            "localhost:8080/login",
        ] {
            assert_eq!(
                normalize_domain(url).as_deref(),
                Some(if url.contains("localhost") {
                    "localhost"
                } else {
                    "example.com"
                }),
                "{url}"
            );
        }
        // Opaque schemes have no host; their body may be a secret.
        for url in [
            "mailto:alice@example.com",
            "data:text/plain,sekrit",
            "javascript:alert(1)",
            "tel:+15551234567",
            "about:config",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP",
            "steam://JBSWY3DPEHPK3PXP",
            "custom-scheme:some/path",
            "file:///home/user/secret.txt",
        ] {
            assert_eq!(normalize_domain(url), None, "{url}");
        }
    }

    #[test]
    fn normalize_domain_special_scheme_slash_run_and_bracket_tail() {
        assert_eq!(
            normalize_domain("https:////github.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(normalize_domain("https://[::1]junk"), None);
        assert_eq!(normalize_domain("https://[::1]:not-a-port"), None);
        assert_eq!(
            normalize_domain("https://[::1]:8443/x").as_deref(),
            Some("[::1]")
        );
    }

    #[test]
    fn normalize_domain_strips_invisible_paste_marks() {
        // Explicit \u escapes — no invisible chars in source.
        assert_eq!(
            normalize_domain("https://gith\u{200b}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://\u{feff}github.com").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://github\u{202e}.com").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://github\u{fe00}.com").as_deref(),
            Some("github.com")
        );
        // Variation selectors supplement (U+E0100-U+E01EF):
        // same class as U+FE00-U+FE0F, invisible in the host.
        assert_eq!(
            normalize_domain("https://gith\u{e0100}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{200c}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{200d}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{61c}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{180e}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{2066}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{2069}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{2061}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{2064}ub.com/x").as_deref(),
            Some("github.com")
        );
        // Control characters (BEL, DEL, C1 NEL): invisible, not
        // whitespace — the editor refuses them at save time, but
        // an old vault can still hold one, and the strip missed
        // them, so the host grouped under a phantom domain.
        assert_eq!(
            normalize_domain("https://gith\u{7}ub.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://\u{7f}github.com").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_domain("https://gith\u{85}ub.com/x").as_deref(),
            Some("github.com")
        );
    }

    #[test]
    fn matches_parents_by_suffix_walk() {
        assert!(domain_supports_totp("github.com"));
        assert!(domain_supports_totp("mail.github.com"));
        assert!(!domain_supports_totp(
            "definitely-not-a-real-site-xyz.example"
        ));
    }

    #[test]
    fn clearing_the_strength_cache_keeps_results_stable() {
        let entries = [login(|e| {
            e.title = "Cached".into();
            e.password = Some("password".into());
        })];
        let cache = StrengthCache::default();
        let before = compute(&entries, &cache);
        assert_eq!(before.weak_count, 1);
        cache.clear();
        let after = compute(&entries, &cache);
        assert_eq!(after.weak_count, 1);
        assert_eq!(after.score, before.score);
    }

    #[test]
    fn flags_weak_reused_insecure_and_no_2fa_charging_each_entry_once() {
        let entries = [
            login(|e| {
                e.title = "GitHub".into();
                e.password = Some("password".into());
                e.url = "https://github.com".into();
            }),
            login(|e| {
                e.title = "GitLab".into();
                e.password = Some("password".into());
                e.url = "http://gitlab.com".into();
            }),
            login(|e| {
                e.title = "Bank".into();
                e.url = "https://github.com".into();
            }),
        ];
        let r = audit(&entries);
        assert_eq!(r.total_logins, 3);
        assert_eq!(r.weak_count, 2);
        assert_eq!(r.reused_count, 2);
        assert_eq!(r.insecure_url_count, 1);
        assert_eq!(r.no_two_factor_count, 3);
        assert_eq!(
            f64::from(r.score),
            (100.0 * (1.0 - 29.0 / 36.0_f64)).round()
        );
    }

    #[test]
    fn an_old_but_strong_password_produces_no_finding() {
        let r = audit(&[login(|e| {
            e.title = "Old".into();
            e.password = Some("correct-horse-battery-staple-9".into());
            e.created_at = 1;
            e.updated_at = 1;
        })]);
        assert!(r.issues.is_empty());
        assert_eq!(r.score, 100);
    }

    #[test]
    fn muted_entries_are_reported_separately_and_do_not_affect_the_score() {
        let r = audit(&[
            login(|e| {
                e.title = "Muted".into();
                e.password = Some("password".into());
                e.url = "https://example.com".into();
                e.audit_muted = Some(true);
            }),
            login(|e| e.title = "Fine".into()),
        ]);
        assert_eq!(r.weak_count, 0);
        assert!(!r.muted_issues.is_empty());
        assert_eq!(r.score, 100);
    }

    #[test]
    fn muted_entries_leave_the_score_denominator_entirely() {
        let r = audit(&[
            login(|e| {
                e.title = "Muted".into();
                e.password = Some("password".into());
                e.audit_muted = Some(true);
            }),
            login(|e| {
                e.title = "Weak".into();
                e.password = Some("password".into());
            }),
        ]);
        assert_eq!(r.score, 0);
        assert_eq!(r.weak_count, 1);
    }

    #[test]
    fn groups_duplicates_by_domain_and_by_title_username_when_url_less() {
        let r = audit(&[
            login(|e| {
                e.title = "GH 1".into();
                e.url = "https://github.com/a".into();
                e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
            }),
            login(|e| {
                e.title = "GH 2".into();
                e.url = "https://www.github.com/b".into();
                e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
            }),
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
            }),
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
            }),
        ]);
        assert_eq!(r.duplicates.len(), 2);
        let gh = r
            .duplicates
            .iter()
            .find(|g| g.label == "github.com")
            .unwrap();
        assert_eq!(gh.members.len(), 2);
        assert!(gh.members[0].password_length.unwrap() > 0);
    }

    #[test]
    fn duplicate_member_with_only_an_invisible_password_has_no_password_length() {
        let r = audit(&[
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
            }),
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
                // Eight zero-width non-joiners: an old vault can
                // still hold one (the editor refuses them now); the member line must read "No password",
                // not "· 8 chars".
                e.password =
                    Some("\u{200c}\u{200c}\u{200c}\u{200c}\u{200c}\u{200c}\u{200c}\u{200c}".into());
            }),
        ]);
        assert_eq!(r.duplicates.len(), 1);
        let members = &r.duplicates[0].members;
        assert_eq!(members.len(), 2);
        assert!(members[0].password_length.is_some());
        assert!(members[1].password_length.is_none());
    }

    #[test]
    fn empty_vault_scores_100_with_no_findings() {
        let r = audit(&[]);
        assert_eq!(r.score, 100);
        assert_eq!(r.total_logins, 0);
        assert!(r.issues.is_empty());
    }

    #[test]
    fn trashed_and_non_login_entries_are_ignored() {
        let r = audit(&[
            login(|e| {
                e.title = "Trashed".into();
                e.password = Some("password".into());
                e.trashed_at = Some(1_700_000_000_000);
            }),
            login(|e| {
                e.title = "Note".into();
                e.category = Category::Note;
                e.password = Some("password".into());
            }),
        ]);
        assert_eq!(r.total_logins, 0);
        assert!(r.issues.is_empty());
    }

    #[test]
    fn flags_site_problems_on_passwordless_logins_too() {
        let r = audit(&[login(|e| {
            e.title = "Passkey Bank".into();
            e.password = Some(String::new());
            e.url = "http://github.com/login".into();
        })]);
        assert_eq!(r.total_logins, 1);
        assert_eq!(r.insecure_url_count, 1);
        assert_eq!(r.no_two_factor_count, 1);
        assert_eq!(r.weak_count, 0);
        // Charged at its worst (no-2FA, 5) out of a passwordless
        // entry's maximum charge (5), not diluted by 12.
        assert_eq!(r.score, 0);
    }

    #[test]
    fn duplicates_need_the_same_username_on_the_same_domain() {
        let r = audit(&[
            login(|e| {
                e.title = "GH alice".into();
                e.username = "alice".into();
                e.url = "https://github.com".into();
            }),
            login(|e| {
                e.title = "GH bob".into();
                e.username = "bob".into();
                e.url = "https://github.com".into();
            }),
            login(|e| {
                e.title = "GH alice 2".into();
                e.username = "Alice".into();
                e.url = "https://www.github.com./".into();
            }),
        ]);
        assert_eq!(r.duplicates.len(), 1);
        assert_eq!(r.duplicates[0].members.len(), 2);
        assert_eq!(
            normalize_domain("https://github.com./x").as_deref(),
            Some("github.com")
        );
        assert!(domain_supports_totp("github.com."));
    }

    #[test]
    fn duplicates_group_names_differing_only_by_invisible_marks() {
        let r = audit(&[
            login(|e| {
                e.title = "GH alice".into();
                e.username = "alice".into();
                e.url = "https://github.com".into();
            }),
            login(|e| {
                e.title = "GH alice 2".into();
                // ZWNJ inside the username, as typed in Persian text.
                e.username = "ali\u{200c}ce".into();
                e.url = "https://github.com".into();
            }),
            login(|e| {
                e.title = "Rout\u{200b}er".into();
                e.username = "admin".into();
            }),
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
            }),
        ]);
        assert_eq!(r.duplicates.len(), 2);
        assert!(r.duplicates.iter().all(|g| g.members.len() == 2));
    }

    #[test]
    fn url_less_entry_with_only_an_invisible_title_is_not_a_duplicate() {
        let r = audit(&[
            login(|e| {
                // Zero-width space + ZWNJ only — no visible title.
                e.title = "\u{200b}\u{200c}".into();
                e.username = "admin".into();
            }),
            login(|e| {
                e.title = "\u{feff}".into();
                e.username = "admin".into();
            }),
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
            }),
            login(|e| {
                e.title = "Router".into();
                e.username = "admin".into();
            }),
        ]);
        // Only the visible-title pair groups; the invisible-title
        // entries have no identity to group under.
        assert_eq!(r.duplicates.len(), 1);
        assert_eq!(r.duplicates[0].members.len(), 2);
    }

    #[test]
    fn invalid_totp_secret_is_not_protection_and_counts_are_consistent() {
        let r = audit(&[
            login(|e| {
                e.title = "Typo 2FA".into();
                e.url = "https://github.com".into();
                e.totp_secret = Some("not-a-secret!!".into());
            }),
            login(|e| {
                e.title = "Muted 2FA".into();
                e.url = "https://github.com".into();
                e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
                e.audit_muted = Some(true);
            }),
        ]);
        assert_eq!(r.total_logins, 1);
        assert_eq!(r.totp_protected, 0);
        // The broken key is now its own finding, not "no 2FA" —
        // a key IS saved, it just cannot decode.
        assert_eq!(r.invalid_totp_count, 1);
        assert_eq!(r.no_two_factor_count, 0);
    }

    #[test]
    fn health_audit_flags_an_invalid_totp_secret_as_its_own_finding() {
        let r = audit(&[
            login(|e| {
                e.title = "Typo 2FA".into();
                e.url = "https://github.com".into();
                e.totp_secret = Some("JBSW!".into());
            }),
            login(|e| {
                e.title = "Typo Elsewhere".into();
                e.url = "https://example.com".into();
                e.totp_secret = Some("JBSW!".into());
            }),
            login(|e| {
                e.title = "Good 2FA".into();
                e.url = "https://github.com".into();
                e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
            }),
        ]);
        assert_eq!(r.invalid_totp_count, 2);
        assert_eq!(r.no_two_factor_count, 0);
        assert_eq!(r.totp_protected, 1);
        assert!(r
            .issues
            .iter()
            .filter(|i| i.kind == IssueKind::InvalidTotp)
            .all(|i| i.title == "Invalid 2FA Setup Key"));
    }

    #[test]
    fn duplicate_ids_are_each_charged_in_the_score() {
        let mut a = login(|e| {
            e.title = "A".into();
            e.password = Some("password".into());
        });
        let mut b = login(|e| {
            e.title = "B".into();
            e.password = Some("password".into());
        });
        a.id = "same-id".into();
        b.id = "same-id".into();
        let r = audit(&[a, b]);
        assert_eq!(r.weak_count, 2);
        // Both charged 12 of 24, not one collapsed charge of 12.
        assert_eq!(r.score, 0);
    }

    #[test]
    fn marks_duplicate_copies_with_has_totp_instead_of_the_secret() {
        let r = audit(&[
            login(|e| {
                e.title = "A".into();
                e.password = Some("Str0ng!Passphrase-2026-x".into());
                e.url = "https://dup.example.com".into();
                e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
            }),
            login(|e| {
                e.title = "B".into();
                e.password = Some("An0ther!Passphrase-2026-y".into());
                e.url = "https://dup.example.com".into();
            }),
        ]);
        assert_eq!(r.duplicates.len(), 1);
        assert!(r.duplicates[0].members[0].has_totp);
        assert!(!r.duplicates[0].members[1].has_totp);
    }

    #[test]
    fn compare_titles_sorts_invisible_only_titles_as_untitled_entry() {
        // The list row displays an invisible-only title as
        // "Untitled Entry", but compare_titles folded
        // it to "" via search::normalize, so it sorted before
        // every real title instead of under "U" where it shows.
        use std::cmp::Ordering;
        assert_eq!(compare_titles("\u{200c}", "Apple"), Ordering::Greater);
        assert_eq!(compare_titles("\u{200c}", "Zebra"), Ordering::Less);
        assert_eq!(compare_titles("Bank", "Bank\u{200c}"), Ordering::Less);
    }

    fn card(expiry: &str) -> VaultEntry {
        let mut e = VaultEntry::new(Category::Card, 1_700_000_000_000);
        e.title = "Card".into();
        e.card_expiry = Some(expiry.into());
        e
    }

    #[test]
    fn health_audit_flags_cards_expiring_soon_without_charging_the_score() {
        // The detail view, list row, editor and search already
        // flag cards expiring soon (runs 104–106, 108), and the
        // audit flags expired cards — but a card
        // expiring this month got no audit finding. The expiry
        // is built off the real clock so the test holds
        // whenever it runs.
        let (year, month) = super::super::card::current_year_month();
        let soon = format!("{:02}/{:02}", month, year % 100);
        let r = audit(&[card(&soon), card("12/99"), card("01/20")]);
        assert_eq!(r.expiring_soon_count, 1);
        assert_eq!(r.expired_count, 1);
        assert_eq!(r.issues.len(), 2);
        let soon_issue = r
            .issues
            .iter()
            .find(|i| i.kind == IssueKind::ExpiringSoonCard)
            .expect("expiring-soon issue");
        assert_eq!(soon_issue.title, "Card Expiring Soon");
        // Cards are not logins, so they sit outside the score
        // denominator — the flag must not move the score.
        assert_eq!(r.score, 100);
    }

    #[test]
    fn health_audit_flags_cards_with_an_invalid_expiry_without_charging_the_score() {
        // The audit flags expired cards and cards
        // expiring soon — but an unparseable expiry
        // ("13/29", "28.12") read as not-expired in both checks,
        // so an imported card carrying one got no finding at all:
        // `normalize_expiry` leaves shapes it cannot read raw,
        // and the editor's `valid_expiry` only guards new saves.
        // "12/99" is a real date, "" means no expiry set.
        let r = audit(&[card("13/29"), card("28.12"), card("12/99"), card("")]);
        assert_eq!(r.invalid_expiry_count, 2);
        assert_eq!(r.issues.len(), 2);
        assert!(r
            .issues
            .iter()
            .all(|i| i.kind == IssueKind::InvalidCardExpiry));
        assert_eq!(r.issues[0].title, "Invalid Card Expiry");
        // Cards are not logins, so they sit outside the score
        // denominator — the flag must not move the score.
        assert_eq!(r.score, 100);
        // A trashed card with an invalid expiry is not flagged.
        let mut trashed = card("13/29");
        trashed.trashed_at = Some(1_700_000_000_000);
        assert_eq!(audit(&[trashed]).invalid_expiry_count, 0);
    }

    #[test]
    fn health_audit_flags_cards_with_an_invalid_number_without_charging_the_score() {
        // The editor warns on a failing Luhn while editing, but
        // an imported card with a mistyped number got no audit
        // finding at all. "4111 1111 1111 1112" fails Luhn by
        // one digit; "4111 1111 1111 1111" passes; "4111" is too
        // short to judge, "" means no number stored.
        fn card_with_number(number: &str) -> VaultEntry {
            let mut e = card("12/99");
            e.card_number = number.into();
            e
        }
        let r = audit(&[
            card_with_number("4111 1111 1111 1112"),
            card_with_number("4111 1111 1111 1111"),
            card_with_number("4111"),
            card_with_number(""),
        ]);
        assert_eq!(r.invalid_card_number_count, 1);
        assert_eq!(r.issues.len(), 1);
        assert_eq!(r.issues[0].kind, IssueKind::InvalidCardNumber);
        assert_eq!(r.issues[0].title, "Invalid Card Number");
        // Cards are not logins, so they sit outside the score
        // denominator — the flag must not move the score.
        assert_eq!(r.score, 100);
        // A trashed card with an invalid number is not flagged.
        let mut trashed = card_with_number("4111 1111 1111 1112");
        trashed.trashed_at = Some(1_700_000_000_000);
        assert_eq!(audit(&[trashed]).invalid_card_number_count, 0);
    }

    #[test]
    fn health_audit_flags_expired_cards_without_charging_the_score() {
        // The detail view, list row, editor and search already
        // flagged expired cards (runs 98–102), but the health
        // audit never did — `compute` took no "now" until
        // `card::current_year_month`. "01/20" expired
        // in 2020 and "12/99" runs to 2099, so the test holds
        // whenever it runs.
        let r = audit(&[card("01/20"), card("12/99")]);
        assert_eq!(r.expired_count, 1);
        assert_eq!(r.issues.len(), 1);
        assert_eq!(r.issues[0].kind, IssueKind::ExpiredCard);
        assert_eq!(r.issues[0].title, "Expired Card");
        // Cards are not logins, so they sit outside the score
        // denominator — the flag must not move the score.
        assert_eq!(r.score, 100);
        // A trashed expired card is not flagged.
        let mut trashed = card("01/20");
        trashed.trashed_at = Some(1_700_000_000_000);
        assert_eq!(audit(&[trashed]).expired_count, 0);
    }
}
