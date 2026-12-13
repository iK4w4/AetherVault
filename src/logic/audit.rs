//! Vault health audit — port of 1.1.0's `audit.ts`.
//!
//! Findings: weak (zxcvbn score ≤ 1, title + username as user
//! inputs), reused (same password on 2+ active logins), insecure
//! URL (plain http://), no-2FA (the site supports TOTP but the
//! entry stores none). Site checks run over every active login,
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
}

impl IssueKind {
    fn weight(self) -> u32 {
        match self {
            IssueKind::Weak => 12,
            IssueKind::Reused => 9,
            IssueKind::NoTwoFactor => 5,
            IssueKind::InsecureUrl => 3,
        }
    }

    fn slug(self) -> &'static str {
        match self {
            IssueKind::Weak => "weak",
            IssueKind::Reused => "reused",
            IssueKind::InsecureUrl => "insecure-url",
            IssueKind::NoTwoFactor => "no-2fa",
        }
    }

    /// Plain-words filter heading.
    pub fn heading(self) -> &'static str {
        match self {
            IssueKind::Weak => "Weak Passwords",
            IssueKind::Reused => "Reused Passwords",
            IssueKind::NoTwoFactor => "Logins Without 2FA",
            IssueKind::InsecureUrl => "Logins on Unsafe Websites",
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
        }
    }
}

pub fn normalize_domain(raw_url: &str) -> Option<String> {
    let raw = raw_url.trim();
    if raw.is_empty() {
        return None;
    }
    let no_scheme = match raw.find("://") {
        Some(p) => raw[p + 3..].split("://").next().unwrap_or(""),
        None => raw,
    };
    let mut host = no_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(at) = host.rfind('@') {
        host = &host[at + 1..];
    }
    let host = if host.starts_with('[') {
        match host.find(']') {
            Some(end) => &host[..=end],
            None => host,
        }
    } else {
        match host.rfind(':') {
            Some(colon) => &host[..colon],
            None => host,
        }
    };
    let host = host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    // A trailing dot is the same host ("github.com." == "github.com").
    let host = host.trim_end_matches('.').to_string();
    (!host.is_empty()).then_some(host)
}

/// True when `domain` or any parent domain supports TOTP.
pub fn domain_supports_totp(domain: &str) -> bool {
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
}

impl Collector {
    fn uid(&mut self, base: String) -> String {
        if self.used_ids.insert(base.clone()) {
            return base;
        }
        let mut n = 2;
        loop {
            let candidate = format!("{base}-{n}");
            if self.used_ids.insert(candidate.clone()) {
                return candidate;
            }
            n += 1;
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
    let mut c = Collector {
        issues: Vec::new(),
        muted: Vec::new(),
        worst: HashMap::new(),
        used_ids: HashSet::new(),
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
            let others: Vec<&str> = group
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, g)| g.title.as_str())
                .collect();
            let mut desc = format!(
                "Same password as {}",
                others
                    .iter()
                    .take(2)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if others.len() > 2 {
                desc.push_str(&format!(" +{} more", others.len() - 2));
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

    for e in &active {
        if e.url.trim().to_lowercase().starts_with("http://") {
            c.push(
                e,
                IssueKind::InsecureUrl,
                Severity::Medium,
                "Unsafe Website Address",
                "This address starts with http:// instead of https://, so the connection isn't private. If the site offers https://, update the address here.".to_string(),
            );
        }
        if let Some(domain) = normalize_domain(&e.url) {
            if !has_valid_totp(e) && domain_supports_totp(&domain) {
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

    // Duplicates, in first-seen order.
    let mut group_order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, DuplicateGroup> = HashMap::new();
    for e in &active {
        let domain = normalize_domain(&e.url);
        if domain.is_none() && e.title.trim().is_empty() {
            continue;
        }
        let key = match &domain {
            Some(d) => format!("domain:{d}|{}", e.username.trim().to_lowercase()),
            None => format!(
                "account:{}|{}",
                e.title.trim().to_lowercase(),
                e.username.trim().to_lowercase()
            ),
        };
        let label = domain.unwrap_or_else(|| format!("{} (no website address)", e.title));
        let member = DuplicateMember {
            id: e.id.clone(),
            title: e.title.clone(),
            username: e.username.clone(),
            updated_at: e.updated_at,
            has_totp: has_valid_totp(e),
            password_length: e
                .password
                .as_ref()
                .filter(|p| !p.is_empty())
                .map(|p| p.chars().count()),
        };
        groups
            .entry(key.clone())
            .or_insert_with(|| {
                group_order.push(key.clone());
                DuplicateGroup {
                    label,
                    members: Vec::new(),
                }
            })
            .members
            .push(member);
    }
    let mut duplicates: Vec<DuplicateGroup> = group_order
        .iter()
        .filter_map(|k| groups.remove(k))
        .filter(|g| g.members.len() > 1)
        .collect();
    duplicates.sort_by_key(|g| std::cmp::Reverse(g.members.len()));

    let by_risk = |a: &Issue, b: &Issue| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| compare_titles(&a.entry_title, &b.entry_title))
    };
    c.issues.sort_by(by_risk);
    c.muted.sort_by(by_risk);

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
        // Same population as total_logins (non-muted), so the
        // protected/total pair can never read e.g. 3/2.
        totp_protected: active
            .iter()
            .filter(|e| e.audit_muted != Some(true) && has_valid_totp(e))
            .count(),
        issues: c.issues,
        muted_issues: c.muted,
        duplicates,
    }
}

/// Locale-style title comparison (case-insensitive first, then
/// exact), close to `localeCompare` for the strings titles hold.
pub fn compare_titles(a: &str, b: &str) -> std::cmp::Ordering {
    let fold = |s: &str| super::search::normalize(s);
    fold(a).cmp(&fold(b)).then_with(|| a.cmp(b))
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
        assert_eq!(r.no_two_factor_count, 1);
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
}
