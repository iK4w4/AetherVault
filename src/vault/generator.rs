//! Smart password generator — three modes:
//! 1. **Cryptographic random** — CSPRNG characters with class toggles
//!    and an unambiguous-only filter (no `0/O`, `1/l/I`, …).
//! 2. **Diceware passphrase** — words drawn uniformly from the
//!    embedded EFF large wordlist (7,776 words, ~12.92 bits of
//!    entropy per word), custom separator, optional
//!    capitalization and trailing digit.
//! 3. **Recovery key** — 120-bit key (24 random bytes, 5 bits per
//!    character) rendered as grouped characters for the
//!    Emergency Recovery Sheet.
//!
//! All randomness comes from `rand::rngs::SysRng`. No `thread_rng`, no
//! seeded PRNG; word/char selection uses `random_range` (uniform
//! Lemire sampling, bias below 2^-48).

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::RngExt;
use zeroize::Zeroizing;

use crate::errors::{Result, VaultError};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?";
const UNAMBIGUOUS_DROP: &[char] = &['0', 'O', '1', 'l', 'I', '|', '`', '\''];

/// Exact entropy of the construction `generate_random`
/// actually performs: one guaranteed pick from each enabled
/// class, the remaining positions drawn from the full pool,
/// then a uniform shuffle.
///
/// A string `s` whose class counts are `c_i` has probability
/// `∏c_i · (L−k)!/L! / (∏n_i · P^(L−k))` (the guaranteed pick
/// for class `i` can land on any of its `c_i` positions), so
/// with `m = L−k` fills:
///
/// `H = Σ log2 n_i + m·log2 P + log2(L!/m!) − Σ E[log2 c_i]`,
/// where `c_i = 1 + Binomial(m, n_i/P)`.
///
/// (The naive `length * log2(pool)` overstates it slightly:
/// the guaranteed picks are conditioned on their class. The
/// guaranteed-picks-plus-fills sum without the shuffle terms
/// understates it by several bits at the default options.)
/// Options `generate_random` would reject report 0.
pub fn random_entropy_bits(opts: &RandomOptions) -> f64 {
    let class = |set: &str| -> usize {
        set.chars()
            .filter(|c| !opts.unambiguous_only || !UNAMBIGUOUS_DROP.contains(c))
            .count()
    };
    let sizes: Vec<usize> = [
        (opts.lowercase, LOWER),
        (opts.uppercase, UPPER),
        (opts.digits, DIGITS),
        (opts.symbols, SYMBOLS),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, set)| class(set))
    .filter(|n| *n > 0)
    .collect();
    let k = sizes.len();
    if k == 0 || opts.length == 0 || opts.length > 256 || opts.length < k {
        return 0.0;
    }
    let pool: usize = sizes.iter().sum();
    let m = opts.length - k;
    let mut bits: f64 = sizes.iter().map(|n| (*n as f64).log2()).sum();
    bits += m as f64 * (pool as f64).log2();
    // log2(L! / m!) — the shuffle's contribution before the
    // class-count correction below.
    for j in (m + 1)..=opts.length {
        bits += (j as f64).log2();
    }
    for n in &sizes {
        bits -= expected_log2_count(m, *n as f64 / pool as f64);
    }
    bits
}

/// `E[log2(1 + X)]` for `X ~ Binomial(m, p)`, by pmf recurrence
/// (m ≤ 252 here, so this is cheap and stable).
fn expected_log2_count(m: usize, p: f64) -> f64 {
    if m == 0 || p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return ((m + 1) as f64).log2();
    }
    let mut pmf = (1.0 - p).powi(m as i32);
    let mut total = 0.0f64;
    for x in 0..=m {
        if x > 0 {
            total += pmf * ((x + 1) as f64).log2();
        }
        // P(X = x+1) from P(X = x).
        pmf *= (m - x) as f64 / (x + 1) as f64 * (p / (1.0 - p));
    }
    total
}

#[derive(Debug, Clone)]
pub struct RandomOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub unambiguous_only: bool,
}

impl Default for RandomOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            unambiguous_only: false,
        }
    }
}

/// Generated values are credentials: the result and every
/// intermediate that holds it (required picks, the pre-shuffle
/// string, the shuffle vector, passphrase parts) live in
/// `Zeroizing` buffers so no copy is left in freed heap.
pub fn generate_random(opts: &RandomOptions) -> Result<Zeroizing<String>> {
    if opts.length == 0 || opts.length > 256 {
        return Err(VaultError::Validation(
            "Password length must be between 1 and 256.".into(),
        ));
    }
    let mut pool = String::new();
    if opts.lowercase {
        pool.push_str(LOWER);
    }
    if opts.uppercase {
        pool.push_str(UPPER);
    }
    if opts.digits {
        pool.push_str(DIGITS);
    }
    if opts.symbols {
        pool.push_str(SYMBOLS);
    }
    if pool.is_empty() {
        return Err(VaultError::Validation(
            "Enable at least one character class.".into(),
        ));
    }
    if opts.unambiguous_only {
        pool.retain(|c| !UNAMBIGUOUS_DROP.contains(&c));
    }
    let chars: Vec<char> = pool.chars().collect();
    let mut rng = UnwrapErr(SysRng);
    let mut out = Zeroizing::new(String::with_capacity(opts.length));
    // Guarantee at least one character from each enabled class, then
    // fill the rest from the full pool and Fisher–Yates shuffle so the
    // guaranteed characters are not predictably positioned.
    let mut required: Zeroizing<Vec<char>> = Zeroizing::new(Vec::new());
    let class_sets: Vec<&str> = [
        (opts.lowercase, LOWER),
        (opts.uppercase, UPPER),
        (opts.digits, DIGITS),
        (opts.symbols, SYMBOLS),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, s)| *s)
    .collect();
    for set in &class_sets {
        let filtered: Vec<char> = set
            .chars()
            .filter(|c| !opts.unambiguous_only || !UNAMBIGUOUS_DROP.contains(c))
            .collect();
        if !filtered.is_empty() {
            required.push(filtered[rng.random_range(0..filtered.len())]);
        }
    }
    // A length shorter than the enabled class count is an
    // honest validation error, not a quietly dropped guarantee:
    // length 2 with all four classes would otherwise keep only
    // the first two.
    if opts.length < required.len() {
        return Err(VaultError::Validation(
            "Password length is shorter than the number of enabled character classes — each enabled class needs at least one character.".into(),
        ));
    }
    for c in required.iter().take(opts.length) {
        out.push(*c);
    }
    // Track the count instead of recounting the whole string
    // per pushed char (that made generation O(n²) in length).
    let mut count = out.chars().count();
    while count < opts.length {
        out.push(chars[rng.random_range(0..chars.len())]);
        count += 1;
    }
    let mut v: Zeroizing<Vec<char>> = Zeroizing::new(out.chars().collect());
    for i in (1..v.len()).rev() {
        let j = rng.random_range(0..=i);
        v.swap(i, j);
    }
    Ok(Zeroizing::new(v.iter().collect()))
}

#[derive(Debug, Clone)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub append_digit: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            // 6 words by default (~77.5 bits from the words
            // alone, ~80.9 with the digit).
            words: 6,
            separator: "-".to_string(),
            capitalize: false,
            append_digit: true,
        }
    }
}

/// Words that may be drawn for `separator`: a word containing
/// the separator (the EFF list's "drop-down", "felt-tip",
/// "t-shirt", "yo-yo" under the default "-") makes the joined
/// passphrase ambiguous — "yo-yo" + "castle" and "yo" is not a
/// word, but "drop-down-castle" parses two ways against
/// "drop" + "down-castle"-shaped draws in general, so distinct
/// draws collide and the claimed entropy overstates the real
/// distribution. Excluding those words keeps the entropy
/// figure exact for the construction.
fn eligible_words(separator: &str) -> Vec<&'static str> {
    if separator.is_empty() {
        return WORDLIST.clone();
    }
    WORDLIST
        .iter()
        .copied()
        .filter(|w| !w.contains(separator))
        .collect()
}

pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<Zeroizing<String>> {
    if opts.words == 0 || opts.words > 20 {
        return Err(VaultError::Validation(
            "Passphrase must have between 1 and 20 words.".into(),
        ));
    }
    let eligible = eligible_words(&opts.separator);
    let mut rng = UnwrapErr(SysRng);
    let mut parts: Vec<Zeroizing<String>> = Vec::with_capacity(opts.words);
    // Draw without replacement: a repeated word would cost
    // entropy the meter claims (log2(P(7776, words)) assumes
    // distinct draws), and a 20-word draw repeats ~2.4% of
    // the time with replacement. Rejection is cheap here —
    // at most 20 picks out of 7,776.
    let mut used: std::collections::HashSet<usize> = std::collections::HashSet::new();
    while parts.len() < opts.words {
        let idx = rng.random_range(0..eligible.len());
        if !used.insert(idx) {
            continue;
        }
        let word = eligible[idx];
        let mut w = Zeroizing::new(String::with_capacity(word.len() + 4));
        if opts.capitalize {
            let mut cs = word.chars();
            if let Some(first) = cs.next() {
                w.extend(first.to_uppercase());
                w.push_str(cs.as_str());
            } else {
                w.push_str(word);
            }
        } else {
            w.push_str(word);
        }
        parts.push(w);
    }
    // Exact capacity up front: growing a Zeroizing<String>
    // reallocates, and the freed earlier allocation held a
    // partial passphrase Zeroizing cannot wipe.
    let exact_len: usize = parts.iter().map(|p| p.len()).sum::<usize>()
        + opts.separator.len() * parts.len().saturating_sub(1)
        + if opts.append_digit {
            opts.separator.len() + 1
        } else {
            0
        };
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push_str(&opts.separator);
        }
        out.push_str(part);
    }
    if opts.append_digit {
        out.push_str(&opts.separator);
        out.push(char::from_digit(rng.random_range(0..10), 10).unwrap_or('0'));
    }
    Ok(out)
}

/// Exact entropy of a passphrase under this generator:
/// log2(P(eligible, words)) — draws are without replacement
///, so each pick has one fewer word to choose from,
/// and words containing the separator are excluded from the
/// pool (see `eligible_words`) — plus the optional digit.
/// Capitalising is deterministic, so it adds nothing. Options
/// `generate_passphrase` would reject report 0.
pub fn passphrase_entropy_bits(opts: &PassphraseOptions) -> f64 {
    if opts.words == 0 || opts.words > 20 {
        return 0.0;
    }
    let pool = eligible_words(&opts.separator).len();
    let mut bits = 0.0;
    for i in 0..opts.words {
        bits += ((pool - i) as f64).log2();
    }
    if opts.append_digit {
        bits += (10f64).log2();
    }
    bits
}

/// Recovery key: `AEV-` + 6 groups of 4 chars drawn from the
/// 32-char alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (no 0/1/I/O),
/// 24 random bytes mapped `byte % 32`.
pub const RECOVERY_ALPHABET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// Canonical grouped form: `AEV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (33 chars).
/// Returned in a `Zeroizing` buffer, and every intermediate copy
/// (random bytes, ungrouped body) is wiped on drop: the key is a
/// full vault credential, shown exactly once.
pub fn generate_recovery_key() -> Zeroizing<String> {
    let bytes = Zeroizing::new(crate::crypto::random_bytes::<24>());
    let alpha: Vec<char> = RECOVERY_ALPHABET.chars().collect();
    let body: Zeroizing<String> = Zeroizing::new(
        bytes
            .iter()
            .map(|b| alpha[(*b as usize) % alpha.len()])
            .collect(),
    );
    regroup_recovery(&body)
}

fn regroup_recovery(body: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(33));
    out.push_str("AEV");
    for chunk in body.as_bytes().chunks(4) {
        out.push('-');
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

/// Strict recovery-key normalisation: after stripping
/// non-alphanumerics and uppercasing, the input MUST be the 24-char
/// body (with `AEV` prepended) or the 27-char `AEV` + 24-char body,
/// and every body char must be in the recovery alphabet. Anything
/// else is a typo or a wrong key, not a recovery key — reject it
/// instead of silently accepting a truncated key that can never
/// unlock anything.
pub fn try_normalize_recovery_key(input: &str) -> Result<Zeroizing<String>> {
    // The cleaned copy is the recovery key itself: wipe it on
    // drop, like the regrouped result.
    let clean: Zeroizing<String> = Zeroizing::new(
        input
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    // A 24-char input starting with AEV is ambiguous: a
    // truncated full key, OR a legitimate bare body (A, E, V
    // are all in the recovery alphabet). It is accepted as a
    // body: rejecting it locked out the rare owner whose
    // generated body starts with AEV and who typed the bare
    // form. A truncated copy simply fails verification like
    // any wrong key.
    let body = match clean.len() {
        24 => clean.as_str(),
        27 if clean.starts_with("AEV") => &clean[3..],
        _ => {
            return Err(VaultError::Validation(format!(
                "Recovery key must be 24 characters (optionally prefixed with AEV); got {} after ignoring spaces and dashes.",
                clean.len()
            )))
        }
    };
    if !body.chars().all(|c| RECOVERY_ALPHABET.contains(c)) {
        return Err(VaultError::Validation(
            "Recovery key contains characters outside the recovery alphabet (A–Z except I/O, digits 2–9).".into(),
        ));
    }
    Ok(regroup_recovery(body))
}

/// The EFF large wordlist: 7,776 words (log2 = 12.92 bits of
/// entropy per word), embedded verbatim from `eff_wordlist.txt`
/// (one word per line, dice numbers stripped). The list is
/// published by the Electronic Frontier Foundation under CC BY
/// 3.0 (attribution in THIRD-PARTY.md).
const EFF_WORDLIST_TEXT: &str = include_str!("eff_wordlist.txt");

pub static WORDLIST: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| EFF_WORDLIST_TEXT.lines().collect());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_recovery_body_may_start_with_aev() {
        let body = format!("AEV{}", "A".repeat(21));
        let key = try_normalize_recovery_key(&body).expect("bare AEV body");
        assert_eq!(key.as_str(), "AEV-AEVA-AAAA-AAAA-AAAA-AAAA-AAAA");
    }

    #[test]
    fn wordlist_is_7776_unique() {
        assert_eq!(WORDLIST.len(), 7_776);
        let mut sorted = WORDLIST.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 7_776);
        // ~12.92 bits per word: 6 words ≈ 77.5 bits.
        let bits = passphrase_entropy_bits(&PassphraseOptions {
            words: 6,
            append_digit: false,
            ..Default::default()
        });
        assert!((bits - 77.55).abs() < 0.1, "bits: {bits}");
    }

    #[test]
    fn random_respects_length_and_classes() {
        let opts = RandomOptions {
            length: 32,
            ..Default::default()
        };
        let pw = generate_random(&opts).expect("gen");
        assert_eq!(pw.chars().count(), 32);
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| c.is_ascii_punctuation()));
    }

    // A length shorter than the enabled class count
    // is an error, not a silently dropped guarantee.
    #[test]
    fn random_short_length_is_validation_error() {
        let opts = RandomOptions {
            length: 2,
            ..Default::default()
        };
        assert!(matches!(
            generate_random(&opts),
            Err(VaultError::Validation(_))
        ));
    }

    #[test]
    fn random_entropy_is_exact_for_the_construction() {
        // One class: uniform over the pool, exactly length·log2.
        let digits = RandomOptions {
            length: 2,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            unambiguous_only: false,
        };
        assert!((random_entropy_bits(&digits) - 2.0 * 10f64.log2()).abs() < 1e-9);
        // Two classes, no fills: guaranteed picks plus their
        // two orders.
        let two = RandomOptions {
            length: 2,
            lowercase: true,
            uppercase: false,
            digits: true,
            symbols: false,
            unambiguous_only: false,
        };
        assert!((random_entropy_bits(&two) - (26.0 * 10.0 * 2.0f64).log2()).abs() < 1e-9);
        // Brute force: enumerate every (required lower,
        // required digit, fill, permutation) outcome at
        // length 3 and compare the output distribution's
        // entropy with the closed form.
        let opts = RandomOptions {
            length: 3,
            ..two.clone()
        };
        let pool: Vec<char> = LOWER.chars().chain(DIGITS.chars()).collect();
        let mut counts: std::collections::HashMap<String, u64> = Default::default();
        let mut outcomes = 0u64;
        for lower in LOWER.chars() {
            for digit in DIGITS.chars() {
                for fill in &pool {
                    let base = [lower, digit, *fill];
                    for perm in [
                        [0, 1, 2],
                        [0, 2, 1],
                        [1, 0, 2],
                        [1, 2, 0],
                        [2, 0, 1],
                        [2, 1, 0],
                    ] {
                        let s: String = perm.iter().map(|i| base[*i]).collect();
                        *counts.entry(s).or_default() += 1;
                        outcomes += 1;
                    }
                }
            }
        }
        let brute: f64 = counts
            .values()
            .map(|c| {
                let p = *c as f64 / outcomes as f64;
                -p * p.log2()
            })
            .sum();
        assert!(
            (random_entropy_bits(&opts) - brute).abs() < 1e-9,
            "closed form {} vs brute {brute}",
            random_entropy_bits(&opts)
        );
        // Options generation rejects report 0, not a figure for
        // a password that cannot be made.
        assert_eq!(
            random_entropy_bits(&RandomOptions {
                length: 2,
                ..Default::default()
            }),
            0.0
        );
        assert_eq!(
            random_entropy_bits(&RandomOptions {
                length: 20,
                lowercase: false,
                uppercase: false,
                digits: false,
                symbols: false,
                unambiguous_only: false,
            }),
            0.0
        );
    }

    #[test]
    fn unambiguous_filter_applies() {
        let opts = RandomOptions {
            length: 64,
            unambiguous_only: true,
            ..Default::default()
        };
        let pw = generate_random(&opts).expect("gen");
        assert!(!pw.chars().any(|c| UNAMBIGUOUS_DROP.contains(&c)));
    }

    #[test]
    fn passphrase_shape_and_entropy() {
        let opts = PassphraseOptions::default();
        let pp = generate_passphrase(&opts).expect("gen");
        assert_eq!(pp.split('-').count(), 7); // 6 words + digit
        assert!((passphrase_entropy_bits(&opts) - 80.87).abs() < 0.1);
    }

    #[test]
    fn passphrase_entropy_is_exact_without_replacement() {
        // Draws are without replacement, so the exact
        // entropy is log2(P(7776, words)) = sum log2(7776 - i),
        // not words * log2(7776): at 20 words the naive figure
        // overstates by ~0.035 bits (258.496 vs 258.461).
        let opts = PassphraseOptions {
            words: 20,
            separator: "_".to_string(),
            capitalize: false,
            append_digit: false,
        };
        assert!((passphrase_entropy_bits(&opts) - 258.461).abs() < 0.01);
    }

    #[test]
    fn passphrase_words_never_repeat() {
        // A repeated word costs entropy the meter claims: with
        // replacement, a 20-word draw repeats ~2.4% of the time,
        // so 100 draws almost always contain a repeat.
        let opts = PassphraseOptions {
            words: 20,
            separator: "_".to_string(),
            capitalize: false,
            append_digit: false,
        };
        for _ in 0..100 {
            let pp = generate_passphrase(&opts).expect("gen");
            let mut words: Vec<&str> = pp.split('_').collect();
            assert_eq!(words.len(), 20);
            words.sort_unstable();
            words.dedup();
            assert_eq!(words.len(), 20, "repeated word");
        }
    }

    #[test]
    fn hyphenated_words_excluded_under_dash_separator() {
        // The EFF list's four hyphenated words would make a
        // dash-joined passphrase ambiguous and the entropy
        // figure inexact; they are out of the pool under "-",
        // in it under other separators.
        let dash = eligible_words("-");
        assert_eq!(dash.len(), WORDLIST.len() - 4);
        for w in ["drop-down", "felt-tip", "t-shirt", "yo-yo"] {
            assert!(!dash.contains(&w), "{w}");
            assert!(eligible_words("_").contains(&w), "{w}");
        }
        let opts = PassphraseOptions {
            words: 6,
            separator: "-".to_string(),
            capitalize: false,
            append_digit: false,
        };
        let exact: f64 = (0..6).map(|i| ((7772 - i) as f64).log2()).sum();
        assert!((passphrase_entropy_bits(&opts) - exact).abs() < 1e-9);
        for _ in 0..100 {
            let pp = generate_passphrase(&opts).expect("gen");
            assert_eq!(pp.split('-').count(), 6);
        }
        // Rejected options report 0, not a figure (or a panic).
        assert_eq!(
            passphrase_entropy_bits(&PassphraseOptions {
                words: 0,
                ..opts.clone()
            }),
            0.0
        );
        assert_eq!(
            passphrase_entropy_bits(&PassphraseOptions {
                words: 10_000,
                ..opts
            }),
            0.0
        );
    }

    #[test]
    fn recovery_key_strict_normalisation() {
        let key = generate_recovery_key();
        // Format: AEV- + 6 groups of 4 (33 chars total).
        assert_eq!(key.len(), 33);
        assert!(key.starts_with("AEV-"));
        assert!(key[4..]
            .chars()
            .all(|c| c == '-' || RECOVERY_ALPHABET.contains(c)));
        assert_eq!(try_normalize_recovery_key(&key).expect("full key"), key);
        // Sloppy-but-complete input still normalizes.
        let messy = key.to_lowercase().replace('-', " ");
        assert_eq!(try_normalize_recovery_key(&messy).expect("messy"), key);
        // Bare 24-char body works.
        let bare: String = key.chars().filter(|c| *c != '-').collect();
        assert_eq!(bare.len(), 27); // AEV + 24
        let body_only = &bare[3..];
        assert_eq!(
            try_normalize_recovery_key(body_only).expect("bare body"),
            key
        );
        // Anything that is not exactly 24 body chars is rejected.
        assert!(try_normalize_recovery_key("ABCD-1234").is_err());
        assert!(try_normalize_recovery_key("").is_err());
        assert!(try_normalize_recovery_key(&format!("{}-ABCD", *key)).is_err());
        // Characters outside the alphabet (0/1/I/O) are rejected.
        assert!(try_normalize_recovery_key("AEV-0000-0000-0000-0000-0000-0000").is_err());
        assert!(try_normalize_recovery_key("AEV-IIII-IIII-IIII-IIII-IIII-IIII").is_err());
    }
}
