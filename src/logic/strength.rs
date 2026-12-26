//! The single password-strength evaluator: zxcvbn (dictionary,
//! l33t, date, sequence, spatial and repeat matchers). The meter
//! the user watches and the master/backup password gate read the
//! same result, so they can never disagree.

use std::collections::HashMap;
use std::sync::Mutex;

use super::validate::has_no_visible_characters;

#[derive(Debug, Clone, PartialEq)]
pub struct Strength {
    /// zxcvbn score 0..=4.
    pub score: u8,
    pub label: &'static str,
    pub feedback: String,
}

const LABELS: [&str; 5] = ["Very weak", "Weak", "Fair", "Strong", "Excellent"];

/// Minimum zxcvbn score for a password that protects a whole vault
/// or backup (2 = "Fair").
pub const MASTER_PASSWORD_MIN_SCORE: u8 = 2;

/// zxcvbn input caps. The audit rates every stored password and
/// the meter rates on each keystroke; an imported or pasted
/// password can be megabytes, and zxcvbn's matchers are
/// superlinear — one giant entry must not hang the audit or
/// the UI. 256 characters is far past the point where length
/// stops changing the verdict for any password a person
/// types; user inputs (title/username) cap at 64.
const MAX_RATED_CHARS: usize = 256;
const MAX_INPUT_CHARS: usize = 64;
const MAX_USER_INPUTS: usize = 16;

fn capped(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((byte, _)) => &s[..byte],
        None => s,
    }
}

pub fn evaluate(password: &str, user_inputs: &[&str]) -> Strength {
    // A password of only spaces/invisible paste marks has
    // nothing the user can see or retype: zxcvbn can score
    // eight distinct invisible chars 2+, so without this the
    // live meter calls it "Fair" while the backend gate refuses
    // it. Score it 0 here so meter and gate can never disagree
    // — the same promise this module's header makes.
    if !password.is_empty() && has_no_visible_characters(password) {
        return Strength {
            score: 0,
            label: LABELS[0],
            feedback: "Only spaces or invisible characters — nothing you can see or retype."
                .to_string(),
        };
    }
    let inputs: Vec<&str> = user_inputs
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .take(MAX_USER_INPUTS)
        .map(|s| capped(s, MAX_INPUT_CHARS))
        .collect();
    let result = zxcvbn::zxcvbn(capped(password, MAX_RATED_CHARS), &inputs);
    let score = u8::from(result.score()).min(4);
    let mut parts: Vec<String> = Vec::new();
    if let Some(fb) = result.feedback() {
        if let Some(w) = fb.warning() {
            parts.push(w.to_string());
        }
        parts.extend(fb.suggestions().iter().map(|s| s.to_string()));
    }
    let feedback = if parts.is_empty() {
        if score >= 3 {
            "Hard for anyone to guess.".to_string()
        } else {
            "Try a longer password, or a few random words together.".to_string()
        }
    } else {
        parts.join(" ")
    };
    Strength {
        score,
        label: LABELS[score as usize],
        feedback,
    }
}

/// THE master/backup password gate. Returns a plain-words problem,
/// or `None` when the password may be used.
pub fn master_password_problem(password: &str, label: &str) -> Option<String> {
    if password.chars().count() < 8 {
        return Some(format!("{label} must be at least 8 characters long."));
    }
    // Same wording as the backend `validate_master_password`
    // refusal, so the user hears one reason, not a green meter
    // followed by a failed save: the score check below alone
    // would accept eight distinct invisible marks.
    if has_no_visible_characters(password) {
        return Some(format!(
            "{label} can't be only spaces or invisible characters — type a password with letters or numbers."
        ));
    }
    let strength = evaluate(password, &[]);
    if strength.score >= MASTER_PASSWORD_MIN_SCORE {
        None
    } else {
        Some(format!(
            "That password is too easy to guess. {}",
            strength.feedback
        ))
    }
}

/// Session cache for the audit and the meters: keyed by a hash
/// of the password and user inputs (the keys are not the
/// passwords themselves), bounded, and wiped on lock.
pub struct StrengthCache {
    map: Mutex<HashMap<[u8; 32], Strength>>,
}

impl Default for StrengthCache {
    fn default() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

/// Length-prefixed hash key: a plain separator join collides
/// ("a\nb" + ["c"] vs "a" + ["b\nc"]), serving one password's
/// strength for another, and storing the joined string kept a
/// plaintext copy of every rated password in the cache.
fn cache_key(password: &str, user_inputs: &[&str]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((password.len() as u64).to_le_bytes());
    h.update(password.as_bytes());
    for u in user_inputs {
        h.update((u.len() as u64).to_le_bytes());
        h.update(u.as_bytes());
    }
    h.finalize().into()
}

impl StrengthCache {
    pub fn get(&self, password: &str, user_inputs: &[&str]) -> Strength {
        let key = cache_key(password, user_inputs);
        {
            let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = map.get(&key) {
                return hit.clone();
            }
        }
        // zxcvbn runs OUTSIDE the lock: it is the slow part, and
        // holding the mutex through it serialised every meter
        // and audit thread behind one rating (and blocked
        // clear() on lock). Two threads rating the same
        // password at once both compute; the second insert
        // simply overwrites the first with the same result.
        let result = evaluate(password, user_inputs);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        // Bounded, but the bound must cover a whole vault: the
        // old 500-entry cap cleared the WHOLE map when full, so
        // any vault with more than 500 distinct passwords
        // thrashed — every audit re-ran zxcvbn on nearly every
        // entry (measured: warm-cache audit of 2000 entries took
        // as long as cold, ~0.7 s, vs ~2 ms at 500). 16384
        // entries of hash+feedback is a few MB at most, and when
        // full the cache simply stops taking new entries instead
        // of evicting everything: the audit's scan order is
        // stable, so the entries it rated first stay warm and
        // only the overflow is re-rated. clear() on lock still
        // wipes it whole.
        const MAX_CACHED: usize = 16384;
        if map.len() < MAX_CACHED || map.contains_key(&key) {
            map.insert(key, result.clone());
        }
        result
    }

    pub fn clear(&self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[cfg(test)]
mod tests {
    //! Ported 1:1 from strength.test.ts.
    use super::*;

    #[test]
    fn rejects_under_8_characters_with_the_length_message() {
        let problem = master_password_problem("Ab1!xyz", "Master password").unwrap();
        assert!(problem.contains("at least 8 characters"));
    }

    #[test]
    fn rejects_a_common_password_the_meter_rates_at_the_bottom() {
        assert_eq!(evaluate("password", &[]).score, 0);
        let problem = master_password_problem("password", "Master password").unwrap();
        assert!(problem.contains("too easy to guess"));
    }

    #[test]
    fn rejects_a_repeated_character_password() {
        let problem = master_password_problem("aaaaaaaa", "Master password").unwrap();
        assert!(problem.contains("too easy to guess"));
    }

    #[test]
    fn accepts_what_the_meter_calls_excellent() {
        let candidate = "Tr7!mango#Quiz9";
        assert!(evaluate(candidate, &[]).score >= 2);
        assert_eq!(master_password_problem(candidate, "Master password"), None);
    }

    #[test]
    fn cache_keys_do_not_collide_across_the_separator() {
        assert!(cache_key("a\nb", &["c"]) != cache_key("a", &["b\nc"]));
        assert!(cache_key("ab", &["c"]) != cache_key("a", &["bc"]));
        assert!(cache_key("a", &["b", "c"]) != cache_key("a", &["b|c"]));
        assert!(cache_key("a", &["b"]) == cache_key("a", &["b"]));
    }

    #[test]
    fn accepts_a_generated_style_passphrase() {
        assert_eq!(
            master_password_problem(
                "dragon-shadow-monkey-ninja-castle-river-7",
                "Master password"
            ),
            None
        );
    }

    #[test]
    fn master_password_problem_rejects_password_of_only_invisible_characters() {
        // Eight distinct invisible paste marks: the length floor
        // passes and zxcvbn can score distinct chars 2+, so
        // without an explicit check the UI gate accepts a
        // password the backend `validate_master_password`
        // refuses — meter and gate disagreeing.
        let invisible_only = "\u{200b}\u{feff}\u{200c}\u{200d}\u{00ad}\u{200e}\u{200f}\u{2060}";
        let problem = master_password_problem(invisible_only, "Master password").unwrap();
        assert!(problem.contains("invisible characters"));
        assert_eq!(evaluate(invisible_only, &[]).score, 0);
        // All-whitespace gets the same plain-words message, not
        // the generic "too easy to guess".
        let problem = master_password_problem("        ", "Master password").unwrap();
        assert!(problem.contains("invisible characters"));
    }

    #[test]
    fn master_password_problem_rejects_password_of_only_combining_marks() {
        // Eight combining accents, no base character: same hole
        // as the paste-mark case above, one character class
        // further out — the length floor passes and zxcvbn scores
        // distinct marks, so without the check the meter would
        // call it fair while the backend gate refuses it.
        let combining_only = "\u{301}\u{302}\u{303}\u{304}\u{305}\u{306}\u{307}\u{308}";
        let problem = master_password_problem(combining_only, "Master password").unwrap();
        assert!(problem.contains("invisible characters"));
        assert_eq!(evaluate(combining_only, &[]).score, 0);
        // A combining mark ON a base letter is a real accented
        // password and still passes.
        let candidate = "Tr7!mango#Quiz9e\u{301}";
        assert!(evaluate(candidate, &[]).score >= 2);
        assert_eq!(master_password_problem(candidate, "Master password"), None);
    }

    #[test]
    fn visible_password_with_an_invisible_mark_inside_still_passes() {
        let candidate = "Tr7!mango#Quiz9\u{200c}";
        assert!(evaluate(candidate, &[]).score >= 2);
        assert_eq!(master_password_problem(candidate, "Master password"), None);
    }

    #[test]
    fn zxcvbn_input_is_capped() {
        assert_eq!(capped("abcdef", 3), "abc");
        assert_eq!(capped("abc", 3), "abc");
        // Multi-byte boundary: cap counts chars, never splits one.
        assert_eq!(capped("éééé", 2), "éé");
        // A giant password rates as its capped prefix instead
        // of feeding megabytes to zxcvbn's matchers.
        let giant = format!("{}!", "a".repeat(100_000));
        let prefix = "a".repeat(MAX_RATED_CHARS);
        assert_eq!(evaluate(&giant, &[]), evaluate(&prefix, &[]));
        // Giant user inputs cap too.
        let big_input = "x".repeat(100_000);
        assert_eq!(
            evaluate("Tr7!mango#Quiz9", &[&big_input]),
            evaluate("Tr7!mango#Quiz9", &[&"x".repeat(MAX_INPUT_CHARS)])
        );
    }

    #[test]
    fn cache_serves_hits_and_clears() {
        let cache = StrengthCache::default();
        let first = cache.get("Tr7!mango#Quiz9", &["alice"]);
        assert_eq!(cache.get("Tr7!mango#Quiz9", &["alice"]), first);
        assert_ne!(
            cache_key("Tr7!mango#Quiz9", &["alice"]),
            cache_key("Tr7!mango#Quiz9", &["bob"])
        );
        cache.clear();
        assert_eq!(cache.get("Tr7!mango#Quiz9", &["alice"]), first);
    }
}
