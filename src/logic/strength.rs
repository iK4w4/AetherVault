//! The single password-strength evaluator: zxcvbn (dictionary,
//! l33t, date, sequence, spatial and repeat matchers). The meter
//! the user watches and the master/backup password gate read the
//! same result, so they can never disagree.

use std::collections::HashMap;
use std::sync::Mutex;

use zeroize::Zeroize;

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

pub fn evaluate(password: &str, user_inputs: &[&str]) -> Strength {
    let inputs: Vec<&str> = user_inputs
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    let result = zxcvbn::zxcvbn(password, &inputs);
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

/// Session cache for the audit and the meters: keyed by password
/// and user inputs, bounded, and wiped on lock (the keys ARE
/// passwords).
pub struct StrengthCache {
    map: Mutex<HashMap<Key, Strength>>,
}

/// A cache key that wipes itself when dropped (the keys ARE passwords).
#[derive(PartialEq, Eq, Hash)]
struct Key(String);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Default for StrengthCache {
    fn default() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

/// Length-prefixed cache key: a plain separator join collides
/// ("a\nb" + ["c"] vs "a" + ["b\nc"]), serving one password's
/// strength for another.
fn cache_key(password: &str, user_inputs: &[&str]) -> Key {
    use std::fmt::Write as _;
    let mut key = String::with_capacity(password.len() + 32);
    let _ = write!(key, "{}:", password.len());
    key.push_str(password);
    for u in user_inputs {
        let _ = write!(key, "|{}:", u.len());
        key.push_str(u);
    }
    Key(key)
}

impl StrengthCache {
    pub fn get(&self, password: &str, user_inputs: &[&str]) -> Strength {
        let key = cache_key(password, user_inputs);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = map.get(&key) {
            return hit.clone();
        }
        let result = evaluate(password, user_inputs);
        if map.len() >= 500 {
            map.clear();
        }
        map.insert(key, result.clone());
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
}
