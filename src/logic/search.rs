//! Vault search: multi-token AND, ranked by where tokens hit
//! (title > username/site/email/tags > other fields), diacritics
//! folded, Arabic yeh/kaf unified with Persian, Arabic-Indic and
//! Persian digits folded. Never indexes what the UI keeps masked:
//! passwords, TOTP secrets, hidden custom-field values, CVV/PIN,
//! identity numbers, full card numbers (last 4 only).

use unicode_normalization::UnicodeNormalization;

use crate::model::VaultEntry;

pub fn normalize(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.nfkd() {
        // Combining marks, Arabic vowel marks, tatweel and the
        // zero-width joiners Persian/Arabic text is typed with
        // (ZWNJ in می‌خواهم) carry no search meaning.
        if ('\u{300}'..='\u{36f}').contains(&c)
            || ('\u{64b}'..='\u{65f}').contains(&c)
            || ('\u{6d6}'..='\u{6ed}').contains(&c)
            || matches!(c, '\u{640}' | '\u{200c}' | '\u{200d}' | '\u{670}')
        {
            continue;
        }
        match c {
            'ي' | 'ى' | 'ئ' => out.push('ی'),
            'ك' => out.push('ک'),
            // Alef variants all fold to plain alef; teh marbuta
            // to heh; waw-with-hamza to waw.
            'آ' | 'أ' | 'إ' | 'ٱ' => out.push('ا'),
            'ة' => out.push('ه'),
            'ؤ' => out.push('و'),
            '٠'..='٩' => out.push(char::from(b'0' + (c as u32 - 0x660) as u8)),
            '۰'..='۹' => out.push(char::from(b'0' + (c as u32 - 0x6f0) as u8)),
            // Letters NFKD does not decompose.
            'ß' | 'ẞ' => out.push_str("ss"),
            'æ' | 'Æ' => out.push_str("ae"),
            'œ' | 'Œ' => out.push_str("oe"),
            'ø' | 'Ø' => out.push('o'),
            'ł' | 'Ł' => out.push('l'),
            'đ' | 'Đ' => out.push('d'),
            other => out.extend(other.to_lowercase()),
        }
    }
    out
}

struct Field {
    text: String,
    weight: u32,
}

impl Drop for Field {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.text.zeroize();
    }
}

/// One entry's searchable text, built once per vault change.
pub struct Indexed(Vec<Field>);

fn strip_scheme(url: &str) -> &str {
    let t = url;
    if let Some(pos) = t.find("://") {
        let scheme = &t[..pos];
        let mut chars = scheme.chars();
        let ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
        if ok {
            return &t[pos + 3..];
        }
    }
    t
}

pub fn index_entry(e: &VaultEntry) -> Indexed {
    let mut fields = Vec::new();
    let mut add = |text: &str, weight: u32| {
        if !text.is_empty() {
            fields.push(Field {
                text: normalize(text),
                weight,
            });
        }
    };
    add(&e.title, 5);
    add(&e.username, 3);
    // Host only: userinfo, path, query and fragment can all
    // carry secrets (reset links put tokens in the path), and
    // this index never holds what the UI keeps masked.
    let url = strip_scheme(&e.url);
    let authority = url.split(['/', '?', '#']).next().unwrap_or("");
    let url = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    // `get`, not `[..4]`: a URL starting with multi-byte characters
    // (reachable via import) has no char boundary at byte 4, and
    // slicing there panicked every frame, blanking the vault screen.
    let url = if url.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("www.")) {
        &url[4..]
    } else {
        url
    };
    add(url, 3);
    add(&e.email, 3);
    for t in &e.tags {
        add(t, 3);
    }
    add(&e.cardholder_name, 2);
    add(&e.full_name, 2);
    add(&e.phone, 2);
    add(&e.address, 1);
    add(&e.notes, 1);
    let digits: String = e.card_number.chars().filter(char::is_ascii_digit).collect();
    // Last 4 only, and only when there is more than that to
    // hide: a 4–5 digit "card number" would be indexed whole.
    if digits.len() >= 6 {
        add(&digits[digits.len() - 4..], 2);
    }
    for f in &e.custom_fields {
        add(&f.label, 2);
        if !f.hidden {
            add(&f.value, 1);
        }
    }
    Indexed(fields)
}

fn score(fields: &Indexed, tokens: &[String]) -> Option<u32> {
    let mut total = 0;
    for token in tokens {
        let best = fields
            .0
            .iter()
            .filter(|f| f.text.contains(token.as_str()))
            .map(|f| {
                f.weight
                    + if f.weight >= 5 && f.text.starts_with(token.as_str()) {
                        3
                    } else {
                        0
                    }
            })
            .max()?;
        total += best;
    }
    Some(total)
}

pub fn tokens(query: &str) -> Vec<String> {
    // Dedupe (order kept): "bank bank" must not double-count in
    // the score or require the token twice.
    let mut out: Vec<String> = Vec::new();
    for t in normalize(query).split_whitespace() {
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

/// Filter + rank `candidates` (indices into `index`) for `query`.
/// Ties keep the caller's order. An empty query returns the input.
pub fn search(index: &[Indexed], candidates: &[usize], query: &str) -> Vec<usize> {
    let toks = tokens(query);
    if toks.is_empty() {
        return candidates.to_vec();
    }
    let mut scored: Vec<(u32, usize, usize)> = candidates
        .iter()
        .enumerate()
        .filter_map(|(order, &i)| score(&index[i], &toks).map(|s| (s, order, i)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, i)| i).collect()
}

#[cfg(test)]
mod tests {
    //! Ported from search.test.ts.
    use super::*;
    use crate::model::{Category, CustomField};

    fn entry(f: impl FnOnce(&mut VaultEntry)) -> VaultEntry {
        let mut e = VaultEntry::new(Category::Login, 1);
        e.title = "Entry".into();
        f(&mut e);
        e
    }

    fn run(entries: &[VaultEntry], q: &str) -> Vec<usize> {
        let index: Vec<Indexed> = entries.iter().map(index_entry).collect();
        let all: Vec<usize> = (0..entries.len()).collect();
        search(&index, &all, q)
    }

    #[test]
    fn folds_diacritics_and_case() {
        assert_eq!(normalize("Café Über"), "cafe uber");
    }

    #[test]
    fn unifies_arabic_yeh_kaf_to_persian() {
        assert_eq!(normalize("علي كريم"), normalize("علی کریم"));
    }

    #[test]
    fn folds_arabic_indic_and_persian_digits() {
        assert_eq!(normalize("١٢٣ ۴۵۶"), "123 456");
    }

    #[test]
    fn folds_zwnj_alef_teh_tatweel_and_latin_ligature_letters() {
        // ZWNJ-joined Persian matches the joined spelling.
        assert_eq!(normalize("می‌خواهم"), normalize("میخواهم"));
        assert_eq!(normalize("أحمد إبراهيم آدم"), normalize("احمد ابراهيم ادم"));
        assert_eq!(normalize("مدرسة"), normalize("مدرسه"));
        assert_eq!(normalize("کتـــاب"), normalize("کتاب"));
        assert_eq!(normalize("Straße Æsop Øya Łódź"), "strasse aesop oya lodz");
        assert_eq!(tokens("bank Bank bank"), vec!["bank".to_string()]);
    }

    #[test]
    fn multi_token_and_across_different_fields() {
        let a = entry(|e| {
            e.title = "GitHub".into();
            e.username = "john".into();
        });
        let b = entry(|e| {
            e.title = "GitLab".into();
            e.username = "jane".into();
        });
        assert_eq!(run(&[a, b], "git john"), vec![0]);
    }

    #[test]
    fn ranks_title_hits_above_notes_hits() {
        let in_notes = entry(|e| {
            e.title = "Other".into();
            e.notes = "my bank login".into();
        });
        let in_title = entry(|e| e.title = "Bank".into());
        assert_eq!(run(&[in_notes, in_title], "bank"), vec![1, 0]);
    }

    #[test]
    fn does_not_index_hidden_custom_field_values_or_full_card_numbers() {
        let secret = entry(|e| {
            e.title = "Vault".into();
            e.custom_fields.push(CustomField {
                id: "f1".into(),
                label: "Recovery".into(),
                value: "hidden-treasure".into(),
                hidden: true,
                rest: Default::default(),
            });
        });
        assert!(run(std::slice::from_ref(&secret), "hidden-treasure").is_empty());
        assert_eq!(run(std::slice::from_ref(&secret), "recovery").len(), 1);
        let card = entry(|e| {
            e.category = Category::Card;
            e.title = "Visa".into();
            e.card_number = "4111 1111 1111 1111".into();
        });
        assert!(run(std::slice::from_ref(&card), "4111111111111111").is_empty());
        assert_eq!(run(std::slice::from_ref(&card), "1111").len(), 1);
    }

    #[test]
    fn does_not_match_the_url_scheme_as_a_token() {
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = "https://github.com/login".into();
        });
        assert!(run(std::slice::from_ref(&e), "https").is_empty());
        assert_eq!(run(std::slice::from_ref(&e), "github").len(), 1);
    }

    #[test]
    fn does_not_index_url_userinfo_query_or_fragment() {
        // A URL-embedded password/token is a secret; only the
        // host is searchable.
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = "https://user:sekrit@h.example/login?t=tok123#frag456".into();
        });
        for secret in ["sekrit", "tok123", "frag456", "user"] {
            assert!(run(std::slice::from_ref(&e), secret).is_empty(), "{secret}");
        }
        assert_eq!(run(std::slice::from_ref(&e), "h.example").len(), 1);
        assert!(run(std::slice::from_ref(&e), "login").is_empty());
        let reset = entry(|e| {
            e.title = "Site".into();
            e.url = "https://x.example/reset/SECRETTOKEN123".into();
        });
        assert!(run(std::slice::from_ref(&reset), "secrettoken123").is_empty());
        assert_eq!(run(std::slice::from_ref(&reset), "x.example").len(), 1);
        // A short card number is not indexed whole as "last 4".
        let short = entry(|e| {
            e.category = Category::Card;
            e.title = "Card".into();
            e.card_number = "12345".into();
        });
        assert!(run(std::slice::from_ref(&short), "2345").is_empty());
    }

    #[test]
    fn never_indexes_passwords() {
        let e = entry(|e| {
            e.title = "Site".into();
            e.password = Some("supersecretvalue".into());
        });
        assert!(run(&[e], "supersecretvalue").is_empty());
    }

    #[test]
    fn matches_persian_text_typed_with_arabic_letters() {
        let e = entry(|e| {
            e.title = "بانک ملی".into();
            e.username = "کاوه".into();
        });
        assert_eq!(run(&[e], "بانك").len(), 1);
    }

    #[test]
    fn index_stays_correct_across_repeated_searches_and_entry_replacement() {
        let e = entry(|e| {
            e.title = "Alpha Bank".into();
            e.username = "john".into();
        });
        assert_eq!(run(std::slice::from_ref(&e), "alpha").len(), 1);
        assert_eq!(run(std::slice::from_ref(&e), "alpha").len(), 1);
        assert!(run(std::slice::from_ref(&e), "gamma").is_empty());
        let mut edited = e.clone();
        edited.title = "Gamma Bank".into();
        assert_eq!(run(std::slice::from_ref(&edited), "gamma").len(), 1);
        assert!(run(std::slice::from_ref(&edited), "alpha").is_empty());
    }

    #[test]
    fn multi_byte_url_prefix_does_not_panic_and_www_still_strips() {
        // Byte 4 falls inside the second '€' — this used to panic
        // in index_entry, every frame, blanking the vault screen.
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = "€€example.com".into();
        });
        assert_eq!(run(std::slice::from_ref(&e), "example").len(), 1);
        let w = entry(|e| {
            e.title = "Site".into();
            e.url = "https://www.€xample.com".into();
        });
        assert_eq!(run(std::slice::from_ref(&w), "€xample").len(), 1);
        assert!(run(std::slice::from_ref(&w), "www").is_empty());
    }

    #[test]
    fn empty_query_returns_input_order_untouched() {
        let a = entry(|_| {});
        let b = entry(|_| {});
        assert_eq!(run(&[a, b], "  "), vec![0, 1]);
    }
}
