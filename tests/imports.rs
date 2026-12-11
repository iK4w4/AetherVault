//! One sample export per importer, with the fields checked.

use aethervault::import::{ImportError, Source};
use aethervault::model::{Category, VaultEntry};

fn sample(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/imports")
            .join(name),
    )
    .unwrap()
}

fn run(source: Source, file: &str) -> Vec<VaultEntry> {
    match source.import(&sample(file)) {
        Ok(r) => r.entries,
        Err(e) => panic!("{file}: {e:?}"),
    }
}

fn login(entries: &[VaultEntry]) -> &VaultEntry {
    entries
        .iter()
        .find(|e| e.category == Category::Login)
        .expect("a login")
}

fn assert_github(e: &VaultEntry) {
    assert_eq!(e.title, "GitHub");
    assert_eq!(e.username, "octo");
    assert_eq!(e.password(), "p@ss-1");
    assert!(e.url.starts_with("https://github.com"));
}

#[test]
fn bitwarden_json_every_type() {
    let e = run(Source::Bitwarden, "bitwarden.json");
    assert_eq!(e.len(), 4);
    let gh = login(&e);
    assert_github(gh);
    assert!(gh.favorite);
    assert_eq!(gh.tags, vec!["Work".to_string()]);
    assert_eq!(gh.totp(), "JBSWY3DPEHPK3PXP");
    assert_eq!(gh.password_history[0].password, "older");
    assert!(gh
        .custom_fields
        .iter()
        .any(|f| f.label == "API" && f.value == "k-123" && f.hidden));
    let card = e.iter().find(|x| x.category == Category::Card).unwrap();
    assert_eq!(card.card_expiry.as_deref(), Some("07/31"));
    assert_eq!(card.card_cvv.as_deref(), Some("321"));
    let id = e.iter().find(|x| x.category == Category::Identity).unwrap();
    assert_eq!(id.full_name, "Ada Lovelace");
    assert_eq!(id.id_number, "P1");
    for (l, v) in [
        ("SSN", "123-45-6789"),
        ("Company", "AE"),
        ("License Number", "L1"),
        ("Country", "UK"),
    ] {
        assert!(
            id.custom_fields
                .iter()
                .any(|f| f.label == l && f.value == v),
            "{l}"
        );
    }
}

#[test]
fn bitwarden_csv() {
    let e = run(Source::Bitwarden, "bitwarden.csv");
    assert_github(login(&e));
    assert_eq!(login(&e).custom_fields[0].value, "k-123");
    assert!(e
        .iter()
        .any(|x| x.category == Category::Note && x.notes == "secret note"));
}

#[test]
fn bitwarden_encrypted_export_asks_for_its_password() {
    assert_eq!(
        Source::Bitwarden
            .import(r#"{"encrypted": true, "passwordProtected": true}"#)
            .err(),
        Some(ImportError::EncryptedBitwarden)
    );
}

#[test]
fn onepassword_json_and_csv() {
    let e = run(Source::OnePassword, "onepassword.json");
    assert_github(login(&e));
    assert!(login(&e).totp().contains("JBSWY3DPEHPK3PXP"));
    assert_eq!(login(&e).created_at, 1609459200000);
    let card = e.iter().find(|x| x.category == Category::Card).unwrap();
    assert_eq!(card.card_number, "4111111111111111");
    assert_eq!(card.card_expiry.as_deref(), Some("07/31"));
    assert_eq!(card.card_cvv.as_deref(), Some("321"));
    let c = run(Source::OnePassword, "onepassword.csv");
    assert_github(login(&c));
    assert!(login(&c).favorite);
    assert_eq!(login(&c).tags, vec!["dev".to_string(), "work".to_string()]);
}

#[test]
fn proton_json() {
    let e = run(Source::Proton, "proton.json");
    let gh = login(&e);
    assert_github(gh);
    assert!(gh.favorite);
    assert!(gh
        .custom_fields
        .iter()
        .any(|f| f.value == "https://gist.github.com"));
    let card = e.iter().find(|x| x.category == Category::Card).unwrap();
    assert_eq!(card.card_expiry.as_deref(), Some("07/31"));
    assert_eq!(card.card_pin.as_deref(), Some("1234"));
}

#[test]
fn every_generic_csv_format() {
    for f in [
        "lastpass.csv",
        "keepassxc.csv",
        "chrome.csv",
        "firefox.csv",
        "safari.csv",
        "dashlane.csv",
    ] {
        let e = run(Source::GenericCsv, f);
        assert_eq!(e.len(), 1, "{f}");
        let gh = &e[0];
        assert_eq!(gh.username, "octo", "{f}");
        assert_eq!(gh.password(), "p@ss-1", "{f}");
        if f == "firefox.csv" {
            assert_eq!(gh.title, "github.com");
            assert_eq!(gh.created_at, 1609459200000);
        } else {
            assert_eq!(gh.title, "GitHub", "{f}");
        }
    }
    let lp = run(Source::GenericCsv, "lastpass.csv");
    assert!(lp[0].favorite && lp[0].tags == vec!["Work".to_string()] && lp[0].notes == "dev note");
    let kp = run(Source::GenericCsv, "keepassxc.csv");
    assert_eq!(kp[0].totp(), "JBSWY3DPEHPK3PXP");
    let dl = run(Source::GenericCsv, "dashlane.csv");
    assert_eq!(dl[0].totp(), "JBSWY3DPEHPK3PXP");
    assert!(dl[0]
        .custom_fields
        .iter()
        .any(|f| f.label == "Secondary username" && f.value == "octo@example.com"));
    assert!(dl[0]
        .custom_fields
        .iter()
        .any(|f| f.label == "Third username" && f.value == "octo-alt"));
    let sf = run(Source::GenericCsv, "safari.csv");
    assert!(sf[0].totp().starts_with("otpauth://"));
}
