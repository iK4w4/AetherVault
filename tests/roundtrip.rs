//! Round trip: create a vault, add every entry type, lock, unlock,
//! edit, export a backup, erase, restore — all through the same
//! service and entry rules the UI uses.

use aethervault::logic::entry_ops;
use aethervault::model::{Category, CustomField, VaultEntry, VaultPayload};
use aethervault::service::Service;

const MASTER: &str = "Tr7!mango#Quiz9-roundtrip";
const BACKUP: &str = "dragon-shadow-monkey-ninja-castle-river-7";

fn entry(cat: Category, title: &str, f: impl FnOnce(&mut VaultEntry)) -> VaultEntry {
    let mut e = VaultEntry::new(cat, 1_700_000_000_000);
    e.title = title.into();
    f(&mut e);
    e
}

#[test]
fn create_add_lock_unlock_edit_export_erase_restore() {
    let dir = std::env::temp_dir().join(format!("av2-roundtrip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let svc = Service::new(dir.join("vault.dat"));

    let key = svc
        .create(MASTER, &VaultPayload::default().to_json())
        .expect("create");
    let mut p = VaultPayload::default();
    p.entries.push(entry(Category::Login, "Mail", |e| {
        e.username = "me@example.com".into();
        e.password = Some("first-Pass-11".into());
        e.url = "https://mail.example.com".into();
        e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        e.custom_fields.push(CustomField {
            id: "c".into(),
            label: "Q".into(),
            value: "A".into(),
            hidden: true,
            rest: Default::default(),
        });
        e.audit_muted = Some(true);
    }));
    p.entries.push(entry(Category::Note, "Note", |e| {
        e.notes = "line 1\nline 2".into()
    }));
    p.entries.push(entry(Category::Card, "Card", |e| {
        e.card_number = "4111 1111 1111 1111".into();
        e.card_expiry = Some("12/29".into());
        e.card_cvv = Some("123".into());
        e.card_pin = Some("0000".into());
    }));
    p.entries.push(entry(Category::Identity, "ID", |e| {
        e.full_name = "Ada".into();
        e.id_number = "P1".into();
    }));
    svc.save(&p.to_json()).unwrap();
    svc.lock();
    assert!(!svc.is_unlocked());

    let back = VaultPayload::from_json(&svc.unlock_password(MASTER).unwrap().payload);
    assert_eq!(back, p);
    assert_eq!(
        svc.totp_for_entry(&back.entries[0].id).unwrap().code.len(),
        6
    );

    // Edit: a password change goes to history and clears the mute.
    let mut entries = back.entries.clone();
    let original = entries[0].clone();
    let mut draft = original.clone();
    draft.password = Some("second-Pass-22".into());
    let prev = entry_ops::apply_password_change(&mut draft, Some(&original), 1_800_000_000_000);
    entry_ops::upsert(&mut entries, draft, prev.as_deref());
    assert_eq!(entries[0].password_history[0].password, "first-Pass-11");
    assert_eq!(entries[0].audit_muted, Some(false));
    let edited = VaultPayload {
        entries,
        settings: back.settings.clone(),
        rest: back.rest.clone(),
    };
    svc.save(&edited.to_json()).unwrap();

    let doc = svc.export_backup(BACKUP).unwrap();
    assert!(svc.erase("wrong").is_err());
    svc.erase(&key).expect("erase with the recovery key");
    assert!(!svc.vault_exists());

    let restored = svc.import_backup(&doc, BACKUP).unwrap();
    let new_key = svc
        .create(MASTER, &VaultPayload::from_json(&restored).to_json())
        .unwrap();
    svc.lock();
    let again = VaultPayload::from_json(&svc.unlock_recovery(&new_key).unwrap().payload);
    assert_eq!(again, edited);
    let _ = std::fs::remove_dir_all(dir);
}
