//! Every mutation of the entry list, as pure functions over the
//! payload — the rules 1.1.0 kept in `App.tsx` and the editor:
//! password history (newest first, max 15), the audit mute that
//! clears when the password changes, trash semantics, duplicate
//! merges and import merges.

use std::collections::{HashMap, HashSet};

use super::ids::new_id;
use crate::model::{Category, HistoryItem, VaultEntry};

pub const MAX_HISTORY: usize = 15;

/// Insert or replace `saved`. When `previous_password` is given and
/// differs, the audit mute is cleared (the muted finding was about
/// the old password). Returns whether this was an update.
pub fn upsert(
    entries: &mut Vec<VaultEntry>,
    mut saved: VaultEntry,
    previous_password: Option<&str>,
) -> bool {
    if let Some(prev) = previous_password {
        if saved.password() != prev {
            saved.audit_muted = Some(false);
        }
    }
    match entries.iter().position(|e| e.id == saved.id) {
        Some(i) => {
            entries[i] = saved;
            true
        }
        None => {
            entries.insert(0, saved);
            false
        }
    }
}

/// Editor save semantics for a login: push the replaced password
/// into history and stamp `passwordUpdatedAt`. `original` is the
/// entry as it was when the editor opened (None for a new entry).
pub fn apply_password_change(
    draft: &mut VaultEntry,
    original: Option<&VaultEntry>,
    now: i64,
) -> Option<String> {
    if draft.category != Category::Login {
        return None;
    }
    let original_pw = original
        .map(|o| o.password().to_string())
        .unwrap_or_default();
    let modified = original.is_none() || original_pw != draft.password();
    let changed_from_existing =
        original.is_some() && !original_pw.is_empty() && original_pw != draft.password();
    let mut history = original
        .map(|o| o.password_history.clone())
        .unwrap_or_default();
    if changed_from_existing {
        history.insert(
            0,
            HistoryItem {
                password: original_pw.clone(),
                changed_at: now,
                rest: Default::default(),
            },
        );
    }
    history.truncate(MAX_HISTORY);
    draft.password_history = history;
    draft.password_updated_at = Some(if modified {
        now
    } else {
        original.and_then(|o| o.password_updated_at).unwrap_or(now)
    });
    changed_from_existing.then_some(original_pw)
}

/// Restore a historic password: the current one goes to history.
pub fn restore_password(
    entries: &mut [VaultEntry],
    entry_id: &str,
    target: &str,
    now: i64,
) -> Option<String> {
    let e = entries.iter_mut().find(|e| e.id == entry_id)?;
    if !e.password().is_empty() {
        e.password_history.insert(
            0,
            HistoryItem {
                password: e.password().to_string(),
                changed_at: now,
                rest: Default::default(),
            },
        );
        e.password_history.truncate(MAX_HISTORY);
    }
    e.password = Some(target.to_string());
    e.audit_muted = Some(false);
    e.password_updated_at = Some(now);
    e.updated_at = now;
    Some(e.title.clone())
}

pub fn toggle_favorite(entries: &mut [VaultEntry], id: &str, now: i64) {
    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
        e.favorite = !e.favorite;
        e.updated_at = now;
    }
}

pub fn set_muted(entries: &mut [VaultEntry], id: &str, muted: bool) {
    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
        e.audit_muted = Some(muted);
    }
}

pub fn move_to_trash(entries: &mut [VaultEntry], id: &str, now: i64) {
    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
        e.trashed_at = Some(now);
    }
}

/// Undo of a move to trash: back exactly as it was.
pub fn untrash(entries: &mut [VaultEntry], id: &str) {
    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
        e.trashed_at = None;
    }
}

pub fn restore_from_trash(entries: &mut [VaultEntry], id: &str, now: i64) {
    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
        e.trashed_at = None;
        e.updated_at = now;
    }
}

pub fn delete_forever(entries: &mut Vec<VaultEntry>, id: &str) {
    entries.retain(|e| e.id != id);
}

pub fn empty_trash(entries: &mut Vec<VaultEntry>) {
    entries.retain(|e| !e.is_trashed());
}

/// Merge duplicates into `primary_id`: tags, notes, custom fields,
/// extra passwords into history, missing TOTP and username carried
/// over; the secondaries move to Trash. Returns the merged count.
pub fn merge_duplicates(
    entries: &mut [VaultEntry],
    primary_id: &str,
    secondary_ids: &[String],
    now: i64,
) -> Option<usize> {
    let primary = entries.iter().find(|e| e.id == primary_id)?.clone();
    let secondaries: Vec<VaultEntry> = entries
        .iter()
        .filter(|e| secondary_ids.contains(&e.id))
        .cloned()
        .collect();
    let mut merged = primary.clone();
    let mut seen = HashSet::new();
    merged.tags = primary
        .tags
        .iter()
        .chain(secondaries.iter().flat_map(|s| s.tags.iter()))
        .filter(|t| seen.insert((*t).clone()))
        .cloned()
        .collect();
    let extra_notes: Vec<String> = secondaries
        .iter()
        .filter(|s| !s.notes.is_empty())
        .map(|s| format!("[Merged from {}]\n{}", s.title, s.notes))
        .collect();
    let extra_notes = extra_notes.join("\n\n");
    merged.notes = [primary.notes.clone(), extra_notes]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    merged.custom_fields = primary
        .custom_fields
        .iter()
        .chain(secondaries.iter().flat_map(|s| s.custom_fields.iter()))
        .cloned()
        .collect();
    merged.totp_secret = Some(if primary.totp().is_empty() {
        secondaries
            .iter()
            .find(|s| !s.totp().is_empty())
            .map(|s| s.totp().to_string())
            .unwrap_or_default()
    } else {
        primary.totp().to_string()
    });
    if primary.username.is_empty() {
        if let Some(s) = secondaries.iter().find(|s| !s.username.is_empty()) {
            merged.username = s.username.clone();
        }
    }
    let mut history = primary.password_history.clone();
    for s in &secondaries {
        let pw = s.password();
        if !pw.is_empty() && pw != primary.password() {
            history.push(HistoryItem {
                password: pw.to_string(),
                changed_at: now,
                rest: Default::default(),
            });
        }
    }
    history.extend(
        secondaries
            .iter()
            .flat_map(|s| s.password_history.iter().cloned()),
    );
    history.truncate(MAX_HISTORY);
    merged.password_history = history;
    merged.updated_at = now;
    for e in entries.iter_mut() {
        if e.id == primary_id {
            *e = merged.clone();
        } else if secondary_ids.contains(&e.id) {
            e.trashed_at = Some(now);
        }
    }
    Some(secondaries.len() + 1)
}

/// Fill the fields an import may leave blank (ids, timestamps).
fn sanitize_imported(mut e: VaultEntry, now: i64) -> VaultEntry {
    if e.id.is_empty() {
        e.id = new_id();
    }
    if e.created_at == 0 {
        e.created_at = now;
    }
    if e.updated_at == 0 {
        e.updated_at = now;
    }
    e
}

/// Merge imported entries by id: the newer copy wins, and an entry
/// that is in the Trash here stays in the Trash.
pub fn import_merge(entries: &mut Vec<VaultEntry>, imported: Vec<VaultEntry>, now: i64) {
    let mut index: HashMap<String, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.id.clone(), i))
        .collect();
    for incoming in imported {
        let incoming = sanitize_imported(incoming, now);
        match index.get(&incoming.id).copied() {
            Some(i) => {
                if incoming.updated_at >= entries[i].updated_at {
                    let trashed = entries[i].trashed_at;
                    let mut winner = incoming;
                    if trashed.is_some() {
                        winner.trashed_at = trashed;
                    }
                    entries[i] = winner;
                }
            }
            None => {
                index.insert(incoming.id.clone(), entries.len());
                entries.push(incoming);
            }
        }
    }
}

/// The "skip exact duplicates" filter of the import preview. Returns
/// the entries to import, the skipped count, and how many look like
/// updated versions of existing entries (imported as new entries).
pub fn dedupe_import(
    existing: &[VaultEntry],
    items: Vec<VaultEntry>,
) -> (Vec<VaultEntry>, usize, usize) {
    fn key(e: &VaultEntry) -> String {
        let site =
            super::audit::normalize_domain(&e.url).unwrap_or_else(|| e.title.trim().to_lowercase());
        format!(
            "{}|{}|{}",
            e.category.as_str(),
            site,
            e.username.trim().to_lowercase()
        )
    }
    fn exact(m: &VaultEntry, item: &VaultEntry) -> bool {
        if item.category == Category::Login {
            return m.password() == item.password();
        }
        m.notes == item.notes
            && m.card_number == item.card_number
            && m.id_number == item.id_number
            && m.email == item.email
    }
    let mut by_key: HashMap<String, Vec<VaultEntry>> = HashMap::new();
    for e in existing {
        by_key.entry(key(e)).or_default().push(e.clone());
    }
    let (mut kept, mut skipped, mut updates) = (Vec::new(), 0, 0);
    for item in items {
        let k = key(&item);
        let matches = by_key.entry(k).or_default();
        if matches.iter().any(|m| exact(m, &item)) {
            skipped += 1;
            continue;
        }
        if !matches.is_empty() {
            updates += 1;
        }
        matches.push(item.clone());
        kept.push(item);
    }
    (kept, skipped, updates)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(id: &str, pw: &str) -> VaultEntry {
        let mut e = VaultEntry::new(Category::Login, 10);
        e.id = id.into();
        e.title = id.into();
        e.password = Some(pw.into());
        e
    }

    #[test]
    fn changed_password_goes_to_history_and_clears_mute() {
        let original = {
            let mut e = login("a", "old");
            e.audit_muted = Some(true);
            e
        };
        let mut draft = original.clone();
        draft.password = Some("new".into());
        let prev = apply_password_change(&mut draft, Some(&original), 99);
        assert_eq!(prev.as_deref(), Some("old"));
        assert_eq!(draft.password_history[0].password, "old");
        assert_eq!(draft.password_updated_at, Some(99));
        let mut entries = vec![original];
        assert!(upsert(&mut entries, draft, prev.as_deref()));
        assert_eq!(entries[0].audit_muted, Some(false));
    }

    #[test]
    fn unrelated_edit_keeps_the_mute() {
        let mut original = login("a", "same");
        original.audit_muted = Some(true);
        let mut draft = original.clone();
        draft.notes = "edited".into();
        let prev = apply_password_change(&mut draft, Some(&original), 5);
        assert!(prev.is_none());
        let mut entries = vec![original];
        upsert(&mut entries, draft, prev.as_deref());
        assert_eq!(entries[0].audit_muted, Some(true));
    }

    #[test]
    fn history_is_capped_at_15() {
        let mut e = login("a", "p0");
        for i in 0..20 {
            restore_password(std::slice::from_mut(&mut e), "a", &format!("p{}", i + 1), i);
        }
        assert_eq!(e.password_history.len(), MAX_HISTORY);
    }

    #[test]
    fn import_never_resurrects_a_trashed_entry() {
        let mut existing = login("x", "a");
        existing.trashed_at = Some(5);
        let mut entries = vec![existing];
        let mut newer = login("x", "b");
        newer.updated_at = 100;
        import_merge(&mut entries, vec![newer], 200);
        assert_eq!(entries[0].password(), "b");
        assert_eq!(entries[0].trashed_at, Some(5));
    }

    #[test]
    fn merge_carries_totp_username_and_trashes_secondaries() {
        let mut a = login("a", "pa");
        a.username.clear();
        let mut b = login("b", "pb");
        b.username = "bob".into();
        b.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        b.notes = "note b".into();
        let mut entries = vec![a, b];
        assert_eq!(
            merge_duplicates(&mut entries, "a", &["b".into()], 7),
            Some(2)
        );
        assert_eq!(entries[0].username, "bob");
        assert_eq!(entries[0].totp(), "JBSWY3DPEHPK3PXP");
        assert!(entries[0].notes.contains("[Merged from b]"));
        assert_eq!(entries[0].password_history[0].password, "pb");
        assert_eq!(entries[1].trashed_at, Some(7));
    }

    #[test]
    fn dedupe_skips_exact_and_counts_updates() {
        let mut existing = login("x", "same");
        existing.url = "https://site.example".into();
        let mut dup = login("y", "same");
        dup.url = "https://site.example".into();
        let mut upd = login("z", "changed");
        upd.url = "https://site.example".into();
        let (kept, skipped, updates) = dedupe_import(&[existing], vec![dup, upd]);
        assert_eq!((kept.len(), skipped, updates), (1, 1, 1));
    }
}
