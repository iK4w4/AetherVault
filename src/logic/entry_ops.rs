//! Every mutation of the entry list, as pure functions over the
//! payload — the rules 1.1.0 kept in `App.tsx` and the editor:
//! password history (newest first, max 15), the audit mute that
//! clears when the password changes, trash semantics, duplicate
//! merges and import merges.

use std::collections::{HashMap, HashSet};

use super::ids::new_id;
use super::validate::has_no_visible_characters;
use crate::model::{Category, HistoryItem, VaultEntry};

pub const MAX_HISTORY: usize = 15;

/// A slot is blank when it is empty or holds only whitespace /
/// invisible paste marks — `is_empty` misses the marks (none of
/// them is whitespace), so a secondary's invisible-only username
/// used to fill a primary's empty slot with a value nobody can
/// see or retype.
fn is_blank(s: &str) -> bool {
    has_no_visible_characters(s)
}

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
        original.is_some() && !is_blank(&original_pw) && original_pw != draft.password();
    // Any password change on an existing entry — including adding
    // the first password to a passwordless (muted) entry, or
    // removing it — clears the audit mute: the muted finding was
    // about the old state.
    let password_changed = original.is_some() && original_pw != draft.password();
    if password_changed {
        draft.audit_muted = Some(false);
    }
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
    password_changed.then_some(original_pw)
}

/// Restore a historic password: the current one goes to history.
pub fn restore_password(
    entries: &mut [VaultEntry],
    entry_id: &str,
    target: &str,
    now: i64,
) -> Option<String> {
    let e = entries.iter_mut().find(|e| e.id == entry_id)?;
    if e.password() == target {
        // Already current: no history churn, no duplicate entry.
        return Some(e.title.clone());
    }
    // The restored password leaves history (it is current now),
    // existing duplicates collapse, and the outgoing current
    // password enters history once.
    let mut seen = HashSet::new();
    e.password_history
        .retain(|h| h.password != target && seen.insert(h.password.clone()));
    if !is_blank(e.password()) && !seen.contains(e.password()) {
        e.password_history.insert(
            0,
            HistoryItem {
                password: e.password().to_string(),
                changed_at: now,
                rest: Default::default(),
            },
        );
    }
    e.password_history.truncate(MAX_HISTORY);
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
/// favorite/URL/username and any empty slot carried over, a
/// secondary password fills an empty password slot, every TOTP is
/// kept (extras as hidden custom fields), extra passwords go to
/// history (secondary currents first, so truncation cannot drop
/// them); the secondaries move to Trash. Returns the merged count.
pub fn merge_duplicates(
    entries: &mut [VaultEntry],
    primary_id: &str,
    secondary_ids: &[String],
    now: i64,
) -> Option<usize> {
    let primary = entries.iter().find(|e| e.id == primary_id)?.clone();
    // The primary is never its own secondary: merging it into
    // itself duplicated its notes and custom fields and
    // double-counted the merge.
    let secondaries: Vec<VaultEntry> = entries
        .iter()
        .filter(|e| e.id != primary_id && secondary_ids.contains(&e.id))
        .cloned()
        .collect();
    let mut merged = primary.clone();
    let mut seen = HashSet::new();
    merged.tags = primary
        .tags
        .iter()
        .chain(secondaries.iter().flat_map(|s| s.tags.iter()))
        .filter(|t| !has_no_visible_characters(t) && seen.insert((*t).clone()))
        .cloned()
        .collect();
    let extra_notes: Vec<String> = secondaries
        .iter()
        .filter(|s| !is_blank(&s.notes))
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
        .filter(|f| {
            !(!f.label.is_empty() && has_no_visible_characters(&f.label))
                && !(!f.value.is_empty() && has_no_visible_characters(&f.value))
        })
        .cloned()
        .collect();
    // Favorite and URL are carried, not dropped with the trash.
    merged.favorite = primary.favorite || secondaries.iter().any(|s| s.favorite);
    if is_blank(&merged.url) {
        if let Some(s) = secondaries.iter().find(|s| !is_blank(&s.url)) {
            merged.url = s.url.clone();
        }
    }
    if is_blank(&primary.username) {
        if let Some(s) = secondaries.iter().find(|s| !is_blank(&s.username)) {
            merged.username = s.username.clone();
        }
    }
    // Fill any other empty slot from the secondaries (card /
    // identity fields included) instead of trashing the only copy.
    for s in &secondaries {
        if is_blank(&merged.cardholder_name) && !is_blank(&s.cardholder_name) {
            merged.cardholder_name = s.cardholder_name.clone();
        }
        if is_blank(&merged.card_number) && !is_blank(&s.card_number) {
            merged.card_number = s.card_number.clone();
        }
        if is_blank(merged.card_expiry.as_deref().unwrap_or(""))
            && !is_blank(s.card_expiry.as_deref().unwrap_or(""))
        {
            merged.card_expiry = s.card_expiry.clone();
        }
        if is_blank(merged.card_cvv.as_deref().unwrap_or(""))
            && !is_blank(s.card_cvv.as_deref().unwrap_or(""))
        {
            merged.card_cvv = s.card_cvv.clone();
        }
        if is_blank(merged.card_pin.as_deref().unwrap_or(""))
            && !is_blank(s.card_pin.as_deref().unwrap_or(""))
        {
            merged.card_pin = s.card_pin.clone();
        }
        if is_blank(&merged.full_name) && !is_blank(&s.full_name) {
            merged.full_name = s.full_name.clone();
        }
        if is_blank(&merged.email) && !is_blank(&s.email) {
            merged.email = s.email.clone();
        }
        if is_blank(&merged.phone) && !is_blank(&s.phone) {
            merged.phone = s.phone.clone();
        }
        if is_blank(&merged.address) && !is_blank(&s.address) {
            merged.address = s.address.clone();
        }
        if is_blank(&merged.id_number) && !is_blank(&s.id_number) {
            merged.id_number = s.id_number.clone();
        }
    }
    // Password slot: an empty primary takes the first secondary
    // password as its current password (not just history).
    let mut carried_password_from: Option<usize> = None;
    if is_blank(primary.password()) {
        if let Some((i, s)) = secondaries
            .iter()
            .enumerate()
            .find(|(_, s)| !is_blank(s.password()))
        {
            merged.password = Some(s.password().to_string());
            merged.password_updated_at = s.password_updated_at.or(Some(now));
            carried_password_from = Some(i);
        }
    }
    // Every TOTP survives: the first fills an empty slot, every
    // other distinct secret becomes a hidden custom field naming
    // where it came from.
    let mut totp_slot = primary.totp().to_string();
    for s in &secondaries {
        let secret = s.totp();
        if is_blank(secret) || secret == totp_slot {
            continue;
        }
        if is_blank(&totp_slot) {
            totp_slot = secret.to_string();
        } else if !merged
            .custom_fields
            .iter()
            .any(|f| f.value == secret && f.label.starts_with("2FA secret"))
        {
            merged.custom_fields.push(crate::model::CustomField {
                id: new_id(),
                label: format!("2FA secret (merged from {})", s.title),
                value: secret.to_string(),
                hidden: true,
                rest: Default::default(),
            });
        }
    }
    merged.totp_secret = Some(totp_slot);
    // History, newest first, capped — but a secondary's CURRENT
    // password is never the thing truncation drops: those go in
    // first, then the rest by changed_at descending, deduped
    // against the merged current password and each other.
    let current = merged.password().to_string();
    let mut history: Vec<HistoryItem> = Vec::new();
    let mut seen_pw: HashSet<String> = HashSet::new();
    if !current.is_empty() {
        seen_pw.insert(current);
    }
    for (i, s) in secondaries.iter().enumerate() {
        if Some(i) == carried_password_from {
            continue;
        }
        let pw = s.password();
        if !is_blank(pw) && seen_pw.insert(pw.to_string()) {
            history.push(HistoryItem {
                password: pw.to_string(),
                changed_at: s.password_updated_at.unwrap_or(s.updated_at).max(1),
                rest: Default::default(),
            });
        }
    }
    let mut rest: Vec<HistoryItem> = primary
        .password_history
        .iter()
        .chain(secondaries.iter().flat_map(|s| s.password_history.iter()))
        .filter(|h| !is_blank(&h.password) && seen_pw.insert(h.password.clone()))
        .cloned()
        .collect();
    rest.sort_by_key(|h| std::cmp::Reverse(h.changed_at));
    history.extend(rest);
    history.truncate(MAX_HISTORY);
    merged.password_history = history;
    // A carried password is a password change: the primary's
    // audit mute was about its old (empty) password state and
    // must not mute findings on the newly current password.
    // Every other password-change path clears it the same way.
    if merged.password() != primary.password() {
        merged.audit_muted = Some(false);
    }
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

/// Clamp an imported timestamp to `[0, now]`: a missing/zero
/// stamp stays oldest (promoting it to `now` would overwrite
/// the local copy in a restore merge), and a far-future stamp
/// is pulled back to `now` so it cannot win every later merge.
fn clamp_imported_time(t: i64, now: i64) -> i64 {
    t.clamp(0, now.max(0))
}

/// Fill the fields an import may leave blank (ids) and clamp
/// its timestamps (see `clamp_imported_time`).
fn sanitize_imported(mut e: VaultEntry, now: i64) -> VaultEntry {
    if e.id.is_empty() {
        e.id = new_id();
    }
    e.created_at = clamp_imported_time(e.created_at, now);
    e.updated_at = clamp_imported_time(e.updated_at, now);
    e.password_updated_at = e.password_updated_at.map(|t| clamp_imported_time(t, now));
    e.trashed_at = e.trashed_at.map(|t| clamp_imported_time(t, now));
    for h in &mut e.password_history {
        h.changed_at = clamp_imported_time(h.changed_at, now);
    }
    e
}

/// Merge imported entries by id: the strictly newer copy wins
/// (equal timestamps keep the local copy — an import of the same
/// backup must not overwrite local edits made at the same ms),
/// and trash state is always the local one: a trashed entry here
/// stays trashed, and a trashed incoming copy never trashes a
/// live local entry. A copy stamped in the future never
/// overwrites an existing entry: clamping it to `now` still
/// beat every local edit made before this moment, so an old
/// backup from a fast-clock machine (or a crafted one)
/// resurrected its passwords over newer local ones. A future
/// stamp on a NEW entry is still added, clamped to `now`.
pub fn import_merge(entries: &mut Vec<VaultEntry>, imported: Vec<VaultEntry>, now: i64) {
    let mut index: HashMap<String, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.id.clone(), i))
        .collect();
    for incoming in imported {
        let future_stamped = incoming.updated_at > now.max(0);
        let incoming = sanitize_imported(incoming, now);
        match index.get(&incoming.id).copied() {
            Some(i) => {
                if !future_stamped && incoming.updated_at > entries[i].updated_at {
                    let trashed = entries[i].trashed_at;
                    let mut winner = incoming;
                    winner.trashed_at = trashed;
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

/// What a restore-merge will actually do, for an honest notice
///: counts mirror `import_merge` exactly — new id =
/// added, strictly newer `updated_at` = updated, anything else
/// (older/equal, duplicate id later in the same backup) =
/// unchanged. Also returns how many added entries land in Trash,
/// so they are not counted as if they appeared in the vault list.
pub fn restore_counts(
    existing: &[VaultEntry],
    incoming: &[VaultEntry],
    now: i64,
) -> (usize, usize, usize, usize) {
    let mut updated_at: HashMap<&str, i64> = existing
        .iter()
        .map(|e| (e.id.as_str(), e.updated_at))
        .collect();
    let (mut added, mut updated, mut unchanged, mut added_trashed) = (0, 0, 0, 0);
    for item in incoming {
        // sanitize_imported clamps: zero stays oldest,
        // far-future becomes `now` — but a future-stamped
        // copy never overwrites an existing entry (see
        // `import_merge`), so it counts as unchanged and
        // does not raise the bar for a later copy either.
        let future_stamped = item.updated_at > now.max(0);
        let stamp = clamp_imported_time(item.updated_at, now);
        if item.id.is_empty() {
            added += 1;
            if item.is_trashed() {
                added_trashed += 1;
            }
            continue;
        }
        match updated_at.get(item.id.as_str()) {
            None => {
                added += 1;
                if item.is_trashed() {
                    added_trashed += 1;
                }
                updated_at.insert(item.id.as_str(), stamp);
            }
            Some(&local) if !future_stamped && stamp > local => {
                updated += 1;
                updated_at.insert(item.id.as_str(), stamp);
            }
            Some(_) => unchanged += 1,
        }
    }
    (added, updated, unchanged, added_trashed)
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
    // Exact means every meaningful field matches — same
    // password but a different TOTP, note, tag, custom field
    // or card field is an updated copy, not a duplicate, and
    // skipping it would lose that data. Ids, timestamps and
    // field ids differ on every import and are ignored;
    // None and "" are the same empty value.
    //
    // The comparison used to run pairwise inside each key
    // bucket, re-sorting tags/fields/history and re-serializing
    // every `rest` map on every pair — quadratic, with heavy
    // allocation per pair, when many entries share one
    // domain+username (500+500 took ~0.3 s, 1000+1000 ~1 s).
    // Instead each entry is reduced ONCE to a canonical
    // fingerprint of exactly the fields `exact` compared
    // (length-prefixed, so no delimiter can glue two different
    // field splits into one fingerprint), and a bucket is a set
    // of fingerprints: same verdicts, linear time, and no
    // cloned entries held for the duration. Unknown (`rest`)
    // data counts too: a copy that differs only there, in the
    // audit mute, or in an unknown category is not exact, and
    // skipping it would drop that data. `rest` maps serialize
    // canonically (serde_json's map is key-sorted here).
    fn fingerprint(e: &VaultEntry) -> String {
        fn put(out: &mut String, v: &str) {
            out.push_str(&v.len().to_string());
            out.push(':');
            out.push_str(v);
            out.push(';');
        }
        fn put_opt(out: &mut String, v: &Option<String>) {
            put(out, v.as_deref().unwrap_or(""));
        }
        fn put_sorted(out: &mut String, mut v: Vec<String>) {
            v.sort();
            put(out, &v.len().to_string());
            for item in &v {
                put(out, item);
            }
        }
        fn rest(r: &serde_json::Map<String, serde_json::Value>) -> String {
            // The common case (no unknown fields) needs no
            // serializer pass at all.
            if r.is_empty() {
                String::new()
            } else {
                serde_json::to_string(r).unwrap_or_default()
            }
        }
        let mut out = String::with_capacity(256);
        put(&mut out, e.category.as_str());
        put(
            &mut out,
            &e.unknown_category
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap_or_default())
                .unwrap_or_default(),
        );
        put(
            &mut out,
            match e.audit_muted {
                None => "",
                Some(true) => "1",
                Some(false) => "0",
            },
        );
        put(&mut out, &rest(&e.rest));
        put(&mut out, &e.title);
        put(&mut out, if e.favorite { "1" } else { "0" });
        put_sorted(&mut out, e.tags.clone());
        put(&mut out, &e.notes);
        put_sorted(
            &mut out,
            e.custom_fields
                .iter()
                .map(|f| {
                    let mut s = String::new();
                    put(&mut s, &f.label);
                    put(&mut s, &f.value);
                    put(&mut s, if f.hidden { "1" } else { "0" });
                    put(&mut s, &rest(&f.rest));
                    s
                })
                .collect(),
        );
        put(&mut out, &e.username);
        put(&mut out, e.password());
        put_sorted(
            &mut out,
            e.password_history
                .iter()
                .map(|h| {
                    let mut s = String::new();
                    put(&mut s, &h.password);
                    put(&mut s, &h.changed_at.to_string());
                    put(&mut s, &rest(&h.rest));
                    s
                })
                .collect(),
        );
        put(&mut out, &e.url);
        put(&mut out, e.totp());
        put(&mut out, &e.cardholder_name);
        put(&mut out, &e.card_number);
        put_opt(&mut out, &e.card_expiry);
        put_opt(&mut out, &e.card_cvv);
        put_opt(&mut out, &e.card_pin);
        put(&mut out, &e.full_name);
        put(&mut out, &e.email);
        put(&mut out, &e.phone);
        put(&mut out, &e.address);
        put(&mut out, &e.id_number);
        out
    }
    let mut by_key: HashMap<String, HashSet<String>> =
        HashMap::with_capacity(existing.len().min(4096));
    for e in existing {
        // A trashed existing copy is not a live duplicate: the
        // incoming entry must import, not be skipped into the
        // trash's shadow.
        if e.is_trashed() {
            continue;
        }
        by_key.entry(key(e)).or_default().insert(fingerprint(e));
    }
    let (mut kept, mut skipped, mut updates) = (Vec::with_capacity(items.len()), 0, 0);
    for item in items {
        let matches = by_key.entry(key(&item)).or_default();
        let fp = fingerprint(&item);
        if matches.contains(&fp) {
            skipped += 1;
            continue;
        }
        if !matches.is_empty() {
            updates += 1;
        }
        matches.insert(fp);
        kept.push(item);
    }
    // Fingerprints carry passwords and other secrets (the old
    // cloned entries wiped themselves on drop): wipe them and
    // the bucket keys instead of freeing them as-is.
    {
        use zeroize::Zeroize;
        for (mut k, mut set) in by_key {
            k.zeroize();
            for mut fp in set.drain() {
                fp.zeroize();
            }
        }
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
    fn invisible_only_password_is_not_kept_in_history() {
        // Explicit \u escapes — no invisible chars in source.
        // An entry from before the editor check can still
        // carry an invisible-only password; changing it, or
        // restoring over it, must not preserve that un-retypable
        // credential in password history.
        let invisible = "\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}";
        let original = login("a", invisible);
        let mut draft = original.clone();
        draft.password = Some("new".into());
        let prev = apply_password_change(&mut draft, Some(&original), 99);
        assert_eq!(prev.as_deref(), Some(invisible));
        assert!(draft.password_history.is_empty());
        assert_eq!(draft.audit_muted, Some(false));

        let mut e = login("b", invisible);
        restore_password(std::slice::from_mut(&mut e), "b", "old", 9);
        assert_eq!(e.password(), "old");
        assert!(e.password_history.is_empty());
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
    fn merge_skips_invisible_only_values_from_secondaries() {
        // A secondary's invisible-only values must not fill the
        // primary's empty slots, land as tags/notes/custom fields,
        // or reach password history — the editor and import paths
        // already refuse them, so a merge must not reintroduce
        // them (explicit \u escapes, no invisible chars in source).
        let mut a = login("a", "pa");
        a.username.clear();
        a.url.clear();
        a.tags = vec!["real".into()];
        let mut b = login("b", "pb");
        b.password = Some("\u{200b}".into());
        b.username = "\u{200b}".into();
        b.url = "\u{feff}".into();
        b.tags = vec!["\u{200c}".into(), "kept".into()];
        b.notes = "\u{200b}".into();
        b.custom_fields = vec![crate::model::CustomField {
            id: "f1".into(),
            label: "\u{200b}".into(),
            value: "v".into(),
            hidden: false,
            rest: Default::default(),
        }];
        let mut entries = vec![a, b];
        assert_eq!(
            merge_duplicates(&mut entries, "a", &["b".into()], 7),
            Some(2)
        );
        let m = &entries[0];
        assert_eq!(m.username, "");
        assert_eq!(m.url, "");
        assert_eq!(m.tags, vec!["real".to_string(), "kept".to_string()]);
        assert!(!m.notes.contains("[Merged from b]"), "{}", m.notes);
        assert!(m.custom_fields.is_empty());
        assert!(m.password_history.is_empty());
    }

    #[test]
    fn merge_carried_password_clears_mute_and_self_merge_is_ignored() {
        // muted passwordless primary + weak secondary — the
        // carried password must not stay muted.
        let mut a = login("a", "");
        a.password = None;
        a.audit_muted = Some(true);
        a.notes = "note a".into();
        let mut b = login("b", "weak");
        b.notes = "note b".into();
        let mut entries = vec![a, b];
        assert_eq!(
            merge_duplicates(&mut entries, "a", &["a".into(), "b".into()], 7),
            Some(2)
        );
        let m = &entries[0];
        assert_eq!(m.password(), "weak");
        assert_eq!(m.audit_muted, Some(false));
        // The primary was not merged into itself.
        assert!(!m.notes.contains("[Merged from a]"), "{}", m.notes);
        assert!(m.notes.contains("[Merged from b]"));
        assert_eq!(entries[1].trashed_at, Some(7));
        // No password change, no mute change.
        let mut c = login("c", "same");
        c.audit_muted = Some(true);
        let d = login("d", "other");
        let mut entries = vec![c, d];
        merge_duplicates(&mut entries, "c", &["d".into()], 7);
        assert_eq!(entries[0].audit_muted, Some(true));
    }

    #[test]
    fn dedupe_skips_exact_and_counts_updates() {
        let mut existing = login("x", "same");
        existing.title = "Site".into();
        existing.url = "https://site.example".into();
        let mut dup = login("y", "same");
        dup.title = "Site".into();
        dup.url = "https://site.example".into();
        let mut upd = login("z", "changed");
        upd.title = "Site".into();
        upd.url = "https://site.example".into();
        let (kept, skipped, updates) = dedupe_import(&[existing], vec![dup, upd]);
        assert_eq!((kept.len(), skipped, updates), (1, 1, 1));
    }

    #[test]
    fn dedupe_same_password_but_different_fields_is_not_exact() {
        let mut existing = login("x", "same");
        existing.title = "Site".into();
        existing.url = "https://site.example".into();
        // Each variant differs in one meaningful field only.
        type Variant = Box<dyn Fn(&mut VaultEntry)>;
        let variants: Vec<Variant> = vec![
            Box::new(|e| e.totp_secret = Some("JBSWY3DPEHPK3PXP".into())),
            Box::new(|e| e.notes = "new note".into()),
            Box::new(|e| e.tags = vec!["work".into()]),
            Box::new(|e| {
                e.custom_fields.push(crate::model::CustomField {
                    id: "f".into(),
                    label: "PIN".into(),
                    value: "1234".into(),
                    hidden: true,
                    rest: Default::default(),
                })
            }),
            Box::new(|e| e.card_pin = Some("9876".into())),
            Box::new(|e| e.favorite = true),
            // unknown data, the mute and an unknown
            // category are meaningful too.
            Box::new(|e| {
                e.rest
                    .insert("future".into(), serde_json::json!({"kept": true}));
            }),
            Box::new(|e| e.audit_muted = Some(true)),
            Box::new(|e| e.unknown_category = Some(serde_json::json!("spaceship"))),
            Box::new(|e| {
                e.custom_fields.push(crate::model::CustomField {
                    id: "f".into(),
                    label: "L".into(),
                    value: "V".into(),
                    hidden: false,
                    rest: [("future".to_string(), serde_json::json!(1))]
                        .into_iter()
                        .collect(),
                })
            }),
            Box::new(|e| {
                e.password_history.push(HistoryItem {
                    password: "old".into(),
                    changed_at: 42,
                    rest: Default::default(),
                })
            }),
        ];
        for (i, mutate) in variants.into_iter().enumerate() {
            let mut item = login("y", "same");
            item.title = "Site".into();
            item.url = "https://site.example".into();
            mutate(&mut item);
            let (kept, skipped, updates) =
                dedupe_import(std::slice::from_ref(&existing), vec![item]);
            assert_eq!((kept.len(), skipped, updates), (1, 0, 1), "variant {i}");
        }
        // A trashed existing copy does not make the import a duplicate.
        let mut trashed = existing.clone();
        trashed.trashed_at = Some(5);
        let mut item = login("y", "same");
        item.title = "Site".into();
        item.url = "https://site.example".into();
        let (kept, skipped, updates) = dedupe_import(&[trashed], vec![item]);
        assert_eq!((kept.len(), skipped, updates), (1, 0, 0));
    }

    #[test]
    fn merge_carries_password_totps_url_favorite_and_history_priority() {
        let mut a = login("a", "");
        a.password = Some(String::new());
        a.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        // A full history: truncation must not drop b's current pw.
        a.password_history = (0..15)
            .map(|i| HistoryItem {
                password: format!("old-{i}"),
                changed_at: 100 - i,
                rest: Default::default(),
            })
            .collect();
        let mut b = login("b", "pb");
        b.favorite = true;
        b.url = "https://b.example".into();
        b.totp_secret = Some("GEZDGNBVGY3TQOJQ".into());
        let mut c = login("c", "pc");
        c.totp_secret = Some("JBSWY3DPEHPK3PXQ".into());
        let mut entries = vec![a, b, c];
        assert_eq!(
            merge_duplicates(&mut entries, "a", &["b".into(), "c".into()], 7),
            Some(3)
        );
        let m = &entries[0];
        assert_eq!(m.password(), "pb");
        assert!(m.favorite);
        assert_eq!(m.url, "https://b.example");
        assert_eq!(m.totp(), "JBSWY3DPEHPK3PXP");
        // Both extra TOTPs kept as hidden custom fields.
        for secret in ["GEZDGNBVGY3TQOJQ", "JBSWY3DPEHPK3PXQ"] {
            assert!(
                m.custom_fields
                    .iter()
                    .any(|f| f.value == secret && f.hidden),
                "{secret}"
            );
        }
        assert_eq!(m.password_history.len(), MAX_HISTORY);
        assert!(m.password_history.iter().any(|h| h.password == "pc"));
    }

    #[test]
    fn import_merge_equal_timestamp_keeps_local_and_trash_state_is_local() {
        let mut local = login("x", "local");
        local.updated_at = 100;
        let mut entries = vec![local];
        let mut same_time = login("x", "incoming");
        same_time.updated_at = 100;
        same_time.trashed_at = Some(90);
        import_merge(&mut entries, vec![same_time], 200);
        assert_eq!(entries[0].password(), "local");
        assert_eq!(entries[0].trashed_at, None);
        // Newer but trashed incoming updates fields, never trashes live.
        let mut newer = login("x", "newer");
        newer.updated_at = 150;
        newer.trashed_at = Some(140);
        import_merge(&mut entries, vec![newer], 200);
        assert_eq!(entries[0].password(), "newer");
        assert_eq!(entries[0].trashed_at, None);
    }

    #[test]
    fn restore_dedupes_and_adding_a_password_clears_the_mute() {
        let mut e = login("a", "cur");
        e.password_history = vec![
            HistoryItem {
                password: "old".into(),
                changed_at: 3,
                rest: Default::default(),
            },
            HistoryItem {
                password: "old".into(),
                changed_at: 2,
                rest: Default::default(),
            },
            HistoryItem {
                password: "cur".into(),
                changed_at: 1,
                rest: Default::default(),
            },
        ];
        restore_password(std::slice::from_mut(&mut e), "a", "old", 9);
        assert_eq!(e.password(), "old");
        assert_eq!(
            e.password_history
                .iter()
                .map(|h| h.password.as_str())
                .collect::<Vec<_>>(),
            vec!["cur"]
        );
        // Restoring the current password is a no-op.
        restore_password(std::slice::from_mut(&mut e), "a", "old", 10);
        assert_eq!(e.password_history.len(), 1);
        assert_eq!(e.updated_at, 9);

        let mut original = login("m", "");
        original.password = Some(String::new());
        original.audit_muted = Some(true);
        let mut draft = original.clone();
        draft.password = Some("brand-new".into());
        let prev = apply_password_change(&mut draft, Some(&original), 5);
        assert_eq!(prev.as_deref(), Some(""));
        assert_eq!(draft.audit_muted, Some(false));
    }

    #[test]
    fn dedupe_exact_includes_history_and_field_rest() {
        // same history password, different
        // changed_at / rest; same field, different field rest.
        let mut existing = login("x", "same");
        existing.title = "Site".into();
        existing.password_history = vec![HistoryItem {
            password: "old".into(),
            changed_at: 1,
            rest: Default::default(),
        }];
        existing.custom_fields = vec![crate::model::CustomField {
            id: "f".into(),
            label: "L".into(),
            value: "V".into(),
            hidden: false,
            rest: Default::default(),
        }];
        for mutate in [
            |e: &mut VaultEntry| e.password_history[0].changed_at = 2,
            |e: &mut VaultEntry| {
                e.password_history[0]
                    .rest
                    .insert("future".into(), serde_json::json!(1));
            },
            |e: &mut VaultEntry| {
                e.custom_fields[0]
                    .rest
                    .insert("future".into(), serde_json::json!(1));
            },
        ] {
            let mut item = existing.clone();
            item.id = "y".into();
            mutate(&mut item);
            let (kept, skipped, _) = dedupe_import(std::slice::from_ref(&existing), vec![item]);
            assert_eq!((kept.len(), skipped), (1, 0));
        }
        // Truly identical (bar id) still skips.
        let mut item = existing.clone();
        item.id = "y".into();
        let (kept, skipped, _) = dedupe_import(std::slice::from_ref(&existing), vec![item]);
        assert_eq!((kept.len(), skipped), (0, 1));
    }

    #[test]
    fn restore_counts_mirror_import_merge() {
        let mut local = login("a", "local");
        local.updated_at = 100;
        let mut older = login("a", "older");
        older.updated_at = 50;
        let mut newer = login("a", "newer");
        newer.updated_at = 150;
        let mut added = login("b", "new");
        added.updated_at = 10;
        let mut added_trashed = login("c", "gone");
        added_trashed.updated_at = 10;
        added_trashed.trashed_at = Some(5);
        // Older backup: nothing changes, counts say so.
        assert_eq!(
            restore_counts(std::slice::from_ref(&local), &[older.clone()], 200),
            (0, 0, 1, 0)
        );
        assert_eq!(
            restore_counts(
                std::slice::from_ref(&local),
                &[newer, added, added_trashed, older],
                200
            ),
            (2, 1, 1, 1)
        );
    }

    #[test]
    fn import_merge_zero_updated_at_never_overwrites_and_future_is_clamped() {
        let mut local = login("x", "local");
        local.updated_at = 100;
        let mut entries = vec![local];
        // Missing/zero (or negative) updatedAt is oldest, not
        // `now`: it must not overwrite the local copy, and the
        // restore counts must say so.
        let mut zero = login("x", "zero");
        zero.created_at = 0;
        zero.updated_at = 0;
        assert_eq!(
            restore_counts(&entries, std::slice::from_ref(&zero), 200),
            (0, 0, 1, 0)
        );
        zero.updated_at = -5;
        import_merge(&mut entries, vec![zero], 200);
        assert_eq!(entries[0].password(), "local");
        assert_eq!(entries[0].updated_at, 100);
        // A future stamp never overwrites an existing entry:
        // clamped to `now` it would still beat every local
        // edit made before this moment, resurrecting an old
        // backup's password over a newer local one.
        let mut future = login("x", "future");
        future.created_at = i64::MAX;
        future.updated_at = i64::MAX;
        assert_eq!(
            restore_counts(&entries, std::slice::from_ref(&future), 200),
            (0, 0, 1, 0)
        );
        import_merge(&mut entries, vec![future.clone()], 200);
        assert_eq!(entries[0].password(), "local");
        assert_eq!(entries[0].updated_at, 100);
        // Even a stamp one millisecond ahead is future.
        let mut barely_future = login("x", "barely");
        barely_future.updated_at = 201;
        import_merge(&mut entries, vec![barely_future], 200);
        assert_eq!(entries[0].password(), "local");
        // A genuinely newer copy at `now` still wins.
        let mut current = login("x", "current");
        current.updated_at = 200;
        assert_eq!(
            restore_counts(&entries, std::slice::from_ref(&current), 200),
            (0, 1, 0, 0)
        );
        import_merge(&mut entries, vec![current], 200);
        assert_eq!(entries[0].password(), "current");
        // A future-stamped NEW entry is added, clamped to
        // `now`, not stored at a date no later edit can beat.
        let mut future_new = login("z", "future-new");
        future_new.created_at = i64::MAX;
        future_new.updated_at = i64::MAX;
        assert_eq!(
            restore_counts(&entries, std::slice::from_ref(&future_new), 200),
            (1, 0, 0, 0)
        );
        import_merge(&mut entries, vec![future_new], 200);
        let added_future = entries.iter().find(|e| e.id == "z").unwrap();
        assert_eq!(added_future.created_at, 200);
        assert_eq!(added_future.updated_at, 200);
        // A new entry with no timestamps is added as oldest,
        // not stamped `now`.
        let mut added = login("y", "new");
        added.created_at = 0;
        added.updated_at = 0;
        import_merge(&mut entries, vec![added], 200);
        let added = entries.iter().find(|e| e.id == "y").unwrap();
        assert_eq!(added.created_at, 0);
        assert_eq!(added.updated_at, 0);
    }

    #[test]
    fn import_retry_after_rolled_back_save_reimports() {
        // confirm dedupes, merges, the save
        // fails and the vault rolls entries back to the
        // snapshot; the retry must see the items as new again,
        // not as exact duplicates of an unsaved in-memory merge.
        let mut existing = login("x", "same");
        existing.title = "Site".into();
        let mut item = login("y", "imported");
        item.title = "Other".into();
        let preview = vec![item];
        let mut entries = vec![existing];
        let (items, skipped, _) = dedupe_import(&entries, preview.clone());
        assert_eq!((items.len(), skipped), (1, 0));
        let snapshot = entries.clone();
        import_merge(&mut entries, items, 200);
        assert_eq!(entries.len(), 2);
        // Save failed: rollback.
        entries = snapshot;
        let (items, skipped, _) = dedupe_import(&entries, preview);
        assert_eq!((items.len(), skipped), (1, 0));
        import_merge(&mut entries, items, 300);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].password(), "imported");
    }
}
