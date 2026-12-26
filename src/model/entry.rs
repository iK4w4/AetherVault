//! `VaultEntry` — the stored entry, field for field as 1.1.0 wrote
//! it. Unknown keys are carried in `rest`
//! and written back unchanged. Every string is wiped on drop.

use serde_json::{json, Map, Value};
use zeroize::Zeroize;

use super::json::{js_bool, js_num, js_str, opt_str, take_rest, wipe_map};
use crate::logic::ids::new_id;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Login,
    Note,
    Card,
    Identity,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Login => "login",
            Category::Note => "note",
            Category::Card => "card",
            Category::Identity => "identity",
        }
    }

    pub fn parse(s: &str) -> Option<Category> {
        match s {
            "login" => Some(Category::Login),
            "note" => Some(Category::Note),
            "card" => Some(Category::Card),
            "identity" => Some(Category::Identity),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CustomField {
    pub id: String,
    pub label: String,
    pub value: String,
    pub hidden: bool,
    pub rest: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryItem {
    pub password: String,
    pub changed_at: i64,
    pub rest: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VaultEntry {
    pub id: String,
    pub category: Category,
    /// The raw `category` value when it is not one this version
    /// knows (a newer version's category, or a damaged file).
    /// `category` then reads as Login for display, but the raw
    /// value is written back unchanged on save — unless the user
    /// actually re-categorises the entry, in which case the typed
    /// category wins. Never silently rewrite it to "login".
    pub unknown_category: Option<Value>,
    pub title: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub custom_fields: Vec<CustomField>,
    pub created_at: i64,
    pub updated_at: i64,
    pub trashed_at: Option<i64>,
    pub audit_muted: Option<bool>,
    // Login
    pub username: String,
    pub password: Option<String>,
    pub password_updated_at: Option<i64>,
    pub password_history: Vec<HistoryItem>,
    pub url: String,
    pub totp_secret: Option<String>,
    // Card
    pub cardholder_name: String,
    pub card_number: String,
    pub card_expiry: Option<String>,
    pub card_cvv: Option<String>,
    pub card_pin: Option<String>,
    // Identity
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
    pub id_number: String,
    /// Fields this version does not know about, kept verbatim.
    pub rest: Map<String, Value>,
}

const KNOWN: &[&str] = &[
    "id",
    "category",
    "title",
    "favorite",
    "tags",
    "notes",
    "customFields",
    "createdAt",
    "updatedAt",
    "trashedAt",
    "auditMuted",
    "username",
    "password",
    "passwordUpdatedAt",
    "passwordHistory",
    "url",
    "totpSecret",
    "cardholderName",
    "cardNumber",
    "cardExpiry",
    "cardCvv",
    "cardPin",
    "fullName",
    "email",
    "phone",
    "address",
    "idNumber",
    // Report-only fields of 1.1.0's audit; never stored.
    "passwordLength",
    "hasTotp",
];

impl VaultEntry {
    /// A blank entry of `category`, stamped now.
    pub fn new(category: Category, now: i64) -> Self {
        Self {
            id: new_id(),
            category,
            unknown_category: None,
            title: String::new(),
            favorite: false,
            tags: Vec::new(),
            notes: String::new(),
            custom_fields: Vec::new(),
            created_at: now,
            updated_at: now,
            trashed_at: None,
            audit_muted: None,
            username: String::new(),
            password: None,
            password_updated_at: None,
            password_history: Vec::new(),
            url: String::new(),
            totp_secret: None,
            cardholder_name: String::new(),
            card_number: String::new(),
            card_expiry: None,
            card_cvv: None,
            card_pin: None,
            full_name: String::new(),
            email: String::new(),
            phone: String::new(),
            address: String::new(),
            id_number: String::new(),
            rest: Map::new(),
        }
    }

    /// Read one entry, coercing every field the UI touches the way
    /// 1.1.0's `normalizeEntry` did. Returns `None` for a non-object.
    pub fn from_json(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let get = |k: &str| obj.get(k);
        let id = match get("id") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            _ => new_id(),
        };
        let trashed = match get("trashedAt") {
            None | Some(Value::Null) => None,
            // An ISO string ("2024-01-02T03:04:05Z") is a real
            // timestamp from a foreign/damaged file, not 0: reading
            // it as 0 silently resurrected the trashed entry.
            Some(Value::String(s)) if !s.trim().is_empty() => {
                match crate::import::time::parse_imported_time(get("trashedAt")) {
                    Some(t) if t != 0 => Some(t),
                    // Unparseable but present: it was trashed, keep
                    // it trashed (date unknown, stamped 1).
                    _ if js_num(get("trashedAt")) != 0 => Some(js_num(get("trashedAt"))),
                    _ => Some(1),
                }
            }
            other => Some(js_num(other)).filter(|n| *n != 0),
        };
        // Unknown category: display as Login, keep the raw value
        // for the write-back (see `unknown_category`).
        let (category, unknown_category) = match get("category") {
            None | Some(Value::Null) => (Category::Login, None),
            Some(v) => match v.as_str().and_then(Category::parse) {
                Some(c) => (c, None),
                None => (Category::Login, Some(v.clone())),
            },
        };
        // auditMuted may arrive as a string/number from a foreign
        // file; `as_bool` alone dropped "true" (and the key).
        // The same loose coercion (`js_bool`) reads favorite and
        // custom-field hidden below: "false" must not become
        // true just because it is a non-empty string.
        let audit_muted = match get("auditMuted") {
            None | Some(Value::Null) => None,
            other => Some(js_bool(other)),
        };
        let title = js_str(get("title"));
        let custom_fields = match get("customFields") {
            Some(Value::Array(items)) => items
                .iter()
                .map(|f| {
                    let empty = Map::new();
                    let fo = f.as_object().unwrap_or(&empty);
                    CustomField {
                        id: js_str(fo.get("id")),
                        label: js_str(fo.get("label")),
                        value: js_str(fo.get("value")),
                        hidden: js_bool(fo.get("hidden")),
                        rest: take_rest(fo, &["id", "label", "value", "hidden"]),
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        let password_history = match get("passwordHistory") {
            Some(Value::Array(items)) => items
                .iter()
                .map(|h| {
                    let empty = Map::new();
                    let ho = h.as_object().unwrap_or(&empty);
                    HistoryItem {
                        password: js_str(ho.get("password")),
                        changed_at: js_num(ho.get("changedAt")),
                        rest: take_rest(ho, &["password", "changedAt"]),
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        let tags = match get("tags") {
            Some(Value::Array(items)) => items.iter().map(|t| js_str(Some(t))).collect(),
            _ => Vec::new(),
        };
        let opt_num = |k: &str| match get(k) {
            None | Some(Value::Null) => None,
            other => Some(js_num(other)),
        };
        Some(Self {
            id,
            category,
            unknown_category,
            title: if title.is_empty() {
                "Untitled Entry".to_string()
            } else {
                title
            },
            favorite: js_bool(get("favorite")),
            tags,
            notes: js_str(get("notes")),
            custom_fields,
            created_at: js_num(get("createdAt")),
            updated_at: js_num(get("updatedAt")),
            trashed_at: trashed,
            audit_muted,
            username: js_str(get("username")),
            password: opt_str(get("password")),
            password_updated_at: opt_num("passwordUpdatedAt"),
            password_history,
            url: js_str(get("url")),
            totp_secret: opt_str(get("totpSecret")),
            cardholder_name: js_str(get("cardholderName")),
            card_number: js_str(get("cardNumber")),
            card_expiry: opt_str(get("cardExpiry")),
            card_cvv: opt_str(get("cardCvv")),
            card_pin: opt_str(get("cardPin")),
            full_name: js_str(get("fullName")),
            email: js_str(get("email")),
            phone: js_str(get("phone")),
            address: js_str(get("address")),
            id_number: js_str(get("idNumber")),
            rest: take_rest(obj, KNOWN),
        })
    }

    pub fn to_json(&self) -> Value {
        let mut m = self.rest.clone();
        let mut put = |k: &str, v: Value| {
            m.insert(k.to_string(), v);
        };
        put("id", json!(self.id));
        // Preserve an unknown category verbatim while the entry
        // still reads as the Login fallback; a real re-categorise
        // (typed category changed away from Login) wins.
        match &self.unknown_category {
            Some(raw) if self.category == Category::Login => {
                put("category", raw.clone());
            }
            _ => put("category", json!(self.category.as_str())),
        }
        put("title", json!(self.title));
        put("favorite", json!(self.favorite));
        put("tags", json!(self.tags));
        put("notes", json!(self.notes));
        put(
            "customFields",
            Value::Array(
                self.custom_fields
                    .iter()
                    .map(|f| {
                        let mut o = f.rest.clone();
                        o.insert("id".into(), json!(f.id));
                        o.insert("label".into(), json!(f.label));
                        o.insert("value".into(), json!(f.value));
                        o.insert("hidden".into(), json!(f.hidden));
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        put("createdAt", json!(self.created_at));
        put("updatedAt", json!(self.updated_at));
        put(
            "trashedAt",
            self.trashed_at.map_or(Value::Null, |t| json!(t)),
        );
        if let Some(muted) = self.audit_muted {
            put("auditMuted", json!(muted));
        }
        put("username", json!(self.username));
        if let Some(p) = &self.password {
            put("password", json!(p));
        }
        if let Some(t) = self.password_updated_at {
            put("passwordUpdatedAt", json!(t));
        }
        put(
            "passwordHistory",
            Value::Array(
                self.password_history
                    .iter()
                    .map(|h| {
                        let mut o = h.rest.clone();
                        o.insert("password".into(), json!(h.password));
                        o.insert("changedAt".into(), json!(h.changed_at));
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        put("url", json!(self.url));
        if let Some(t) = &self.totp_secret {
            put("totpSecret", json!(t));
        }
        put("cardholderName", json!(self.cardholder_name));
        put("cardNumber", json!(self.card_number));
        for (k, v) in [
            ("cardExpiry", &self.card_expiry),
            ("cardCvv", &self.card_cvv),
            ("cardPin", &self.card_pin),
        ] {
            if let Some(v) = v {
                put(k, json!(v));
            }
        }
        put("fullName", json!(self.full_name));
        put("email", json!(self.email));
        put("phone", json!(self.phone));
        put("address", json!(self.address));
        put("idNumber", json!(self.id_number));
        Value::Object(m)
    }

    pub fn is_trashed(&self) -> bool {
        self.trashed_at.is_some()
    }

    pub fn password(&self) -> &str {
        self.password.as_deref().unwrap_or("")
    }

    pub fn totp(&self) -> &str {
        self.totp_secret.as_deref().unwrap_or("")
    }

    pub fn has_totp(&self) -> bool {
        !self.totp().is_empty() && !crate::logic::validate::has_no_visible_characters(self.totp())
    }
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        for s in [
            &mut self.id,
            &mut self.title,
            &mut self.notes,
            &mut self.username,
            &mut self.url,
            &mut self.cardholder_name,
            &mut self.card_number,
            &mut self.full_name,
            &mut self.email,
            &mut self.phone,
            &mut self.address,
            &mut self.id_number,
        ] {
            s.zeroize();
        }
        for s in [
            &mut self.password,
            &mut self.totp_secret,
            &mut self.card_expiry,
            &mut self.card_cvv,
            &mut self.card_pin,
        ]
        .into_iter()
        .flatten()
        {
            s.zeroize();
        }
        for f in &mut self.custom_fields {
            f.label.zeroize();
            f.value.zeroize();
            wipe_map(&mut f.rest);
        }
        for h in &mut self.password_history {
            h.password.zeroize();
            wipe_map(&mut h.rest);
        }
        self.tags.iter_mut().for_each(Zeroize::zeroize);
        if let Some(raw) = &mut self.unknown_category {
            super::json::wipe_value(raw);
        }
        wipe_map(&mut self.rest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_totp_is_false_for_a_secret_of_only_invisible_characters() {
        let mut e = VaultEntry::new(Category::Login, 0);
        e.totp_secret = Some("\u{200c}\u{200b}".to_string());
        assert!(!e.has_totp());
        e.totp_secret = Some("   ".to_string());
        assert!(!e.has_totp());
        e.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        assert!(e.has_totp());
    }

    #[test]
    fn known_and_unknown_fields_round_trip() {
        let raw = json!({
            "id": "e1", "category": "login", "title": "GitHub", "favorite": true,
            "tags": ["dev"], "notes": "n", "customFields": [{"id": "c1", "label": "L", "value": "V", "hidden": true, "x": 1}],
            "createdAt": 1, "updatedAt": 2, "trashedAt": null, "auditMuted": false,
            "username": "u", "password": "p", "passwordUpdatedAt": 3,
            "passwordHistory": [{"password": "old", "changedAt": 4}],
            "url": "https://github.com", "totpSecret": "JBSWY3DPEHPK3PXP",
            "cardholderName": "", "cardNumber": "", "fullName": "", "email": "",
            "phone": "", "address": "", "idNumber": "",
            "futureField": {"nested": ["kept"]}
        });
        let e = VaultEntry::from_json(&raw).unwrap();
        assert_eq!(e.to_json(), raw);
    }

    #[test]
    fn malformed_entries_are_normalised_like_1_1_0() {
        let e = VaultEntry::from_json(&json!({
            "id": 7, "category": "spaceship", "title": "", "favorite": "yes",
            "createdAt": "12", "updatedAt": "nope", "trashedAt": 0,
            "tags": "notarray", "customFields": [null, {"label": 5}], "username": 42
        }))
        .unwrap();
        assert_eq!(e.id.len(), 36);
        assert_eq!(e.category, Category::Login);
        assert_eq!(e.title, "Untitled Entry");
        assert!(e.favorite);
        assert_eq!(e.created_at, 12);
        assert_eq!(e.updated_at, 0);
        assert_eq!(e.trashed_at, None);
        assert!(e.tags.is_empty());
        assert_eq!(e.custom_fields.len(), 2);
        assert_eq!(e.custom_fields[1].label, "5");
        assert_eq!(e.username, "42");
        assert!(VaultEntry::from_json(&json!("not an entry")).is_none());
    }

    #[test]
    fn unknown_category_muted_string_and_iso_trash_survive() {
        let e = VaultEntry::from_json(&json!({
            "id": "e2", "category": "spaceship", "title": "Future",
            "auditMuted": "true", "trashedAt": "2024-01-02T03:04:05Z"
        }))
        .unwrap();
        assert_eq!(e.category, Category::Login);
        assert_eq!(e.audit_muted, Some(true));
        assert_eq!(e.trashed_at, Some(1_704_164_645_000));
        let back = e.to_json();
        assert_eq!(back["category"], "spaceship");
        assert_eq!(back["auditMuted"], true);
        assert_eq!(back["trashedAt"], 1_704_164_645_000_i64);
        // A real re-categorise wins over the preserved raw value.
        let mut e2 = e.clone();
        e2.category = Category::Card;
        assert_eq!(e2.to_json()["category"], "card");
        let f = VaultEntry::from_json(&json!({"id": "e3", "auditMuted": "false"})).unwrap();
        assert_eq!(f.audit_muted, Some(false));
    }

    #[test]
    fn string_false_booleans_do_not_become_true() {
        // "false" is a non-empty string, so JS truthiness
        // flipped favorites on and hid visible custom fields.
        let e = VaultEntry::from_json(&json!({
            "id": "e4", "favorite": "false",
            "customFields": [
                {"id": "c1", "label": "L", "value": "V", "hidden": "false"},
                {"id": "c2", "label": "L", "value": "V", "hidden": "true"},
                {"id": "c3", "label": "L", "value": "V", "hidden": 0}
            ]
        }))
        .unwrap();
        assert!(!e.favorite);
        assert!(!e.custom_fields[0].hidden);
        assert!(e.custom_fields[1].hidden);
        assert!(!e.custom_fields[2].hidden);
        let t = VaultEntry::from_json(&json!({"id": "e5", "favorite": "yes"})).unwrap();
        assert!(t.favorite);
    }
}
