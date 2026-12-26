//! JavaScript-style coercions for reading payloads written by the
//! 1.1.0 interface (or a damaged/foreign file): `String(v)`,
//! `Number(v)` and truthiness, exactly as `normalizeEntry` applied
//! them, so one malformed entry can never break the app.

use serde_json::{Map, Value};
use zeroize::Zeroize;

/// `typeof v === 'string' ? v : v == null ? '' : String(v)`.
pub fn js_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => js_number_text(n),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| js_str(Some(x)))
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".to_string(),
    }
}

fn js_number_text(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f.fract() == 0.0 && f.abs() < 1e21 {
        format!("{f:.0}")
    } else {
        f.to_string()
    }
}

/// `Number(v)` reduced to an integer epoch; non-finite → 0.
pub fn js_num(v: Option<&Value>) -> i64 {
    let f = match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                0.0
            } else {
                t.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        Some(Value::Bool(true)) => 1.0,
        _ => 0.0,
    };
    if f.is_finite() {
        f as i64
    } else {
        0
    }
}

/// JavaScript truthiness.
pub fn js_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// A boolean field as a foreign/damaged file may write it:
/// real booleans as-is, the strings `"true"/"1"/"yes"` and
/// `"false"/"0"/"no"/""` (trimmed, any case) as written,
/// numbers by non-zero, anything else by JS truthiness. Plain
/// `js_truthy` read `"false"` as true — a non-empty string —
/// flipping favorites on and hiding visible custom fields,
/// permanently once written back.
pub fn js_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => match s.trim().to_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" | "" => false,
            _ => js_truthy(v),
        },
        Some(Value::Number(_)) => js_num(v) != 0,
        other => js_truthy(other),
    }
}

/// An optional string field: absent/null stays absent, anything
/// else is coerced to text.
pub fn opt_str(v: Option<&Value>) -> Option<String> {
    match v {
        None | Some(Value::Null) => None,
        other => Some(js_str(other)),
    }
}

/// The unknown fields of `map` (every key not in `known`),
/// cloned: what must survive a save untouched. Only the
/// unknown keys are cloned — the old form cloned the whole
/// object and removed the known keys, so reading a payload
/// deep-cloned every entry (and, at the top level, the entire
/// entries array) just to keep the usually-empty remainder.
pub fn take_rest(map: &Map<String, Value>, known: &[&str]) -> Map<String, Value> {
    map.iter()
        .filter(|(k, _)| !known.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Overwrite every string inside a JSON value (unknown fields can
/// carry secrets too).
pub fn wipe_value(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_value),
        Value::Object(o) => o.values_mut().for_each(wipe_value),
        _ => {}
    }
}

pub fn wipe_map(m: &mut Map<String, Value>) {
    m.values_mut().for_each(wipe_value);
}
