//! CSV reading and writing shared by every CSV importer and the
//! plaintext exporter.
//!
//! Reading: the delimiter is sniffed from the header (comma,
//! semicolon, tab); a quote opens a quoted field only as the
//! field's first character; an unterminated quote is demoted to a
//! literal character and the text re-parsed, so one stray quote
//! never swallows the rest of the file. Blank rows are dropped.
//!
//! Writing: OWASP spreadsheet-formula sanitisation, whose exact
//! inverse (`unsanitize_cell`) runs on the Bitwarden CSV path.

use std::collections::HashSet;

fn sniff_delimiter(text: &str) -> char {
    // Sniff the header, skipping leading blank lines: sniffing an
    // empty first line defaulted to comma and mangled a
    // semicolon/tab export that started with a blank line.
    let first = text
        .split('\n')
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim_end_matches('\r');
    let mut best = ',';
    let mut best_count = 0;
    for d in [',', ';', '\t'] {
        let mut count = 0;
        let mut in_q = false;
        for ch in first.chars() {
            if ch == '"' {
                in_q = !in_q;
            } else if ch == d && !in_q {
                count += 1;
            }
        }
        if count > best_count {
            best_count = count;
            best = d;
        }
    }
    best
}

struct Parse {
    rows: Vec<Vec<String>>,
    ended_in_quotes: bool,
    quote_start: Option<usize>,
}

fn parse_once(text: &[char], delim: char, literal_quotes: &HashSet<usize>) -> Parse {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut quote_start = None;
    let mut i = 0;
    while i < text.len() {
        let ch = text[i];
        let next = text.get(i + 1).copied();
        if in_quotes {
            if ch == '"' && next == Some('"') {
                field.push('"');
                i += 1;
            } else if ch == '"' {
                in_quotes = false;
            } else {
                field.push(ch);
            }
        } else if ch == '"' && field.is_empty() && !literal_quotes.contains(&i) {
            in_quotes = true;
            quote_start = Some(i);
        } else if ch == delim {
            row.push(std::mem::take(&mut field));
        } else if ch == '\r' && next == Some('\n') {
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
            i += 1;
        } else if ch == '\n' || ch == '\r' {
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
        } else {
            field.push(ch);
        }
        i += 1;
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Parse {
        rows,
        ended_in_quotes: in_quotes,
        quote_start,
    }
}

/// Parse CSV text into non-blank rows. `unsanitize` applies the
/// exporter's inverse apostrophe strip (Bitwarden path only).
pub fn parse_rows(raw: &str, unsanitize: bool) -> Vec<Vec<String>> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let delim = sniff_delimiter(text);
    let chars: Vec<char> = text.chars().collect();
    let mut literal = HashSet::new();
    let mut parsed = parse_once(&chars, delim, &literal);
    while let (true, Some(start)) = (parsed.ended_in_quotes, parsed.quote_start) {
        if !literal.insert(start) {
            break;
        }
        parsed = parse_once(&chars, delim, &literal);
    }
    parsed
        .rows
        .into_iter()
        .filter(|r| r.iter().any(|c| !c.is_empty()) && !(r.len() == 1 && r[0].trim().is_empty()))
        .map(|r| {
            if unsanitize {
                r.into_iter().map(|c| unsanitize_cell(&c)).collect()
            } else {
                r
            }
        })
        .collect()
}

/// A header row → lowercase column lookup; a missing column reads
/// as an empty cell (JavaScript's `r[-1] || ''`). The original
/// header text is kept alongside, for labelling preserved
/// extra columns as custom fields.
pub struct Columns {
    headers: Vec<(String, String)>,
    /// First occurrence per lowercase name, so `get` is O(1)
    /// instead of a linear header scan per cell per row (the
    /// importers read a dozen columns for every row).
    first: std::collections::HashMap<String, usize>,
}

impl Columns {
    pub fn new(header: &[String]) -> Self {
        let headers: Vec<(String, String)> = header
            .iter()
            .map(|h| (h.trim().to_lowercase(), h.trim().to_string()))
            .collect();
        let mut first = std::collections::HashMap::with_capacity(headers.len());
        for (i, (lower, _)) in headers.iter().enumerate() {
            first.entry(lower.clone()).or_insert(i);
        }
        Self { headers, first }
    }

    pub fn idx(&self, name: &str) -> Option<usize> {
        self.first.get(name).copied()
    }

    /// `(lowercase name, original header)` per column, in order.
    pub fn headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers
            .iter()
            .map(|(lower, orig)| (lower.as_str(), orig.as_str()))
    }

    pub fn has(&self, name: &str) -> bool {
        self.idx(name).is_some()
    }

    pub fn get<'a>(&self, row: &'a [String], name: &str) -> &'a str {
        self.idx(name)
            .and_then(|i| row.get(i))
            .map(String::as_str)
            .unwrap_or("")
    }
}

fn starts_with_formula_char(value: &str) -> bool {
    let rest = value.trim_start_matches(|c: char| c.is_whitespace() && c != '\t' && c != '\r');
    // `^[\s]*[=+\-@\t\r]`: whitespace run then a formula char; tab
    // and CR count as both, so any leading tab/CR matches.
    rest.starts_with(['=', '+', '-', '@', '\t', '\r'])
}

fn importer_would_strip(value: &str) -> bool {
    // Loop, not recursion: a cell of tens of thousands of
    // apostrophes overflowed the stack and aborted import.
    let mut rest = value;
    while let Some(next) = rest.strip_prefix('\'') {
        if starts_with_formula_char(next) {
            return true;
        }
        rest = next;
    }
    false
}

/// Exporter side: one apostrophe in front of a formula start, or in
/// front of a value the importer would otherwise strip.
pub fn sanitize_cell(value: &str) -> String {
    if starts_with_formula_char(value) || importer_would_strip(value) {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

/// Importer side: the exact inverse of `sanitize_cell`.
pub fn unsanitize_cell(value: &str) -> String {
    if importer_would_strip(value) {
        value[1..].to_string()
    } else {
        value.to_string()
    }
}

pub fn escape(value: &str) -> String {
    let v = sanitize_cell(value);
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_lookup_reads_first_duplicate() {
        let cols = Columns::new(&["Name".into(), "note".into(), "NOTE".into()]);
        let row = vec!["a".to_string(), "first".to_string(), "second".to_string()];
        assert_eq!(cols.get(&row, "note"), "first");
        assert_eq!(cols.idx("name"), Some(0));
        assert_eq!(cols.get(&row, "missing"), "");
        assert_eq!(cols.headers().count(), 3);
    }

    #[test]
    fn apostrophe_flood_does_not_overflow_the_stack() {
        let cell = "'".repeat(100_000);
        assert!(!importer_would_strip(&cell));
        assert_eq!(unsanitize_cell(&cell), cell);
        assert!(importer_would_strip(&format!("{cell}=1+1")));
    }

    #[test]
    fn delimiter_sniff_skips_blank_lines() {
        let rows = parse_rows("\n\n  \nname;username;password\nSite;u;p\n", false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1], vec!["Site", "u", "p"]);
        let rows = parse_rows("\r\nname\tusername\nSite\tu\n", false);
        assert_eq!(rows[1], vec!["Site", "u"]);
    }
}
