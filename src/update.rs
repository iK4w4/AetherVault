//! GitHub auto-update: the startup check is on by default (the
//! user can turn it off in Settings), and installing only ever
//! starts from the user's click. HTTPS uses Windows WinHTTP (the
//! OS TLS stack): no bundled TLS library, no telemetry. The only
//! requests are a GET of the public latest-release JSON and the
//! release asset the user approves; both carry a User-Agent
//! naming the app and its version. The download's SHA-256 is
//! checked against the digest GitHub publishes with the release,
//! which proves the bytes match that release metadata — the
//! trust root is the GitHub account and repository, so a
//! compromised account would defeat the check. There is no
//! code-signing key and no signature check (NOT FIXING: no
//! signing identity exists for this app), so the checksum is
//! an integrity check against GitHub's metadata, never proof
//! of who built the exe. The vault file,
//! its backup, and recovery keys are never read, sent, or
//! touched by anything in this module: an update replaces only
//! the exe beside them.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

pub const RELEASES_API: &str = "https://api.github.com/repos/iK4w4/AetherVault/releases/latest";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Argument the freshly installed copy is spawned with: it waits for
/// this copy to free the single-instance claim before starting.
pub const UPDATED_ARG: &str = "--aethervault-updated";

#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
    /// Lowercase hex SHA-256 from GitHub's asset digest, when present.
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    /// Version without the tag's leading v/V, for display/compare.
    pub version: String,
    /// The tag exactly as GitHub published it (original casing):
    /// the asset download address is pinned to this string.
    pub tag: String,
    pub notes: String,
    /// Release page on GitHub, for the View release button. Only a
    /// github.com URL from the API is kept; anything else is empty
    /// and the button falls back to the releases index.
    pub html_url: String,
    /// Installable exe asset, when the release carries one. A
    /// release without it can still be reported (up to date, or
    /// newer with a View release link) instead of erroring the
    /// whole check.
    pub asset: Option<ReleaseAsset>,
    pub draft: bool,
    pub prerelease: bool,
}

/// Whether a release may be offered over `current`: strictly
/// newer (never a downgrade or the same version), never a draft,
/// and a prerelease only to a copy that is itself a prerelease.
pub fn update_offered(release: &Release, current: &str) -> bool {
    if release.draft || !is_newer(&release.version, current) {
        return false;
    }
    // The flag and the tag suffix must both pass: a release
    // tagged -beta whose prerelease flag was left off is still
    // a prerelease, and stable copies are never offered it.
    let suffix_pre = parse_version(&release.version).is_some_and(|(_, pre)| pre);
    if release.prerelease || suffix_pre {
        let current_is_pre = parse_version(current).is_some_and(|(_, pre)| pre);
        if !current_is_pre {
            return false;
        }
    }
    true
}

/// SHA-256 for AetherVault.exe named in the release notes, as a
/// fallback when the API gives the asset no digest. Only an
/// exe-named line counts — `<hex>  AetherVault.exe` (checksum
/// file form) or `AetherVault.exe SHA-256: <hex>` — because a
/// bare `SHA-256: <hex>` line may name the .7z or another file,
/// and installing against the wrong file's checksum is worse
/// than not installing. Two different values mean no value.
pub fn notes_checksum(notes: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in notes.lines() {
        let line = line.trim().trim_matches('`');
        let candidate = if let Some(rest) = line
            .strip_prefix("AetherVault.exe SHA-256:")
            .or_else(|| line.strip_prefix("AetherVault.exe SHA256:"))
        {
            rest.trim().trim_matches('`')
        } else if let Some((hex, name)) = line.split_once(char::is_whitespace) {
            // Exact name, exact case: the asset is exact too.
            if name.trim().trim_start_matches('*') == "AetherVault.exe" {
                hex
            } else {
                continue;
            }
        } else {
            continue;
        };
        if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            let candidate = candidate.to_ascii_lowercase();
            match &found {
                None => found = Some(candidate),
                Some(prev) if *prev != candidate => return None,
                _ => {}
            }
        }
    }
    found
}

/// Where View release goes when the API gave no usable page URL.
pub const RELEASES_PAGE: &str = "https://github.com/iK4w4/AetherVault/releases";

/// Parse "v1.2.3" / "1.2" / "1.2.3-beta" into comparable parts.
/// A pre-release suffix sorts before the plain release.
pub fn parse_version(s: &str) -> Option<(Vec<u64>, bool)> {
    let (parts, pre) = parse_version_full(s)?;
    Some((parts, pre.is_some()))
}

/// Core parts plus the prerelease identifiers, semver-style:
/// "2.2.0-beta.2" -> ([2, 2, 0], Some(["beta", "2"])). Build
/// metadata after '+' is ignored, as semver requires.
fn parse_version_full(s: &str) -> Option<(Vec<u64>, Option<Vec<String>>)> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let s = s.split('+').next().unwrap_or(s);
    let (core, pre) = match s.split_once('-') {
        Some((c, suffix)) => {
            if suffix.is_empty()
                || !suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            (
                c,
                Some(suffix.split('.').map(str::to_string).collect::<Vec<_>>()),
            )
        }
        None => (s, None),
    };
    if pre
        .as_ref()
        .is_some_and(|ids| ids.iter().any(|id| id.is_empty()))
    {
        return None;
    }
    let mut parts = Vec::new();
    for p in core.split('.') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(p.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        return None;
    }
    Some((parts, pre))
}

pub fn version_cmp(a: &str, b: &str) -> Option<Ordering> {
    let (mut pa, prea) = parse_version_full(a)?;
    let (mut pb, preb) = parse_version_full(b)?;
    let n = pa.len().max(pb.len());
    pa.resize(n, 0);
    pb.resize(n, 0);
    Some(match pa.cmp(&pb) {
        Ordering::Equal => match (prea, preb) {
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(a_ids), Some(b_ids)) => cmp_prerelease(&a_ids, &b_ids),
            (None, None) => Ordering::Equal,
        },
        other => other,
    })
}

/// Semver prerelease order: numeric identifiers compare as
/// numbers and sort before text ones; a shorter list that is a
/// prefix of the longer sorts first. So alpha < alpha.1 <
/// alpha.beta < beta < beta.2 < beta.11 < rc.1.
fn cmp_prerelease(a: &[String], b: &[String]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(xn), Ok(yn)) => xn.cmp(&yn),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    version_cmp(candidate, current) == Some(Ordering::Greater)
}

/// Pick the installable asset: the exact AetherVault.exe only. Any
/// other exe in a release is not this app and is never installed.
/// A .7z-only release cannot self-install standalone (no archiver is
/// bundled or called), so it is reported honestly instead of faked.
pub fn pick_asset(assets: &[ReleaseAsset]) -> Option<ReleaseAsset> {
    // Exact name, exact case, matching the pinned download
    // address: a differently-cased asset is not the asset the
    // address names, so it is never installed.
    assets.iter().find(|a| a.name == "AetherVault.exe").cloned()
}

/// Hosts an update URL may ever name: GitHub's API, release download
/// and asset CDN hosts. Anything else is rejected before any request,
/// so crafted release data cannot point the installer elsewhere.
/// The host segment must match exactly, so userinfo
/// (`github.com@evil.example`), a port, or a look-alike subdomain
/// never pass.
pub fn update_url_allowed(url: &str) -> bool {
    url_host(url).is_some_and(|host| {
        matches!(
            host,
            "api.github.com"
                | "github.com"
                | "objects.githubusercontent.com"
                | "release-assets.githubusercontent.com"
        )
    })
}

/// Hosts a redirect may land on. The API host is not one: a
/// redirect away from the API or the release download only ever
/// goes to github.com or GitHub's asset CDNs.
const REDIRECT_HOSTS: [&str; 3] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

fn url_host(url: &str) -> Option<&str> {
    if url.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\') {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(host)
}

/// The one address the installable asset may come from: this
/// repository's release download for exactly this tag. A release
/// whose asset points at another repository, another tag, or
/// carries a query string is not installed from, whatever the
/// API data claims.
pub fn asset_download_url_allowed(url: &str, tag: &str) -> bool {
    !tag.is_empty()
        && url
            == format!(
                "https://github.com/iK4w4/AetherVault/releases/download/{tag}/AetherVault.exe"
            )
}

/// Resolve one redirect `Location` against the URL that produced
/// it, or None when it must not be followed: only https, only
/// the redirect host allowlist, never userinfo or a port (the
/// host segment must match exactly). Absolute-path and
/// scheme-relative locations are resolved; anything else is
/// refused rather than guessed.
pub fn resolve_redirect(current: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty()
        || location
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let resolved = if let Some(path) = location.strip_prefix("//") {
        format!("https://{path}")
    } else if location.starts_with('/') {
        format!("https://{}{location}", url_host(current)?)
    } else {
        location.to_string()
    };
    let host = url_host(&resolved)?;
    REDIRECT_HOSTS.contains(&host).then_some(resolved)
}

pub fn parse_release_json(text: &str) -> Result<Release, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "release data unreadable".to_string())?;
    // Draft/prerelease are recorded, not errors: update_offered
    // decides, so a manual check can still answer "up to date"
    // instead of failing on a release that was never for it.
    let draft = v.get("draft").and_then(|d| d.as_bool()) == Some(true);
    let prerelease = v.get("prerelease").and_then(|d| d.as_bool()) == Some(true);
    let tag = v
        .get("tag_name")
        .and_then(|t| t.as_str())
        .ok_or("release has no version tag")?;
    if parse_version(tag).is_none() {
        return Err(format!("release tag '{tag}' is not a version"));
    }
    let notes = v
        .get("body")
        .and_then(|b| b.as_str())
        .unwrap_or("")
        .trim()
        .chars()
        .take(12000)
        .collect::<String>();
    let mut assets = Vec::new();
    if let Some(list) = v.get("assets").and_then(|a| a.as_array()) {
        for a in list {
            let (Some(name), Some(url)) = (
                a.get("name").and_then(|n| n.as_str()),
                a.get("browser_download_url").and_then(|u| u.as_str()),
            ) else {
                continue;
            };
            // The exe asset is only ever taken from this
            // repository's download address for this exact tag.
            if name == "AetherVault.exe" && !asset_download_url_allowed(url, tag) {
                continue;
            }
            if !update_url_allowed(url) {
                continue;
            }
            let sha256 = a
                .get("digest")
                .and_then(|d| d.as_str())
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(|d| d.to_ascii_lowercase())
                .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()));
            assets.push(ReleaseAsset {
                name: name.to_string(),
                url: url.to_string(),
                size: a.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                sha256,
            });
        }
    }
    let mut asset = pick_asset(&assets);
    if let Some(asset) = &mut asset {
        // Digest first; the notes checksum only fills a missing
        // digest, and a disagreement between the two aborts:
        // installing on a coin flip between checksums is worse
        // than not installing.
        match (&asset.sha256, notes_checksum(&notes)) {
            (None, Some(from_notes)) => asset.sha256 = Some(from_notes),
            (Some(digest), Some(from_notes)) if *digest != from_notes => {
                return Err(
                    "the release checksum in the notes does not match the download digest; not installed"
                        .into(),
                );
            }
            _ => {}
        }
    }
    // Only this tag's own release page (original casing) or the
    // releases index; anything else falls back to the index.
    let tag_page = format!("https://github.com/iK4w4/AetherVault/releases/tag/{tag}");
    let html_url = v
        .get("html_url")
        .and_then(|u| u.as_str())
        .filter(|u| *u == tag_page || *u == RELEASES_PAGE)
        .unwrap_or(RELEASES_PAGE)
        .to_string();
    Ok(Release {
        version: tag
            .strip_prefix('v')
            .or_else(|| tag.strip_prefix('V'))
            .unwrap_or(tag)
            .to_string(),
        tag: tag.to_string(),
        notes,
        html_url,
        asset,
        draft,
        prerelease,
    })
}

// --- Release notes: markdown subset -> styled blocks ---
// Release notes are markdown. Dumping them raw put "##" and "**" on
// screen; parsing the small subset GitHub notes actually use
// (headings, bullets, bold, code, links) lets the dialog render
// them as styled text. Anything unrecognised degrades to plain text,
// never to visible markup.

#[derive(Clone, Debug, PartialEq)]
pub struct NoteSpan {
    pub text: String,
    pub bold: bool,
    pub code: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum NoteBlock {
    /// "# ..." / "## ..." line, e.g. "What's different since 0.2.0".
    Heading(String),
    /// "### ..." line, e.g. Added / Changed / Fixed.
    Section(String),
    Bullet(Vec<NoteSpan>),
    Para(Vec<NoteSpan>),
}

/// Inline markup: **bold**, `code`, [text](url) -> text, *italic*
/// and _italic_ -> plain. Unclosed markers stay literal text.
pub fn parse_note_spans(text: &str) -> Vec<NoteSpan> {
    let mut spans: Vec<NoteSpan> = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut consumed = false;
        if let Some(after) = rest.strip_prefix("**") {
            if let Some(end) = after.find("**").filter(|&e| e > 0) {
                if !plain.is_empty() {
                    spans.push(NoteSpan {
                        text: std::mem::take(&mut plain),
                        bold: false,
                        code: false,
                    });
                }
                spans.push(NoteSpan {
                    text: after[..end].to_string(),
                    bold: true,
                    code: false,
                });
                rest = &after[end + 2..];
                consumed = true;
            }
        } else if let Some(after) = rest.strip_prefix('`') {
            if let Some(end) = after.find('`').filter(|&e| e > 0) {
                if !plain.is_empty() {
                    spans.push(NoteSpan {
                        text: std::mem::take(&mut plain),
                        bold: false,
                        code: false,
                    });
                }
                spans.push(NoteSpan {
                    text: after[..end].to_string(),
                    bold: false,
                    code: true,
                });
                rest = &after[end + 1..];
                consumed = true;
            }
        } else if rest.starts_with('[') {
            if let Some(close) = rest.find("](") {
                if let Some(end) = rest[close + 2..].find(')') {
                    plain.push_str(&rest[1..close]);
                    rest = &rest[close + 2 + end + 1..];
                    consumed = true;
                }
            }
        } else if rest.starts_with('*') || rest.starts_with('_') {
            let mark = rest.chars().next().unwrap();
            let after = &rest[mark.len_utf8()..];
            if !after.starts_with(mark) {
                if let Some(end) = after.find(mark).filter(|&e| e > 0) {
                    let inner = &after[..end];
                    if !inner.contains(char::is_whitespace) {
                        plain.push_str(inner);
                        rest = &after[end + mark.len_utf8()..];
                        consumed = true;
                    }
                }
            }
        }
        if !consumed {
            let ch = rest.chars().next().unwrap();
            plain.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    if !plain.is_empty() {
        spans.push(NoteSpan {
            text: plain,
            bold: false,
            code: false,
        });
    }
    spans
}

/// Whole notes -> blocks. Wrapped continuation lines join the bullet
/// or paragraph above them; blank lines, rules and HTML comments are
/// dropped. Heading text is plain (markup stripped).
pub fn parse_notes(notes: &str) -> Vec<NoteBlock> {
    let mut blocks: Vec<NoteBlock> = Vec::new();
    for raw in notes.lines() {
        let line = raw.trim();
        if line.is_empty() || line == "---" || line == "***" || line.starts_with("<!--") {
            continue;
        }
        let plain_of = |t: &str| {
            parse_note_spans(t)
                .into_iter()
                .map(|s| s.text)
                .collect::<String>()
                .trim()
                .to_string()
        };
        if let Some(t) = line.strip_prefix("### ") {
            blocks.push(NoteBlock::Section(plain_of(t)));
        } else if let Some(t) = line.strip_prefix("## ").or_else(|| line.strip_prefix("# ")) {
            blocks.push(NoteBlock::Heading(plain_of(t)));
        } else if let Some(t) = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .or_else(|| line.strip_prefix("+ "))
        {
            blocks.push(NoteBlock::Bullet(parse_note_spans(t.trim())));
        } else if let Some(last) = blocks.last_mut() {
            // Continuation of the block above (wrapped bullet/para).
            let extra = parse_note_spans(line);
            match last {
                NoteBlock::Bullet(spans) | NoteBlock::Para(spans) => {
                    spans.push(NoteSpan {
                        text: " ".into(),
                        bold: false,
                        code: false,
                    });
                    spans.extend(extra);
                }
                _ => blocks.push(NoteBlock::Para(extra)),
            }
        } else {
            blocks.push(NoteBlock::Para(parse_note_spans(line)));
        }
    }
    blocks
}

// --- Notification policy ---
// Ask once per version with a banner; after Later, that version only
// keeps the quiet Settings entry. A newer version banners again. With
// update checks off there is no nag at all, unless the user just
// asked by hand (manual check), which always answers.

pub fn update_banner_visible(
    release_version: Option<&str>,
    dismissed_version: &str,
    checks_enabled: bool,
    found_manually: bool,
) -> bool {
    let Some(version) = release_version else {
        return false;
    };
    if version == dismissed_version {
        return false;
    }
    checks_enabled || found_manually
}

/// Download/install phases the UI reports, in order. Progress is
/// real bytes read over the asset size from the release data.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UpdateProgress {
    Downloading {
        done: u64,
        total: u64,
    },
    Verifying,
    /// Verified and staged; the swap has not started, so cancel
    /// is still honoured here.
    Installing,
    /// The rename swap itself. No cancel is offered from here:
    /// interrupting between the two renames is how installs
    /// break, and it takes a moment.
    Swapping,
}

/// SHA-256 hex, via the sha2 crate the vault engine already uses.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(data))
}

/// Plausible size window for AetherVault.exe. Checked against
/// the size GitHub publishes before anything is downloaded, and
/// again on the downloaded bytes, so an absurd asset is refused
/// up front instead of after a long download.
pub const MIN_EXE_BYTES: u64 = 100_000;
pub const MAX_EXE_BYTES: u64 = 64 * 1024 * 1024;

pub fn asset_size_plausible(size: u64) -> bool {
    (MIN_EXE_BYTES..=MAX_EXE_BYTES).contains(&size)
}

/// MZ header, a PE signature at the header's own offset, and a
/// COFF header naming an x86-64 executable image (not a DLL, not
/// another architecture this machine could not run anyway).
pub fn is_pe_exe(bytes: &[u8]) -> bool {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return false;
    }
    let off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
    if bytes.get(off..off + 4) != Some(b"PE\0\0".as_slice()) {
        return false;
    }
    // COFF header follows the signature: machine at +4,
    // characteristics at +22.
    let Some(coff) = bytes.get(off + 4..off + 24) else {
        return false;
    };
    let machine = u16::from_le_bytes([coff[0], coff[1]]);
    let characteristics = u16::from_le_bytes([coff[18], coff[19]]);
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
    const IMAGE_FILE_DLL: u16 = 0x2000;
    machine == IMAGE_FILE_MACHINE_AMD64
        && characteristics & IMAGE_FILE_EXECUTABLE_IMAGE != 0
        && characteristics & IMAGE_FILE_DLL == 0
}

pub fn verify_download(bytes: &[u8], asset: &ReleaseAsset) -> Result<(), String> {
    // No digest, no install: size and MZ magic alone never prove the
    // download is the release asset.
    let Some(want) = &asset.sha256 else {
        return Err(
            "this release has no SHA-256 checksum, so the download cannot be checked; nothing was installed"
                .into(),
        );
    };
    if asset.size == 0 || bytes.len() as u64 != asset.size {
        return Err(format!(
            "the download did not finish ({} of {} bytes); nothing was installed",
            bytes.len(),
            asset.size
        ));
    }
    if !asset_size_plausible(bytes.len() as u64) {
        return Err(
            "the download is not a plausible AetherVault.exe; nothing was installed".into(),
        );
    }
    if !is_pe_exe(bytes) {
        return Err("the download is not a Windows program; nothing was installed".into());
    }
    if sha256_hex(bytes) != *want {
        return Err("the download does not match its SHA-256 checksum, so it was thrown away; nothing was installed".into());
    }
    Ok(())
}

/// Read a small marker/pointer file with a hard cap and BOM
/// tolerance: an unbounded read of a planted huge file, or a BOM
/// from a text editor, must not break or hang the update flow.
pub fn read_small_text(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > cap {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    Some(text.trim_start_matches('\u{feff}').to_string())
}

/// Write a marker file atomically and without following a
/// pre-planted symlink: the text goes to a unique temp file
/// beside the marker (created exclusively, synced), then one
/// rename replaces the marker. A crash mid-write leaves the
/// old journal or the new one, never a half-written journal
/// the next launch would misread. A link at the marker path
/// is removed first, never written through.
fn random_suffix() -> String {
    crate::crypto::random_bytes::<8>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn write_marker(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            std::fs::remove_file(path)
                .map_err(|_| "the update marker could not be written".to_string())?;
        } else if !meta.is_file() {
            return Err("the update marker could not be written".into());
        }
    }
    // Random temp name, retried on collision: the old
    // pid+counter name was predictable, so a stranded temp
    // from a crashed run (pid reused) or a planted file made
    // every journal write fail with create_new.
    let mut tmp = PathBuf::new();
    let mut written = Err("the update marker could not be written".to_string());
    for _ in 0..8 {
        let mut tmp_name = path.as_os_str().to_os_string();
        tmp_name.push(format!(".tmp-{}-{}", std::process::id(), random_suffix()));
        tmp = PathBuf::from(tmp_name);
        written = (|| -> Result<(), String> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|_| "the update marker could not be written".to_string())?;
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|_| "the update marker could not be written".to_string())
        })();
        if written.is_ok() {
            break;
        }
        let _ = std::fs::remove_file(&tmp);
    }
    written?;
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("the update marker could not be written".into());
    }
    Ok(())
}

pub fn old_exe_path(exe: &Path) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(".old");
    PathBuf::from(s)
}

/// Size + SHA-256 of an exe-sized file, for the swap journal
/// and copy verification. None when unreadable or larger than
/// any plausible AetherVault.exe (never read a planted huge
/// file whole just to fingerprint it).
fn exe_fingerprint(path: &Path) -> Option<(u64, String)> {
    let size = std::fs::metadata(path).ok()?.len();
    if size > MAX_EXE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() as u64 != size {
        return None;
    }
    Some((size, sha256_hex(&bytes)))
}

/// Just the file name, for messages: full paths and raw OS
/// errors never reach the update dialog.
fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "AetherVault.exe".into())
}

/// Replace `exe` with `new_exe`: running exe -> .old, new -> exe.
/// On any failure the original is restored. Caller restarts afterwards;
/// the .old file is cleaned on next launch (it is the running image
/// until then, so it cannot be deleted now).
pub fn replace_exe(exe: &Path, new_exe: &Path) -> Result<(), String> {
    let old = old_exe_path(exe);
    let marker = old_marker_path(exe);
    let marker_ours =
        read_small_text(&marker, 1024).is_some_and(|text| text.trim() == "aethervault update");
    // An unmarked .old file is not ours to delete: it may be the
    // user's own copy. Stop before touching anything and name it.
    if old.exists() && !marker_ours {
        return Err(format!(
            "a file named {} already exists next to the app and was not left by an update; move or delete it, then try again. Your current version was not changed",
            file_name_of(&old)
        ));
    }
    if old.exists() {
        std::fs::remove_file(&old).map_err(|_| {
            "the previous version kept for rollback could not be removed; close anything using it, then try again".to_string()
        })?;
    }
    // Marker first, so a crash after the rename still proves the
    // .old file is ours; a marker failure aborts before the exe
    // moves, never after.
    write_marker(&marker, "aethervault update")?;
    if std::fs::rename(exe, &old).is_err() {
        if !marker_ours {
            let _ = std::fs::remove_file(&marker);
        }
        return Err(
            "the current version could not be moved aside, so the update was not installed".into(),
        );
    }
    // Rename is atomic; the copy fallback is not, so a copied
    // exe only counts as installed when its size and hash match
    // the staged file exactly. A partial copy (disk full, crash
    // mid-copy) takes the restore path below instead of being
    // left as a broken exe the journal would call installed.
    let placed = std::fs::rename(new_exe, exe).or_else(|_| {
        std::fs::copy(new_exe, exe)?;
        match (exe_fingerprint(new_exe), exe_fingerprint(exe)) {
            (Some(staged), Some(copied)) if staged == copied => {
                let _ = std::fs::remove_file(new_exe);
                Ok(())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "copied exe does not match the staged exe",
            )),
        }
    });
    match placed {
        Ok(()) => Ok(()),
        Err(_) => {
            // Restore, and say plainly if the restore itself failed
            // instead of claiming the original is back.
            let _ = std::fs::remove_file(exe);
            match std::fs::rename(&old, exe) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&marker);
                    Err("the new version could not be put in place, so your current version was restored".into())
                }
                Err(_) => Err(format!(
                    "the new version could not be put in place and your current version could not be restored automatically; it is kept next to the app as {} — rename it back to {}",
                    file_name_of(&old),
                    file_name_of(exe)
                )),
            }
        }
    }
}
fn old_marker_path(exe: &Path) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(".old.marker");
    PathBuf::from(s)
}

/// Delete the previous exe left by an update, only when the update
/// itself left its marker: a user file that happens to share the
/// .old name is never deleted.
pub fn cleanup_old_exe() {
    if let Ok(exe) = std::env::current_exe() {
        cleanup_old_exe_at(&exe);
    }
}

fn cleanup_old_exe_at(exe: &Path) {
    let marker = old_marker_path(exe);
    let ours =
        read_small_text(&marker, 1024).is_some_and(|text| text.trim() == "aethervault update");
    if !ours {
        return;
    }
    let old = old_exe_path(exe);
    // The marker goes only when the old exe is actually gone:
    // removing it after a failed delete orphaned the .old file
    // forever, with no proof left that it was ours.
    if !old.exists() || std::fs::remove_file(&old).is_ok() {
        let _ = std::fs::remove_file(marker);
    }
}

// --- Update relaunch: pending marker + rollback ---
// Sequence: old copy downloads, verifies, writes this marker
// (the swap journal — before any rename, so a crash mid-swap is
// recognisable), swaps exe (old -> .old, new -> exe), spawns
// the new exe with UPDATED_ARG, then closes cleanly. The new
// copy waits for the single-instance claim and starts; only a
// successful unlock under the pending version confirms the
// update and deletes .old — an old copy still running (or
// reopened) must never confirm a version it is not.
// Reaching the UI marks the journal "started-running" and a
// clean exit marks it "started": opening the new copy locked
// and closing it cleanly never rolls back, but a launch that
// dies without a clean exit (crash before the UI, or on
// unlock) still counts as a failed start. After
// MAX_UPDATE_ATTEMPTS failed starts, the next launch rolls
// back to .old, spawns it, and leaves a plain notice for it
// to show. The journal also records the size and hash of the
// new and previous exes, so a partial copy-fallback swap is
// recognised and the marked .old restored instead of leaving
// a broken exe in place. A watcher copy covers the parent
// dying mid-swap; a power cut kills the watcher too, and then
// the marked .old beside the missing or partial exe is the
// recovery path (launching it restores it).

pub const MAX_UPDATE_ATTEMPTS: u32 = 3;

fn pending_marker_path(exe: &Path) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(".update-pending");
    PathBuf::from(s)
}

/// Marker content: our prefix, target version, failed-start
/// attempts, an optional state line, and the size + SHA-256
/// of the new and previous exes when known. "started-running"
/// means a launch reached the UI and has not exited cleanly
/// yet; "started" means it reached the UI and exited cleanly
/// (opened locked and closed is never rolled back);
/// "confirmed" means it unlocked the vault. A launch found
/// still "started-running" at the next start died without a
/// clean exit and counts as a failed start, so a version that
/// reaches the UI but crashes on unlock still rolls back
/// instead of wedging. Anything else at that path is not ours.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PendingState {
    Fresh,
    Started,
    StartedRunning,
    Confirmed,
}

#[derive(Clone, Debug, PartialEq)]
struct Pending {
    version: String,
    attempts: u32,
    state: PendingState,
    /// Fingerprint of the exe being installed, when recorded.
    new_exe: Option<(u64, String)>,
    /// Fingerprint of the exe it replaces, when recorded: an
    /// exe matching this is the intact pre-swap copy, never a
    /// partial swap product.
    prev_exe: Option<(u64, String)>,
}

pub fn write_pending_marker(
    exe: &Path,
    version: &str,
    new_exe: Option<(u64, String)>,
    prev_exe: Option<(u64, String)>,
) -> Result<(), String> {
    write_pending(
        exe,
        &Pending {
            version: version.to_string(),
            attempts: 0,
            state: PendingState::Fresh,
            new_exe,
            prev_exe,
        },
    )
}

fn write_pending(exe: &Path, pending: &Pending) -> Result<(), String> {
    let mut text = format!(
        "aethervault update pending\n{}\n{}\n",
        pending.version, pending.attempts
    );
    match pending.state {
        PendingState::Fresh => {}
        PendingState::Started => text.push_str("started\n"),
        PendingState::StartedRunning => text.push_str("started-running\n"),
        PendingState::Confirmed => text.push_str("confirmed\n"),
    }
    if let Some((size, hash)) = &pending.new_exe {
        text.push_str(&format!("new:{size}:{hash}\n"));
    }
    if let Some((size, hash)) = &pending.prev_exe {
        text.push_str(&format!("prev:{size}:{hash}\n"));
    }
    write_marker(&pending_marker_path(exe), &text)
}

fn parse_fingerprint_line(line: &str) -> Option<(u64, String)> {
    let (size, hash) = line.split_once(':')?;
    let size = size.parse::<u64>().ok()?;
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| (size, hash.to_ascii_lowercase()))
}

fn read_pending_marker(exe: &Path) -> Option<Pending> {
    let text = read_small_text(&pending_marker_path(exe), 1024)?;
    let mut lines = text.lines();
    if lines.next()?.trim() != "aethervault update pending" {
        return None;
    }
    let version = lines.next()?.trim().to_string();
    // Saturating: a planted huge count clamps instead of
    // overflowing the bump arithmetic.
    let attempts = lines
        .next()?
        .trim()
        .parse::<u64>()
        .ok()?
        .min(u64::from(u32::MAX)) as u32;
    let mut pending = Pending {
        version,
        attempts,
        state: PendingState::Fresh,
        new_exe: None,
        prev_exe: None,
    };
    for line in lines {
        let line = line.trim();
        match line {
            "confirmed" => pending.state = PendingState::Confirmed,
            "started" => pending.state = PendingState::Started,
            "started-running" => pending.state = PendingState::StartedRunning,
            _ => {
                if let Some(rest) = line.strip_prefix("new:") {
                    pending.new_exe = parse_fingerprint_line(rest);
                } else if let Some(rest) = line.strip_prefix("prev:") {
                    pending.prev_exe = parse_fingerprint_line(rest);
                }
            }
        }
    }
    Some(pending)
}

/// Whether this copy is the version the journal is waiting on.
/// Only that copy may mark, clean-exit, or confirm the journal:
/// an old copy still running after the swap (or reopened) must
/// never confirm the new version or delete its rollback copy.
fn pending_is_running(pending: &Pending, running_version: &str) -> bool {
    version_cmp(&pending.version, running_version) == Some(Ordering::Equal)
}

/// This launch reached the UI under the new version. The
/// journal stays "started-running" until a clean exit, so a
/// crash from here (for example on unlock) still counts as a
/// failed start. The previous exe stays until an unlock
/// confirms.
pub fn mark_update_started() {
    if let Ok(exe) = std::env::current_exe() {
        mark_update_started_at(&exe, CURRENT_VERSION);
    }
}

fn mark_update_started_at(exe: &Path, running_version: &str) {
    if let Some(mut pending) = read_pending_marker(exe) {
        if pending_is_running(&pending, running_version)
            && matches!(pending.state, PendingState::Fresh | PendingState::Started)
        {
            pending.state = PendingState::StartedRunning;
            let _ = write_pending(exe, &pending);
        }
    }
}

/// This launch is exiting cleanly after reaching the UI:
/// opening the new copy locked and closing it is a choice,
/// never a failed start, so the journal returns to "started"
/// with its failed-start count unchanged.
pub fn mark_update_clean_exit() {
    if let Ok(exe) = std::env::current_exe() {
        mark_update_clean_exit_at(&exe, CURRENT_VERSION);
    }
}

fn mark_update_clean_exit_at(exe: &Path, running_version: &str) {
    if let Some(mut pending) = read_pending_marker(exe) {
        if pending_is_running(&pending, running_version)
            && pending.state == PendingState::StartedRunning
        {
            pending.state = PendingState::Started;
            let _ = write_pending(exe, &pending);
        }
    }
}

/// One plain notice for the next launch that can show it (a
/// rollback or an interrupted-swap recovery happened before any
/// window existed). Read once, then cleared.
fn notice_path(exe: &Path) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(".update-notice");
    PathBuf::from(s)
}

fn write_update_notice(exe: &Path, code: &str) {
    let _ = write_marker(
        &notice_path(exe),
        &format!("aethervault update notice\n{code}\n"),
    );
}

pub fn take_update_notice() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    take_update_notice_at(&exe)
}

fn take_update_notice_at(exe: &Path) -> Option<String> {
    let path = notice_path(exe);
    let text = read_small_text(&path, 1024)?;
    let mut lines = text.lines();
    if lines.next()?.trim() != "aethervault update notice" {
        return None;
    }
    let code = lines.next()?.trim();
    let message = match code {
        "rolled-back" => {
            "The update did not start, so your previous version was restored. Your vault was not changed."
        }
        "swap-recovered" => {
            "The update was interrupted, so your previous version was restored. Your vault was not changed."
        }
        _ => return None,
    };
    let _ = std::fs::remove_file(&path);
    Some(message.to_string())
}

fn marked_old_exe(exe: &Path) -> bool {
    old_exe_path(exe).exists()
        && read_small_text(&old_marker_path(exe), 1024)
            .is_some_and(|text| text.trim() == "aethervault update")
}

/// Whether the swap was interrupted and the marked .old must
/// be restored: the exe is missing (crash between the two
/// renames), or it is a partial copy-fallback product. A
/// partial exe matches neither the journal's new fingerprint
/// nor its previous one, while the marked .old still matches
/// the previous fingerprint — an intact pre-swap exe matches
/// the previous fingerprint and is never touched, and an
/// intact new exe matches the new one. A journal without
/// fingerprints (written before they were recorded) can only
/// prove the severe cases: an exe that is not a plausible
/// Windows program at all. Only a marked .old is ever
/// restored — an unmarked file is the user's own copy.
fn interrupted_swap_recovery_needed(exe: &Path) -> bool {
    if !marked_old_exe(exe) {
        return false;
    }
    if !exe.exists() {
        return true;
    }
    let Some(pending) = read_pending_marker(exe) else {
        return false;
    };
    if pending.state == PendingState::Confirmed {
        // Already unlocked under the new version; the journal
        // is only stuck undeleted. Whatever the exe is now, it
        // is not an interrupted swap product.
        return false;
    }
    let Ok(size) = std::fs::metadata(exe).map(|m| m.len()) else {
        return false;
    };
    // Never read a planted huge file whole to validate it; an
    // oversized exe matches no recorded fingerprint anyway.
    let (fingerprint, plausible_pe) = if size > MAX_EXE_BYTES {
        ((size, String::new()), false)
    } else {
        let Ok(bytes) = std::fs::read(exe) else {
            return false;
        };
        (
            (bytes.len() as u64, sha256_hex(&bytes)),
            asset_size_plausible(bytes.len() as u64) && is_pe_exe(&bytes),
        )
    };
    if pending.new_exe.as_ref() == Some(&fingerprint)
        || pending.prev_exe.as_ref() == Some(&fingerprint)
    {
        return false;
    }
    if let Some(prev) = &pending.prev_exe {
        if exe_fingerprint(&old_exe_path(exe)).as_ref() == Some(prev) {
            // The .old is provably the previous exe and the exe
            // is neither version: a partial or corrupted swap
            // product, whatever its header claims.
            return true;
        }
    }
    !plausible_pe
}

/// Restore the marked .old after an interrupted swap (missing
/// or partial exe). Returns true when the exe was restored
/// (caller spawns it and exits).
pub fn recover_interrupted_swap(exe: &Path) -> bool {
    if !interrupted_swap_recovery_needed(exe) {
        return false;
    }
    let old = old_exe_path(exe);
    if !exe.exists() {
        if std::fs::rename(&old, exe).is_err() {
            return false;
        }
        let _ = std::fs::remove_file(old_marker_path(exe));
        let _ = std::fs::remove_file(pending_marker_path(exe));
        write_update_notice(exe, "swap-recovered");
        return true;
    }
    // Partial exe: keep it aside as .failed, like a rollback.
    rollback_to_old_with_notice(exe, "swap-recovered")
}

/// Called once per launch before the UI starts. Returns true when
/// this launch rolled back to the previous exe (caller spawns the
/// restored exe with UPDATED_ARG and exits without opening a window).
/// Only failed starts count: a launch that never reached the UI,
/// or one found still "started-running" (it died without a clean
/// exit, for example crashing on unlock). Opening the new copy
/// locked and closing it cleanly returns the journal to
/// "started" and never counts, however often it happens.
pub fn update_launch_attempt(exe: &Path) -> bool {
    update_launch_attempt_at(exe, CURRENT_VERSION)
}

fn update_launch_attempt_at(exe: &Path, running_version: &str) -> bool {
    // A running exe was intact enough to launch. If it is not
    // the pending build — another version entirely, or the
    // same version with bytes matching neither journal
    // fingerprint — the user installed by hand over a pending
    // journal. That install wins: clear the journal instead
    // of letting interrupted-swap recovery (which cannot tell
    // a manual exe from a partial copy) roll back over it.
    // Direct recover_interrupted_swap callers (swap watcher,
    // set-aside copy) keep the strict behaviour.
    if exe.exists() {
        if let Some(pending) = read_pending_marker(exe) {
            if pending.state != PendingState::Confirmed {
                let manual = if !pending_is_running(&pending, running_version) {
                    true
                } else if let Some(new) = &pending.new_exe {
                    match exe_fingerprint(exe) {
                        Some(fp) => &fp != new && pending.prev_exe.as_ref() != Some(&fp),
                        None => false,
                    }
                } else {
                    false
                };
                if manual {
                    let _ = std::fs::remove_file(pending_marker_path(exe));
                    return false;
                }
            }
        }
    }
    if recover_interrupted_swap(exe) {
        return true;
    }
    let Some(mut pending) = read_pending_marker(exe) else {
        return false;
    };
    if pending.state == PendingState::Confirmed {
        // A previous launch unlocked the vault but could not
        // delete the marker: the update works, never roll back.
        let _ = std::fs::remove_file(pending_marker_path(exe));
        return false;
    }
    if !pending_is_running(&pending, running_version) {
        // The exe at this path is not the pending version: the
        // swap never landed here (interrupted install) or was
        // reverted by hand. This copy can never confirm that
        // journal, so clear it instead of counting this copy's
        // launches against another version, rolling back over
        // an intact exe, or blocking a retry forever. The .old
        // copy itself is left alone.
        let _ = std::fs::remove_file(pending_marker_path(exe));
        return false;
    }
    match pending.state {
        PendingState::Started => {
            // Demonstrably starts and exited cleanly last time.
            // Mark this launch in progress; a clean exit marks
            // it "started" again, a death leaves it
            // "started-running" for the next launch to count.
            pending.state = PendingState::StartedRunning;
            let _ = write_pending(exe, &pending);
            false
        }
        PendingState::Fresh | PendingState::StartedRunning => {
            // Fresh: this launch is counted now, before the UI.
            // StartedRunning: the previous launch died without a
            // clean exit. Either way it is a failed start unless
            // this launch reaches the UI and exits cleanly.
            pending.attempts = pending.attempts.saturating_add(1);
            if pending.attempts > MAX_UPDATE_ATTEMPTS && !marked_old_exe(exe) {
                // Nothing left to roll back to: clear the stale
                // marker instead of bumping it forever.
                let _ = std::fs::remove_file(pending_marker_path(exe));
                return false;
            }
            if pending.attempts <= MAX_UPDATE_ATTEMPTS {
                let _ = write_pending(exe, &pending);
                return false;
            }
            rollback_to_old(exe)
        }
        PendingState::Confirmed => false,
    }
}

/// Restore .old as the exe. The failed new exe is kept beside it as
/// .failed (never deleted blind), the marker is cleared.
pub fn rollback_to_old(exe: &Path) -> bool {
    rollback_to_old_with_notice(exe, "rolled-back")
}

fn rollback_to_old_with_notice(exe: &Path, notice_code: &str) -> bool {
    let old = old_exe_path(exe);
    // Ownership first: an unmarked .old is the user's own file and
    // is never moved over the exe, whatever a pending marker says.
    let ours = read_small_text(&old_marker_path(exe), 1024)
        .is_some_and(|text| text.trim() == "aethervault update");
    if !ours || !old.exists() {
        return false;
    }
    // Keep the failed exe beside the restored one, under the first
    // free .failed name: an existing .failed file is never deleted
    // blind, it may be the user's own copy.
    let failed = {
        let mut candidate = exe.as_os_str().to_os_string();
        candidate.push(".failed");
        let mut path = PathBuf::from(candidate);
        let mut n = 2u32;
        while path.exists() && n < 1000 {
            let mut candidate = exe.as_os_str().to_os_string();
            candidate.push(format!(".failed{n}"));
            path = PathBuf::from(candidate);
            n += 1;
        }
        // Exhaustion must not select an existing .failed999:
        // rename would replace it, breaking the never-delete
        // promise above. Rollback refuses instead.
        if path.exists() {
            return false;
        }
        path
    };
    if std::fs::rename(exe, &failed).is_err() {
        return false;
    }
    if std::fs::rename(&old, exe).is_err() {
        // Put the new exe back rather than leave no exe at all.
        let _ = std::fs::rename(&failed, exe);
        return false;
    }
    let _ = std::fs::remove_file(pending_marker_path(exe));
    let _ = std::fs::remove_file(old_marker_path(exe));
    write_update_notice(exe, notice_code);
    true
}

/// The vault unlocked under the new version: the update works
/// where it matters, so the pending marker and the previous exe
/// kept for rollback can go. Called on unlock, never on first
/// frame. Only the pending version itself may confirm: an old
/// copy still running after the swap unlocking its vault proves
/// nothing about the new version, and must not delete the
/// journal or the rollback copy.
pub fn confirm_update_started() {
    if let Ok(exe) = std::env::current_exe() {
        confirm_update_started_at(&exe, CURRENT_VERSION);
    }
}

fn confirm_update_started_at(exe: &Path, running_version: &str) {
    match read_pending_marker(exe) {
        Some(mut pending) if pending_is_running(&pending, running_version) => {
            if std::fs::remove_file(pending_marker_path(exe)).is_err() {
                // Marker stuck (locked file): record confirmation
                // inside it, so later launches never roll back a
                // working update just because the marker could
                // not be deleted.
                pending.state = PendingState::Confirmed;
                let _ = write_pending(exe, &pending);
            }
            cleanup_old_exe_at(exe);
        }
        Some(_) => {
            // Another version's journal: leave it and the
            // rollback copy exactly as they are.
        }
        None => {
            // No journal: a marked .old is a leftover from an
            // already-confirmed update whose cleanup failed;
            // retry deleting it.
            cleanup_old_exe_at(exe);
        }
    }
}

/// Spawn the freshly installed exe. UPDATED_ARG tells it to wait for
/// this copy to close and free the single-instance mutex.
pub fn relaunch_updated(exe: &Path) -> Result<(), String> {
    std::process::Command::new(exe)
        .arg(UPDATED_ARG)
        .spawn()
        .map(|_| ())
        .map_err(|_| "the updated app could not be reopened".to_string())
}

/// Why an install must wait, in plain words, or None when the
/// vault is in a safe state. `unsaved` covers an open editor,
/// a settings form, or any other dialog holding work that
/// locking would wipe; a held recovery key blocks even locked,
/// because quitting would destroy its only copy.
pub fn install_block_reason(
    locked: bool,
    unsaved: bool,
    recovery_key_held: bool,
) -> Option<&'static str> {
    if recovery_key_held {
        return Some("Save your new recovery key first — it is the only copy, and updating now would lose it.");
    }
    if !locked && unsaved {
        return Some(
            "Finish or close what you are editing first, then update. Nothing was changed.",
        );
    }
    None
}

/// Refuse a downgrade, the same version, a draft, or a
/// prerelease this copy may not take — checked again at install
/// time, not only when the release was first offered.
pub fn install_guard(release: &Release, current: &str) -> Result<(), String> {
    if update_offered(release, current) {
        Ok(())
    } else {
        Err(format!(
            "version {} is not newer than this copy ({current}); nothing was installed",
            release.version
        ))
    }
}

/// An update is already swapped in and not yet confirmed by an
/// unlock.
pub fn pending_unconfirmed(exe: &Path) -> Option<String> {
    read_pending_marker(exe)
        .and_then(|pending| (pending.state != PendingState::Confirmed).then_some(pending.version))
}

/// The pending version blocking an install of `release_version`,
/// if any. A pending update that has not started yet blocks
/// every install: overwriting it would destroy the previous
/// exe kept for rollback before the new version has run. But a
/// pending version that demonstrably starts (reached the UI)
/// yet never unlocks must not wedge the app forever: installing
/// a strictly newer fixed version over it is allowed, and the
/// started copy becomes the rollback copy for that install.
/// Only the pending copy itself may do this — an old copy
/// installing over a pending journal would still destroy the
/// rollback copy of a version that has not confirmed.
fn pending_blocks_install(exe: &Path, release_version: &str) -> Option<String> {
    let pending = read_pending_marker(exe)?;
    if pending.state == PendingState::Confirmed {
        return None;
    }
    let started = matches!(
        pending.state,
        PendingState::Started | PendingState::StartedRunning
    );
    if started
        && pending_is_running(&pending, CURRENT_VERSION)
        && is_newer(release_version, &pending.version)
    {
        return None;
    }
    Some(pending.version)
}

/// Everything that can be known before the vault locks or a
/// byte downloads: installable asset, checksum present, size
/// plausible, address pinned to this tag, no unconfirmed update
/// pending, no unmarked .old in the way. Returns the plain
/// reason install must wait. The writable probe is separate
/// (`preflight_install`) because it touches the folder.
pub fn install_preflight_reason(release: &Release, exe: &Path) -> Option<String> {
    // A WinGet/Program Files copy never replaces its own exe:
    // the package manager owns it. The check itself, the notes,
    // and View release all stay available.
    if let Some(reason) = crate::install::self_update_block_reason(exe) {
        return Some(reason);
    }
    if let Err(e) = install_guard(release, CURRENT_VERSION) {
        return Some(e);
    }
    let Some(asset) = &release.asset else {
        return Some(
            "This release has no AetherVault.exe to install here. Use View release to download it by hand."
                .into(),
        );
    };
    if asset.name != "AetherVault.exe" || !asset_download_url_allowed(&asset.url, &release.tag) {
        return Some(
            "This release's download address is not the AetherVault release address, so it will not be downloaded."
                .into(),
        );
    }
    if !asset_size_plausible(asset.size) {
        return Some(
            "This release's download size is not plausible for AetherVault.exe, so it will not be downloaded."
                .into(),
        );
    }
    if asset.sha256.is_none() {
        return Some(
            "This release has no SHA-256 checksum for AetherVault.exe, so the download cannot be checked and will not be installed. Use View release to download it by hand."
                .into(),
        );
    }
    if let Some(pending) = pending_blocks_install(exe, &release.version) {
        return Some(format!(
            "Version {pending} is already installed and waiting to be confirmed. Close and open AetherVault and unlock your vault first."
        ));
    }
    let old = old_exe_path(exe);
    if old.exists()
        && !read_small_text(&old_marker_path(exe), 1024)
            .is_some_and(|text| text.trim() == "aethervault update")
    {
        return Some(format!(
            "A file named {} already exists next to the app and was not left by an update. Move or delete it, then try again.",
            file_name_of(&old)
        ));
    }
    None
}

/// Full preflight at the Install click, before locking: the
/// static checks above plus a real writable probe of the app
/// folder (the staging folder is created and removed again).
pub fn preflight_install(release: &Release) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|_| "this program's own file could not be found".to_string())?;
    if let Some(reason) = install_preflight_reason(release, &exe) {
        return Err(reason);
    }
    let dir = staging_dir(&exe)?;
    let prepared = prepare_staging_dir(&dir);
    let _ = std::fs::remove_dir(&dir);
    prepared
}

/// Overall deadline for one update request, redirects included:
/// a stalled connection gives up instead of hanging forever.
pub const CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);
pub const DOWNLOAD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

#[cfg(any(windows, test))]
fn past_deadline(start: std::time::Instant, limit: std::time::Duration) -> bool {
    start.elapsed() >= limit
}

/// When the last check finished (epoch ms), for Settings.
/// 0 = never checked this run.
static LAST_CHECKED_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

pub fn last_checked_ms() -> i64 {
    LAST_CHECKED_MS.load(std::sync::atomic::Ordering::SeqCst)
}

fn note_checked() {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    LAST_CHECKED_MS.store(ms, std::sync::atomic::Ordering::SeqCst);
}

pub fn check_latest() -> Result<Release, String> {
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let result = https_get(
        RELEASES_API,
        2 * 1024 * 1024,
        0,
        CHECK_DEADLINE,
        "update check",
        &cancel,
        &mut |_, _| true,
    )
    .and_then(|body| {
        let text = String::from_utf8(body).map_err(|_| "release data is not text".to_string())?;
        parse_release_json(&text)
    });
    note_checked();
    result
}

fn staging_dir(exe: &Path) -> Result<PathBuf, String> {
    Ok(exe
        .parent()
        .ok_or("this program has no folder to update in")?
        .join("AetherVault-update"))
}

/// Make the staging folder and prove the app folder is writable
/// with a probe file, sweeping staged exes a crashed earlier
/// attempt left behind. A planted link at the folder path is
/// removed, never written through.
fn prepare_staging_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            std::fs::remove_file(dir).map_err(|_| {
                "the update folder next to the app could not be cleared; move it away, then try again".to_string()
            })?;
        } else if !meta.is_dir() {
            return Err(
                "a file named AetherVault-update sits where the update folder belongs; move it away, then try again. Your current version was not changed"
                    .into(),
            );
        }
    }
    std::fs::create_dir_all(dir).map_err(|_| {
        "the folder AetherVault is in cannot be written to. Move AetherVault.exe and vault.dat to a folder you can write to, then try again. Your current version was not changed".to_string()
    })?;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("AetherVault-new-") && name.ends_with(".exe") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let mut written = Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "probe",
    ));
    for _ in 0..8 {
        let probe = dir.join(format!(
            ".write-probe-{}-{}",
            std::process::id(),
            random_suffix()
        ));
        written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .and_then(|f| f.sync_all());
        let _ = std::fs::remove_file(&probe);
        if written.is_ok() {
            break;
        }
    }
    written.map_err(|_| {
        "the folder AetherVault is in cannot be written to. Move AetherVault.exe and vault.dat to a folder you can write to, then try again. Your current version was not changed".to_string()
    })
}

/// Download + verify + install, reporting real phases: bytes
/// downloaded over the asset size, then verifying, then
/// installing. Every exit cleans the staging folder and any
/// staged exe: a cancelled or failed attempt leaves nothing
/// behind next to the app.
pub fn download_and_install_progress(
    release: &Release,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &mut dyn FnMut(UpdateProgress) -> bool,
) -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|_| "this program's own file could not be found".to_string())?;
    // All preflight again at install time (asset, checksum,
    // size, pinned address, pending update, unmarked .old):
    // release data held since the check is not trusted blind.
    if let Some(reason) = install_preflight_reason(release, &exe) {
        return Err(reason);
    }
    let asset = release.asset.as_ref().expect("preflight checked");
    let dir = staging_dir(&exe)?;
    if let Err(e) = prepare_staging_dir(&dir) {
        let _ = std::fs::remove_dir(&dir);
        return Err(e);
    }
    let result = download_and_install_staged(release, asset, &exe, &dir, cancel, progress);
    // Cleanup on every exit. After a successful swap the staged
    // path no longer exists (it became the exe), so removing it
    // is a no-op; the folder goes only when empty, so a file the
    // user put there is never deleted.
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("AetherVault-new-") && name.ends_with(".exe") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let _ = std::fs::remove_dir(&dir);
    result.map(|()| exe)
}

fn download_and_install_staged(
    release: &Release,
    asset: &ReleaseAsset,
    exe: &Path,
    dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &mut dyn FnMut(UpdateProgress) -> bool,
) -> Result<(), String> {
    let total = asset.size;
    if cancel.load(std::sync::atomic::Ordering::SeqCst)
        || !progress(UpdateProgress::Downloading { done: 0, total })
    {
        return Err("cancelled".into());
    }
    let bytes = https_get(
        &asset.url,
        MAX_EXE_BYTES as usize,
        total,
        DOWNLOAD_DEADLINE,
        "download",
        cancel,
        &mut |done, total| progress(UpdateProgress::Downloading { done, total }),
    )?;
    // Cancel is honoured while verifying too: checked before the
    // checksum and again after it, so a cancel pressed during
    // the check still stops the install.
    if cancel.load(std::sync::atomic::Ordering::SeqCst) || !progress(UpdateProgress::Verifying) {
        return Err("cancelled".into());
    }
    verify_download(&bytes, asset)?;
    if cancel.load(std::sync::atomic::Ordering::SeqCst) || !progress(UpdateProgress::Verifying) {
        return Err("cancelled".into());
    }
    // Unique staging name, created exclusively: a pre-planted file or
    // junction at a predictable path is never written through.
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let staged = dir.join(format!(
        "AetherVault-new-{}-{}.exe",
        std::process::id(),
        STAGE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed)
    ));
    let write_staged = (|| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(|_| "the update could not be written next to the app".to_string())?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| "the update could not be written next to the app".to_string())
    })();
    if let Err(e) = write_staged {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    // Re-verify the staged file from disk, not just the bytes in
    // memory, so what gets installed is what was checked.
    let staged_bytes = match std::fs::read(&staged) {
        Ok(b) => b,
        Err(_) => {
            let _ = std::fs::remove_file(&staged);
            return Err("the downloaded update could not be read back".into());
        }
    };
    if let Err(e) = verify_download(&staged_bytes, asset) {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    if cancel.load(std::sync::atomic::Ordering::SeqCst) {
        let _ = std::fs::remove_file(&staged);
        return Err("cancelled".into());
    }
    let expected_staged = (staged_bytes.len() as u64, sha256_hex(&staged_bytes));
    let result = install_staged(exe, &staged, &release.version, &expected_staged, progress);
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

/// The last step: pending marker (swap journal) first, then the
/// rename swap. Cancel is honoured in Installing, before the
/// journal is written; once Swapping is reported the swap runs
/// to completion and no cancel is offered. A failed swap removes
/// the journal again — the old version is back in place and must
/// not be rolled back over itself.
fn install_staged(
    exe: &Path,
    staged: &Path,
    version: &str,
    expected_staged: &(u64, String),
    progress: &mut dyn FnMut(UpdateProgress) -> bool,
) -> Result<(), String> {
    if !progress(UpdateProgress::Installing) {
        return Err("cancelled".into());
    }
    // Re-verify inside the install step: the caller's path
    // check does not cover a staged-file replacement between
    // verification and swap. The journal must record the
    // VERIFIED fingerprint, never a replacement's.
    let staged_fingerprint = exe_fingerprint(staged);
    if staged_fingerprint.as_ref() != Some(expected_staged) {
        return Err(
            "the downloaded update changed before it could be installed; nothing was installed"
                .into(),
        );
    }
    // Record what the exe must look like after the swap and
    // what it looks like now, so recovery can tell a partial
    // copy-fallback exe from the intact previous or new exe.
    write_pending_marker(exe, version, staged_fingerprint, exe_fingerprint(exe)).map_err(|_| {
        "the update could not be prepared next to the app, so it was not installed".to_string()
    })?;
    // A short-lived watcher copy of this exe: if this process
    // dies between the two renames (power cut, crash), the
    // watcher restores the marked .old and reopens it, so the
    // shortcut never points at a missing exe. Best effort: if
    // it cannot start, the .old recovery on manual launch and
    // the pending journal still apply.
    spawn_swap_watcher(exe);
    let _ = progress(UpdateProgress::Swapping);
    if let Err(e) = replace_exe(exe, staged) {
        let _ = std::fs::remove_file(pending_marker_path(exe));
        return Err(e);
    }
    Ok(())
}

/// Argument for the swap watcher copy: `--aethervault-update-watch
/// <parent-pid> <exe-path>`. It never opens a window, never takes
/// the single-instance claim, and exits within minutes.
pub const WATCH_ARG: &str = "--aethervault-update-watch";

fn spawn_swap_watcher(exe: &Path) {
    let _ = std::process::Command::new(exe)
        .arg(WATCH_ARG)
        .arg(std::process::id().to_string())
        .arg(exe)
        .spawn();
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum WatchAction {
    Wait,
    /// Swap landed (or never started) and the parent is gone.
    Done,
    /// Parent died with the exe missing or partial: restore
    /// the marked .old.
    Recover,
    /// Bounded lifetime over; give up quietly.
    GiveUp,
}

/// `exe_ok` means an intact exe is in place (the previous or
/// the new one, validated against the journal) — a partial
/// copy-fallback exe is not ok just because the path exists.
fn watch_action(exe_ok: bool, parent_alive: bool, waited_secs: u64) -> WatchAction {
    if waited_secs > 300 {
        return WatchAction::GiveUp;
    }
    if parent_alive {
        return WatchAction::Wait;
    }
    if exe_ok {
        WatchAction::Done
    } else {
        WatchAction::Recover
    }
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: plain handle open/query/close; a failed open means
    // the process is gone (or not ours to query, treated as gone
    // only after the recovery grace in run_swap_watcher).
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != 0 && code == 259 // STILL_ACTIVE
    }
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> bool {
    false
}

/// The watcher body, run before any UI or instance claim. It
/// only ever acts when the parent is dead AND the exe is
/// missing or partial against the journal AND the .old copy
/// carries our marker (`recover_interrupted_swap` checks all
/// of it), after a grace period so a slow rename or copy is
/// never raced. While the parent lives the exe is not
/// validated at all: mid-copy it is partial by definition.
pub fn run_swap_watcher(parent_pid: u32, exe: &Path) {
    let start = std::time::Instant::now();
    let mut recover_since: Option<std::time::Instant> = None;
    loop {
        let waited = start.elapsed().as_secs();
        let parent_alive = process_alive(parent_pid);
        let exe_ok = parent_alive || !interrupted_swap_recovery_needed(exe);
        match watch_action(exe_ok, parent_alive, waited) {
            WatchAction::Wait => recover_since = None,
            WatchAction::Done | WatchAction::GiveUp => return,
            WatchAction::Recover => {
                let since = *recover_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() >= std::time::Duration::from_secs(3) {
                    if recover_interrupted_swap(exe) {
                        let _ = relaunch_updated(exe);
                    }
                    return;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// One HTTPS GET with redirects followed by hand: WinHTTP's own
/// redirect following is switched off, and every `Location` is
/// re-validated against the host allowlist before it is
/// requested, at most five hops. The whole request, redirects
/// included, has an overall deadline; the progress callback
/// returning false cancels between chunks (the receive timeout
/// bounds how long a stalled chunk can delay that).
#[cfg(windows)]
fn https_get(
    url: &str,
    max_bytes: usize,
    expected_total: u64,
    deadline: std::time::Duration,
    what: &str,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<Vec<u8>, String> {
    if !update_url_allowed(url) {
        return Err("that update address is not allowed".into());
    }
    let start = std::time::Instant::now();
    let mut current = url.to_string();
    for _hop in 0..=5 {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        if past_deadline(start, deadline) {
            return Err(format!(
                "the {what} took too long and was stopped; nothing was installed"
            ));
        }
        match https_get_once(
            &current,
            max_bytes,
            expected_total,
            start,
            deadline,
            what,
            cancel,
            progress,
        )? {
            FetchOutcome::Body(bytes) => return Ok(bytes),
            FetchOutcome::Redirect(location) => {
                current = resolve_redirect(&current, &location)
                    .ok_or("GitHub sent the update request somewhere it is not allowed to go")?;
            }
        }
    }
    Err(format!(
        "GitHub redirected the {what} too many times; nothing was installed"
    ))
}

#[cfg(windows)]
enum FetchOutcome {
    Body(Vec<u8>),
    Redirect(String),
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn https_get_once(
    url: &str,
    max_bytes: usize,
    expected_total: u64,
    start: std::time::Instant,
    deadline: std::time::Duration,
    what: &str,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<FetchOutcome, String> {
    // Cancel is checked immediately after every blocking call
    // returns, so a cancel pressed while connecting or waiting
    // for headers is honoured at the first moment it can be,
    // not only between download chunks.
    let cancelled = || cancel.load(std::sync::atomic::Ordering::SeqCst);
    use windows_sys::Win32::Networking::WinHttp::*;
    let rest = url
        .strip_prefix("https://")
        .ok_or("only https update addresses are allowed")?;
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/".to_string()),
    };
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
    // Buffers outlive every call below; WinHTTP reads them only
    // during the call, but keeping them named makes that obvious.
    let agent = wide(&format!("AetherVault/{CURRENT_VERSION}"));
    let host_w = wide(&host);
    let path_w = wide(&path);
    let verb_w = wide("GET");
    let headers_w =
        wide("Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n");
    // SAFETY: every pointer is a NUL-terminated UTF-16 buffer or
    // a handle this block opened and closes on every path.
    unsafe {
        let session = WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("the update check could not start".into());
        }
        // Slow links: a generous but bounded receive timeout, so
        // a stalled chunk surfaces cancel/deadline within half a
        // minute instead of hanging.
        WinHttpSetTimeouts(session, 10000, 10000, 15000, 30000);
        let connect = WinHttpConnect(session, host_w.as_ptr(), 443, 0);
        if connect.is_null() {
            WinHttpCloseHandle(session);
            return Err("could not connect to GitHub (offline?)".into());
        }
        let request = WinHttpOpenRequest(
            connect,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if request.is_null() {
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("the update check could not start".into());
        }
        // Never let WinHTTP follow a redirect itself: each hop
        // is re-validated by resolve_redirect before requesting.
        // If the policy cannot be set, do not send at all.
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        let policy_set = WinHttpSetOption(
            request,
            WINHTTP_OPTION_REDIRECT_POLICY,
            &policy as *const u32 as *const std::ffi::c_void,
            4,
        );
        if policy_set == 0 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("the update check could not start".into());
        }
        let sent = WinHttpSendRequest(
            request,
            headers_w.as_ptr(),
            u32::MAX, // -1: headers are NUL-terminated, measure them
            std::ptr::null(),
            0,
            0,
            0,
        );
        let result = (|| -> Result<FetchOutcome, String> {
            if cancelled() {
                return Err("cancelled".into());
            }
            if sent == 0 {
                return Err(format!(
                    "could not reach GitHub for the {what} (offline?); nothing was installed"
                ));
            }
            if WinHttpReceiveResponse(request, std::ptr::null_mut()) == 0 {
                if cancelled() {
                    return Err("cancelled".into());
                }
                return Err(format!(
                    "no answer from GitHub during the {what} (offline?); nothing was installed"
                ));
            }
            if cancelled() {
                return Err("cancelled".into());
            }
            let mut status: u32 = 0;
            let mut len = 4u32;
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                &mut status as *mut u32 as *mut std::ffi::c_void,
                &mut len,
                std::ptr::null_mut(),
            );
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                // Size first, then read the Location value.
                let mut need: u32 = 0;
                WinHttpQueryHeaders(
                    request,
                    WINHTTP_QUERY_LOCATION,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    &mut need,
                    std::ptr::null_mut(),
                );
                if need == 0 || need > 8192 {
                    return Err("GitHub sent an unreadable redirect".into());
                }
                let mut buf = vec![0u16; (need as usize).div_ceil(2)];
                let mut got = need;
                if WinHttpQueryHeaders(
                    request,
                    WINHTTP_QUERY_LOCATION,
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut std::ffi::c_void,
                    &mut got,
                    std::ptr::null_mut(),
                ) == 0
                {
                    return Err("GitHub sent an unreadable redirect".into());
                }
                let units = (got as usize / 2).min(buf.len());
                let location = String::from_utf16_lossy(&buf[..units])
                    .trim_end_matches('\0')
                    .to_string();
                return Ok(FetchOutcome::Redirect(location));
            }
            if status == 404 {
                return Err(if what == "download" {
                    "the download was not found on GitHub (HTTP 404); nothing was installed".into()
                } else {
                    "no GitHub release found yet (HTTP 404)".into()
                });
            }
            if status == 403 || status == 429 {
                return Err(format!(
                    "GitHub is rate-limiting the {what} (HTTP {status}); try again later. Nothing was installed"
                ));
            }
            if !(200..300).contains(&status) {
                return Err(format!(
                    "GitHub answered HTTP {status} during the {what}; try again later. Nothing was installed"
                ));
            }
            let mut out = Vec::new();
            let mut buf = [0u8; 16384];
            loop {
                if past_deadline(start, deadline) {
                    return Err(format!(
                        "the {what} took too long and was stopped; nothing was installed"
                    ));
                }
                let mut read: u32 = 0;
                if WinHttpReadData(
                    request,
                    buf.as_mut_ptr() as *mut std::ffi::c_void,
                    buf.len() as u32,
                    &mut read,
                ) == 0
                {
                    return Err("the download was interrupted; nothing was installed".into());
                }
                if read == 0 {
                    break;
                }
                // Abort on overshoot before buffering it: more
                // bytes than the release promised (or than the
                // cap allows) means this is not the asset.
                let limit = if expected_total > 0 {
                    (expected_total as usize).min(max_bytes)
                } else {
                    max_bytes
                };
                if out.len() + read as usize > limit {
                    return Err(format!(
                        "the {what} sent more data than expected and was stopped; nothing was installed"
                    ));
                }
                out.extend_from_slice(&buf[..read as usize]);
                if past_deadline(start, deadline) {
                    return Err(format!(
                        "the {what} took too long and was stopped; nothing was installed"
                    ));
                }
                if cancelled() || !progress(out.len() as u64, expected_total) {
                    return Err("cancelled".into());
                }
            }
            Ok(FetchOutcome::Body(out))
        })();
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        result
    }
}

#[cfg(not(windows))]
fn https_get(
    _url: &str,
    _max_bytes: usize,
    _expected_total: u64,
    _deadline: std::time::Duration,
    _what: &str,
    _cancel: &std::sync::atomic::AtomicBool,
    _progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<Vec<u8>, String> {
    Err("updates install on Windows only; download the new version by hand".into())
}

/// Plain size for the dialog and progress: one decimal MB.
pub fn format_mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

/// Where the update flow stands, as the UI reports it.
#[derive(Clone, Debug, PartialEq)]
pub enum UpdateStatus {
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    /// Install was clicked: latest is being rechecked and
    /// preflight run before the vault locks or anything downloads.
    Rechecking {
        release: Release,
    },
    Downloading {
        release: Release,
        done: u64,
        total: u64,
    },
    Verifying {
        release: Release,
    },
    Installing {
        release: Release,
    },
    /// The rename swap itself: no cancel offered.
    Swapping {
        release: Release,
    },
    /// Installed, but this copy could not reopen the new one.
    /// Never reported as up to date: the running copy is still
    /// the old version until the user closes and opens the app.
    RestartNeeded(String),
    Failed(String),
}

impl UpdateStatus {
    pub fn busy(&self) -> bool {
        matches!(
            self,
            UpdateStatus::Checking
                | UpdateStatus::Rechecking { .. }
                | UpdateStatus::Downloading { .. }
                | UpdateStatus::Verifying { .. }
                | UpdateStatus::Installing { .. }
                | UpdateStatus::Swapping { .. }
        )
    }
    pub fn release(&self) -> Option<&Release> {
        match self {
            UpdateStatus::Available(r)
            | UpdateStatus::Rechecking { release: r }
            | UpdateStatus::Downloading { release: r, .. }
            | UpdateStatus::Verifying { release: r }
            | UpdateStatus::Installing { release: r }
            | UpdateStatus::Swapping { release: r } => Some(r),
            _ => None,
        }
    }
    /// One plain short line for Settings and the dialog footer.
    pub fn label(&self) -> String {
        match self {
            UpdateStatus::Idle => "Not checked yet".into(),
            UpdateStatus::Checking => "Checking for updates…".into(),
            UpdateStatus::UpToDate => "Up to date".into(),
            UpdateStatus::Available(r) => format!("Version {} is available", r.version),
            UpdateStatus::Rechecking { .. } => "Checking again before installing…".into(),
            UpdateStatus::Downloading { done, total, .. } => {
                if *total > 0 {
                    format!(
                        "Downloading… {} of {} ({}%)",
                        format_mb(*done),
                        format_mb(*total),
                        (done.saturating_mul(100) / total).min(100)
                    )
                } else {
                    "Downloading…".into()
                }
            }
            UpdateStatus::Verifying { .. } => "Verifying download…".into(),
            UpdateStatus::Installing { .. } | UpdateStatus::Swapping { .. } => "Installing…".into(),
            UpdateStatus::RestartNeeded(v) => {
                format!("Version {v} is installed. Close and open AetherVault to use it.")
            }
            UpdateStatus::Failed(e) => e.clone(),
        }
    }
}

/// Release notes as plain lines: headings and
/// bullets kept, markup stripped (see parse_notes).
pub fn notes_plain(notes: &str) -> String {
    let mut out = String::new();
    for block in parse_notes(notes) {
        match block {
            NoteBlock::Heading(t) | NoteBlock::Section(t) => {
                out.push_str(&t);
                out.push('\n');
            }
            NoteBlock::Bullet(spans) => {
                out.push_str("• ");
                for span in spans {
                    out.push_str(&span.text);
                }
                out.push('\n');
            }
            NoteBlock::Para(spans) => {
                for span in spans {
                    out.push_str(&span.text);
                }
                out.push('\n');
            }
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe_fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 200_000];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
        bytes[128..132].copy_from_slice(b"PE\0\0");
        // COFF: machine x86-64, executable image characteristic.
        bytes[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[150..152].copy_from_slice(&0x0002u16.to_le_bytes());
        bytes
    }

    #[test]
    fn version_compare() {
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("v1.0.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0-beta", "0.1.0"));
        assert!(is_newer("0.1.0", "0.1.0-beta"));
        assert!(!is_newer("junk", "0.1.0"));
        assert!(is_newer("2.2.0-beta", "2.2.0-alpha"));
        assert!(is_newer("2.2.0-beta.11", "2.2.0-beta.2"));
        assert!(is_newer("2.2.0-rc.1", "2.2.0-beta.11"));
        assert!(!is_newer("2.2.0-alpha", "2.2.0-alpha.1"));
        assert!(!is_newer("2.2.0+build", "2.2.0"));
    }

    #[test]
    fn asset_pick_prefers_exact_exe() {
        let mk = |name: &str| ReleaseAsset {
            name: name.into(),
            url: "https://example.invalid/x".into(),
            size: 1,
            sha256: None,
        };
        let assets = vec![mk("AetherVault.7z"), mk("other.exe"), mk("AetherVault.exe")];
        assert_eq!(pick_asset(&assets).unwrap().name, "AetherVault.exe");
        assert!(pick_asset(&[mk("AetherVault.7z")]).is_none());
        assert!(pick_asset(&[mk("other.exe")]).is_none());
        // Exact case only, matching the pinned download address.
        assert!(pick_asset(&[mk("aethervault.exe")]).is_none());
        assert!(pick_asset(&[mk("AETHERVAULT.EXE")]).is_none());
    }

    #[test]
    fn release_json_parses_digest() {
        let text = r#"{"tag_name":"v0.2.0","body":"notes","assets":[
          {"name":"AetherVault.exe","browser_download_url":"https://github.com/iK4w4/AetherVault/releases/download/v0.2.0/AetherVault.exe","size":3,"digest":"sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#;
        let r = parse_release_json(text).unwrap();
        assert_eq!(r.version, "0.2.0");
        assert_eq!(
            r.asset.unwrap().sha256.as_deref(),
            Some(&"a".repeat(64)[..])
        );
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn download_needs_digest_and_github_host() {
        let bytes = &pe_fixture();
        let no_digest = ReleaseAsset {
            name: "AetherVault.exe".into(),
            url: "https://github.com/x".into(),
            size: bytes.len() as u64,
            sha256: None,
        };
        assert!(verify_download(bytes, &no_digest).is_err());
        let with_digest = ReleaseAsset {
            sha256: Some(sha256_hex(bytes)),
            ..no_digest.clone()
        };
        assert!(verify_download(bytes, &with_digest).is_ok());
        assert!(update_url_allowed("https://github.com/iK4w4/AetherVault/x"));
        assert!(update_url_allowed(
            "https://release-assets.githubusercontent.com/x"
        ));
        assert!(!update_url_allowed("https://example.invalid/x"));
        assert!(!update_url_allowed("https://github.com@example.invalid/x"));
        assert!(!update_url_allowed("http://github.com/x"));
    }

    #[test]
    fn notes_render_without_raw_markdown() {
        let notes = "## What's different since 0.2.0\n\n### Added\n\n- **152 settings** — each with a reason,\n  wrapped onto a second line.\n- See [Releases](https://github.com/x) and `code` and *plain*.\n\n### Fixed\n\n- **GPU counted** — in game.\n";
        let blocks = parse_notes(notes);
        assert_eq!(
            blocks[0],
            NoteBlock::Heading("What's different since 0.2.0".into())
        );
        assert_eq!(blocks[1], NoteBlock::Section("Added".into()));
        let NoteBlock::Bullet(spans) = &blocks[2] else {
            panic!("bullet")
        };
        assert_eq!(spans[0].text, "152 settings");
        assert!(spans[0].bold);
        let joined: String = spans.iter().map(|s| s.text.as_str()).collect();
        assert!(joined.contains("wrapped onto a second line"), "{joined}");
        assert!(!joined.contains("**"));
        let NoteBlock::Bullet(spans) = &blocks[3] else {
            panic!("bullet")
        };
        let joined: String = spans.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(joined, "See Releases and code and plain.");
        assert!(spans.iter().any(|s| s.code && s.text == "code"));
        assert_eq!(blocks[4], NoteBlock::Section("Fixed".into()));
        // No block anywhere carries visible markup.
        for block in &blocks {
            let text = format!("{block:?}");
            assert!(!text.contains("##") && !text.contains("**"), "{text}");
        }
    }

    #[test]
    fn banner_asks_once_per_version() {
        // New version, checks on: banner.
        assert!(update_banner_visible(Some("0.3.1"), "", true, false));
        // Dismissed that version: no banner (Settings still shows it).
        assert!(!update_banner_visible(Some("0.3.1"), "0.3.1", true, false));
        // Newer than dismissed: banner again.
        assert!(update_banner_visible(Some("0.3.2"), "0.3.1", true, false));
        // Checks off: no nag; manual find still answers.
        assert!(!update_banner_visible(Some("0.3.1"), "", false, false));
        assert!(update_banner_visible(Some("0.3.1"), "", false, true));
        assert!(!update_banner_visible(None, "", true, true));
    }

    #[test]
    fn pending_update_rolls_back_after_failed_starts() {
        let dir = std::env::temp_dir().join(format!("aethervault-pend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let old_bytes = pe_fixture();
        let mut new_bytes = pe_fixture();
        new_bytes[1000] ^= 0xff;
        std::fs::write(&exe, &new_bytes).unwrap();
        std::fs::write(old_exe_path(&exe), &old_bytes).unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        // The pending version is this copy: its launches count.
        write_pending_marker(&exe, CURRENT_VERSION, None, None).unwrap();
        // Launches that die before the UI: first MAX attempts pass.
        for _ in 0..MAX_UPDATE_ATTEMPTS {
            assert!(!update_launch_attempt(&exe));
        }
        // Next launch rolls back: old exe restored, new kept aside.
        assert!(update_launch_attempt(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), old_bytes);
        assert_eq!(
            std::fs::read(dir.join("AetherVault.exe.failed")).unwrap(),
            new_bytes
        );
        assert!(!pending_marker_path(&exe).exists());
        // The rollback left a plain notice for the restored copy.
        let notice = take_update_notice_at(&exe).unwrap();
        assert!(notice.contains("previous version was restored"), "{notice}");
        assert!(take_update_notice_at(&exe).is_none());
        // No marker: ordinary launch, nothing touched.
        assert!(!update_launch_attempt(&exe));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_and_rollback() {
        let dir = std::env::temp_dir().join(format!("aethervault-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let new = dir.join("new.exe");
        std::fs::write(&exe, b"MZ-old").unwrap();
        std::fs::write(&new, b"MZ-new").unwrap();
        replace_exe(&exe, &new).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-new");
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"MZ-old");
        // Missing staged file: original must come back.
        assert!(replace_exe(&exe, &dir.join("missing.exe")).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_without_exe_asset_still_parses() {
        // Up to date (or newer) with no exe attached: the check
        // answers with the version instead of failing outright.
        let text = r#"{"tag_name":"v0.3.1","body":"notes","assets":[]}"#;
        let r = parse_release_json(text).unwrap();
        assert_eq!(r.version, "0.3.1");
        assert!(r.asset.is_none());
        assert!(!is_newer(&r.version, "0.3.1"));
    }

    #[test]
    fn unmarked_old_and_failed_files_are_never_deleted() {
        let dir = std::env::temp_dir().join(format!("aethervault-unmarked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let new = dir.join("new.exe");
        std::fs::write(&exe, b"MZ-old").unwrap();
        std::fs::write(&new, b"MZ-new").unwrap();
        std::fs::write(old_exe_path(&exe), b"user copy").unwrap();
        // Unmarked .old blocks the install and survives untouched.
        assert!(replace_exe(&exe, &new).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-old");
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"user copy");
        // Unmarked .old is never rolled back over the exe either.
        assert!(!rollback_to_old(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-old");
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"user copy");
        // Marked .old rolls back, keeping an existing .failed.
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        std::fs::write(dir.join("AetherVault.exe.failed"), b"user failed").unwrap();
        assert!(rollback_to_old(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), b"user copy");
        assert_eq!(
            std::fs::read(dir.join("AetherVault.exe.failed")).unwrap(),
            b"user failed"
        );
        assert_eq!(
            std::fs::read(dir.join("AetherVault.exe.failed2")).unwrap(),
            b"MZ-old"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirmed_marker_never_rolls_back_and_bom_is_tolerated() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-confirmed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        std::fs::write(&exe, b"MZ-new").unwrap();
        std::fs::write(old_exe_path(&exe), b"MZ-old").unwrap();
        // BOM + attempts past the limit, but confirmed: no rollback.
        std::fs::write(
            pending_marker_path(&exe),
            "\u{feff}aethervault update pending\n0.3.1\n9\nconfirmed\n",
        )
        .unwrap();
        assert!(!update_launch_attempt(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-new");
        // Cleanup keeps the marker when the old exe cannot go:
        // a directory at the .old path cannot be removed as a file.
        std::fs::remove_file(old_exe_path(&exe)).unwrap();
        std::fs::create_dir(old_exe_path(&exe)).unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        cleanup_old_exe_at(&exe);
        assert!(old_marker_path(&exe).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn release(version: &str, draft: bool, prerelease: bool) -> Release {
        Release {
            version: version.into(),
            tag: format!("v{version}"),
            notes: String::new(),
            html_url: RELEASES_PAGE.into(),
            asset: None,
            draft,
            prerelease,
        }
    }

    #[test]
    fn offered_only_when_strictly_newer_and_not_draft_or_prerelease() {
        assert!(update_offered(&release("2.2.0", false, false), "2.1.0"));
        // Same version and downgrade are never offered.
        assert!(!update_offered(&release("2.1.0", false, false), "2.1.0"));
        assert!(!update_offered(&release("2.0.9", false, false), "2.1.0"));
        assert!(!update_offered(&release("9.9.9", true, false), "2.1.0"));
        // Prerelease only to a prerelease copy.
        assert!(!update_offered(
            &release("2.2.0-beta", false, true),
            "2.1.0"
        ));
        assert!(update_offered(
            &release("2.2.0-beta", false, true),
            "2.2.0-alpha"
        ));
        assert!(update_offered(
            &release("2.2.0", false, false),
            "2.2.0-beta"
        ));
        // Suffix alone gates it, even with the flag left off.
        assert!(!update_offered(
            &release("2.2.0-beta", false, false),
            "2.1.0"
        ));
        assert!(!update_offered(
            &release("2.2.0-rc.1", false, false),
            "2.1.0"
        ));
        assert!(update_offered(
            &release("2.2.0-beta", false, false),
            "2.2.0-alpha"
        ));
        // The install guard repeats the check.
        assert!(install_guard(&release("2.2.0", false, false), "2.1.0").is_ok());
        assert!(install_guard(&release("2.1.0", false, false), "2.1.0").is_err());
        assert!(install_guard(&release("1.0.0", false, false), "2.1.0").is_err());
    }

    #[test]
    fn malformed_release_json_is_a_plain_error() {
        for bad in [
            "",
            "not json",
            "[]",
            "{}",
            "{\"tag_name\":42}",
            "{\"tag_name\":\"latest\"}",
        ] {
            assert!(parse_release_json(bad).is_err(), "{bad:?}");
        }
        // Draft/prerelease parse but are never offered.
        let r = parse_release_json(
            "{\"tag_name\":\"v9.0.0\",\"draft\":true,\"prerelease\":true,\"assets\":[]}",
        )
        .unwrap();
        assert!(r.draft && r.prerelease);
        assert!(!update_offered(&r, CURRENT_VERSION));
    }

    #[test]
    fn notes_checksum_fills_missing_digest_and_conflict_aborts() {
        let hex = "b".repeat(64);
        // Bare checksum lines never count: they may name the .7z.
        assert_eq!(notes_checksum(&format!("SHA-256: {hex}")), None);
        assert_eq!(
            notes_checksum(&format!("AetherVault.7z SHA-256: {hex}")),
            None
        );
        assert_eq!(
            notes_checksum(&format!("AetherVault.exe SHA-256: {hex}")),
            Some(hex.clone())
        );
        let text = format!(
            "{{\"tag_name\":\"v2.2.0\",\"body\":\"notes\\n{hex}  AetherVault.exe\",\"assets\":[{{\"name\":\"AetherVault.exe\",\"browser_download_url\":\"https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe\",\"size\":200000}}]}}"
        );
        let r = parse_release_json(&text).unwrap();
        assert_eq!(r.asset.unwrap().sha256.as_deref(), Some(&hex[..]));
        // Checksum-file line form.
        assert_eq!(
            notes_checksum(&format!("{hex}  AetherVault.exe")),
            Some(hex.clone())
        );
        assert_eq!(notes_checksum(&format!("{hex}  other.exe")), None);
        assert_eq!(notes_checksum(&format!("{hex}  aethervault.exe")), None);
        // Two different values: no value.
        assert_eq!(
            notes_checksum(&format!(
                "{hex}  AetherVault.exe\n{}  AetherVault.exe",
                "c".repeat(64)
            )),
            None
        );
        // Digest and notes disagree: the whole check aborts.
        let conflict = format!(
            "{{\"tag_name\":\"v2.2.0\",\"body\":\"{}  AetherVault.exe\",\"assets\":[{{\"name\":\"AetherVault.exe\",\"browser_download_url\":\"https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe\",\"size\":200000,\"digest\":\"sha256:{}\"}}]}}",
            "c".repeat(64),
            "a".repeat(64)
        );
        assert!(parse_release_json(&conflict).is_err());
    }

    #[test]
    fn partial_and_wrong_hash_downloads_are_refused() {
        let bytes = pe_fixture();
        let asset = ReleaseAsset {
            name: "AetherVault.exe".into(),
            url: "https://github.com/x/AetherVault.exe".into(),
            size: bytes.len() as u64,
            sha256: Some(sha256_hex(&bytes)),
        };
        assert!(verify_download(&bytes, &asset).is_ok());
        // Partial download: short of the release size.
        assert!(verify_download(&bytes[..bytes.len() - 1], &asset).is_err());
        assert!(verify_download(&[], &asset).is_err());
        // Right size, wrong content: hash catches it.
        let mut wrong = bytes.clone();
        wrong[1000] ^= 0xff;
        assert!(verify_download(&wrong, &asset).is_err());
        // Not a PE at all.
        let junk = vec![0u8; bytes.len()];
        let junk_asset = ReleaseAsset {
            sha256: Some(sha256_hex(&junk)),
            ..asset.clone()
        };
        assert!(verify_download(&junk, &junk_asset).is_err());
    }

    #[test]
    fn install_waits_for_a_safe_vault_state() {
        // Locked: safe. Unlocked and clean: safe (the app locks
        // before downloading and reopens locked).
        assert_eq!(install_block_reason(true, false, false), None);
        assert_eq!(install_block_reason(false, false, false), None);
        // Unlocked with unsaved work: blocked.
        assert!(install_block_reason(false, true, false).is_some());
        // Held recovery key: blocked even locked.
        assert!(install_block_reason(true, false, true).is_some());
        assert!(install_block_reason(false, true, true).is_some());
    }

    #[test]
    fn staging_dir_probe_and_sweep() {
        let dir = std::env::temp_dir().join(format!("aethervault-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let staging = dir.join("AetherVault-update");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("AetherVault-new-1-0.exe"), b"stale").unwrap();
        std::fs::write(staging.join("keep.txt"), b"user").unwrap();
        prepare_staging_dir(&staging).unwrap();
        assert!(!staging.join("AetherVault-new-1-0.exe").exists());
        assert!(staging.join("keep.txt").exists());
        // A file where the folder belongs: plain error, untouched.
        let blocked = dir.join("blocked");
        std::fs::write(&blocked, b"user file").unwrap();
        assert!(prepare_staging_dir(&blocked).is_err());
        assert_eq!(std::fs::read(&blocked).unwrap(), b"user file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_url_is_pinned_to_this_repo_and_tag() {
        let good = "https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe";
        assert!(asset_download_url_allowed(good, "v2.2.0"));
        for bad in [
            "https://github.com/iK4w4/Other/releases/download/v2.2.0/AetherVault.exe",
            "https://github.com/evil/AetherVault/releases/download/v2.2.0/AetherVault.exe",
            "https://github.com/iK4w4/AetherVault/releases/download/v9.9.9/AetherVault.exe",
            "https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe?x=1",
            "https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe#x",
            "http://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe",
            "https://github.com@evil.example/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe",
            "https://github.com:443/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe",
            "https://objects.githubusercontent.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe",
            "https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/other.exe",
        ] {
            assert!(!asset_download_url_allowed(bad, "v2.2.0"), "{bad}");
        }
        // In release data, a mis-pointed exe asset is dropped, so
        // the release is reported without an installable asset.
        let text = r#"{"tag_name":"v2.2.0","body":"","assets":[
          {"name":"AetherVault.exe","browser_download_url":"https://github.com/evil/AetherVault/releases/download/v2.2.0/AetherVault.exe","size":200000}]}"#;
        assert!(parse_release_json(text).unwrap().asset.is_none());
        let text = r#"{"tag_name":"v2.2.0","body":"","assets":[
          {"name":"AetherVault.exe","browser_download_url":"https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe","size":200000}]}"#;
        assert!(parse_release_json(text).unwrap().asset.is_some());
    }

    #[test]
    fn redirects_stay_on_the_allowlist() {
        let from = "https://github.com/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe";
        assert_eq!(
            resolve_redirect(
                from,
                "https://release-assets.githubusercontent.com/github-production-release-asset/1/x?sig=abc"
            )
            .as_deref(),
            Some("https://release-assets.githubusercontent.com/github-production-release-asset/1/x?sig=abc")
        );
        assert_eq!(
            resolve_redirect(
                from,
                "/iK4w4/AetherVault/releases/download/v2.2.0/AetherVault.exe"
            )
            .as_deref(),
            Some(from)
        );
        assert_eq!(
            resolve_redirect(from, "//objects.githubusercontent.com/x").as_deref(),
            Some("https://objects.githubusercontent.com/x")
        );
        for bad in [
            "https://evil.example/x",
            "http://github.com/x",
            "https://github.com@evil.example/x",
            "https://github.com:443/x",
            "https://api.github.com/x",
            "https://sub.github.com/x",
            "//evil.example/x",
            "relative/path",
            "https://github.com\\@evil.example/x",
            "",
        ] {
            assert!(resolve_redirect(from, bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn implausible_asset_size_is_refused_before_download() {
        assert!(!asset_size_plausible(0));
        assert!(!asset_size_plausible(MIN_EXE_BYTES - 1));
        assert!(asset_size_plausible(MIN_EXE_BYTES));
        assert!(asset_size_plausible(MAX_EXE_BYTES));
        assert!(!asset_size_plausible(MAX_EXE_BYTES + 1));
        // End to end: refused before any network or file work.
        let mut r = release("99.0.0", false, false);
        r.asset = Some(ReleaseAsset {
            name: "AetherVault.exe".into(),
            url: "https://github.com/iK4w4/AetherVault/releases/download/v99.0.0/AetherVault.exe"
                .into(),
            size: 10,
            sha256: Some("a".repeat(64)),
        });
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let err = download_and_install_progress(&r, &cancel, &mut |_| true).unwrap_err();
        assert!(err.contains("size"), "{err}");
        // And a mis-pointed address likewise.
        r.asset.as_mut().unwrap().size = 200_000;
        r.asset.as_mut().unwrap().url =
            "https://github.com/evil/AetherVault/releases/download/v99.0.0/AetherVault.exe".into();
        let err = download_and_install_progress(&r, &cancel, &mut |_| true).unwrap_err();
        assert!(err.contains("address"), "{err}");
        // No checksum: refused in preflight, before any download.
        r.asset.as_mut().unwrap().url =
            "https://github.com/iK4w4/AetherVault/releases/download/v99.0.0/AetherVault.exe".into();
        r.asset.as_mut().unwrap().sha256 = None;
        let err = download_and_install_progress(&r, &cancel, &mut |_| true).unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
    }

    #[test]
    fn pe_check_requires_x86_64_executable() {
        let good = pe_fixture();
        assert!(is_pe_exe(&good));
        let mut wrong = good.clone();
        wrong[132..134].copy_from_slice(&0x014cu16.to_le_bytes());
        assert!(!is_pe_exe(&wrong));
        let mut dll = good.clone();
        dll[150..152].copy_from_slice(&0x2002u16.to_le_bytes());
        assert!(!is_pe_exe(&dll));
        let mut noexec = good.clone();
        noexec[150..152].copy_from_slice(&0u16.to_le_bytes());
        assert!(!is_pe_exe(&noexec));
        assert!(!is_pe_exe(&good[..140]));
    }

    #[test]
    fn interrupted_swap_recovers_marked_old() {
        let dir = std::env::temp_dir().join(format!("aethervault-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        // Crash mid-swap: no exe, marked .old, pending journal.
        std::fs::write(old_exe_path(&exe), b"MZ-old").unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        write_pending_marker(&exe, "2.2.0", None, None).unwrap();
        assert!(recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-old");
        assert!(!pending_marker_path(&exe).exists());
        // Exe present: never touched.
        std::fs::write(old_exe_path(&exe), b"MZ-old").unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        assert!(!recover_interrupted_swap(&exe));
        // Unmarked .old with no exe: the user's file, left alone.
        std::fs::remove_file(&exe).unwrap();
        std::fs::remove_file(old_marker_path(&exe)).unwrap();
        assert!(!recover_interrupted_swap(&exe));
        assert!(!exe.exists());
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"MZ-old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_staged_journals_before_swap_and_honours_cancel() {
        let dir = std::env::temp_dir().join(format!("aethervault-staged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let staged = dir.join("new.exe");
        std::fs::write(&exe, b"MZ-old").unwrap();
        std::fs::write(&staged, b"MZ-new").unwrap();
        // Cancel in Installing, before the swap: nothing moves,
        // no journal is left.
        let expected = (6u64, sha256_hex(b"MZ-new"));
        let err = install_staged(&exe, &staged, "2.2.0", &expected, &mut |phase| {
            phase != UpdateProgress::Installing
        })
        .unwrap_err();
        assert_eq!(err, "cancelled");
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-old");
        assert!(!pending_marker_path(&exe).exists());
        // Success: journal written, exe swapped, .old kept.
        let mut phases = Vec::new();
        install_staged(&exe, &staged, "2.2.0", &expected, &mut |phase| {
            phases.push(phase);
            true
        })
        .unwrap();
        assert_eq!(
            phases,
            vec![UpdateProgress::Installing, UpdateProgress::Swapping]
        );
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-new");
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"MZ-old");
        // The journal records both fingerprints, so a partial
        // swap product can be told from either intact exe.
        let pending = read_pending_marker(&exe).unwrap();
        assert_eq!(pending.new_exe, Some((6, sha256_hex(b"MZ-new"))));
        assert_eq!(pending.prev_exe, Some((6, sha256_hex(b"MZ-old"))));
        // Failed swap (staged file gone): journal removed again.
        let err = install_staged(
            &exe,
            &dir.join("missing.exe"),
            "2.2.1",
            &expected,
            &mut |_| true,
        )
        .unwrap_err();
        assert!(!err.contains("cancelled"), "{err}");
        // Refused before journaling: the previous swap's
        // journal is untouched (still awaiting confirmation).
        assert!(pending_marker_path(&exe).exists());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-new");
        std::fs::remove_file(pending_marker_path(&exe)).unwrap();
        // Staged file replaced after verification: refused
        // before journaling, exe untouched.
        std::fs::write(&staged, b"MZ-evil").unwrap();
        let err = install_staged(&exe, &staged, "2.2.2", &expected, &mut |_| true).unwrap_err();
        assert!(err.contains("changed"), "{err}");
        assert!(!pending_marker_path(&exe).exists());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deadline_is_observed() {
        let start = std::time::Instant::now();
        assert!(!past_deadline(start, std::time::Duration::from_secs(60)));
        assert!(past_deadline(start, std::time::Duration::ZERO));
        assert_eq!(DOWNLOAD_DEADLINE.as_secs(), 30 * 60);
    }

    #[test]
    fn started_launch_is_never_rolled_back_for_closing_locked() {
        let dir = std::env::temp_dir().join(format!("aethervault-started-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let old_bytes = pe_fixture();
        let mut new_bytes = pe_fixture();
        new_bytes[1000] ^= 0xff;
        std::fs::write(&exe, &new_bytes).unwrap();
        std::fs::write(old_exe_path(&exe), &old_bytes).unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        write_pending_marker(&exe, CURRENT_VERSION, None, None).unwrap();
        assert_eq!(pending_unconfirmed(&exe).as_deref(), Some(CURRENT_VERSION));
        // Not started yet: installing another version is blocked,
        // the rollback copy must survive until this one runs.
        assert_eq!(
            pending_blocks_install(&exe, "99.0.0").as_deref(),
            Some(CURRENT_VERSION)
        );
        // First launch reaches the UI and exits cleanly, then the
        // user opens and closes it locked many times: the failed
        // count never moves and there is never a rollback.
        assert!(!update_launch_attempt(&exe));
        mark_update_started_at(&exe, CURRENT_VERSION);
        mark_update_clean_exit_at(&exe, CURRENT_VERSION);
        for _ in 0..10 {
            assert!(!update_launch_attempt(&exe));
            mark_update_started_at(&exe, CURRENT_VERSION);
            mark_update_clean_exit_at(&exe, CURRENT_VERSION);
        }
        assert_eq!(std::fs::read(&exe).unwrap(), new_bytes);
        let pending = read_pending_marker(&exe).unwrap();
        assert_eq!(pending.state, PendingState::Started);
        assert_eq!(pending.attempts, 1);
        // Started but never unlocked must not wedge future
        // updates: a strictly newer fixed version may install
        // over it (this copy becomes its rollback copy).
        assert_eq!(pending_blocks_install(&exe, "99.0.0"), None);
        // A planted huge attempt count saturates, never overflows.
        std::fs::write(
            pending_marker_path(&exe),
            format!("aethervault update pending\n{CURRENT_VERSION}\n18446744073709551615\n"),
        )
        .unwrap();
        assert!(update_launch_attempt(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), old_bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn started_launch_that_dies_unclean_counts_and_rolls_back() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-started-dies-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let old_bytes = pe_fixture();
        let mut new_bytes = pe_fixture();
        new_bytes[1000] ^= 0xff;
        std::fs::write(&exe, &new_bytes).unwrap();
        std::fs::write(old_exe_path(&exe), &old_bytes).unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        write_pending_marker(&exe, CURRENT_VERSION, None, None).unwrap();
        // Each launch reaches the UI but dies without a clean
        // exit (crash on unlock): failed starts keep counting
        // even though the journal is "started", until rollback.
        let mut rolled_back = false;
        for _ in 0..10 {
            if update_launch_attempt(&exe) {
                rolled_back = true;
                break;
            }
            mark_update_started_at(&exe, CURRENT_VERSION);
            // No clean exit: the process died.
        }
        assert!(rolled_back);
        assert_eq!(std::fs::read(&exe).unwrap(), old_bytes);
        assert_eq!(
            std::fs::read(dir.join("AetherVault.exe.failed")).unwrap(),
            new_bytes
        );
        assert!(!pending_marker_path(&exe).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_copy_never_confirms_or_marks_the_new_versions_journal() {
        let dir = std::env::temp_dir().join(format!("aethervault-old-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        let old_bytes = pe_fixture();
        let mut new_bytes = pe_fixture();
        new_bytes[1000] ^= 0xff;
        std::fs::write(&exe, &new_bytes).unwrap();
        std::fs::write(old_exe_path(&exe), &old_bytes).unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        write_pending_marker(&exe, CURRENT_VERSION, None, None).unwrap();
        // The old copy is still running after the swap and the
        // user unlocks in it: that proves nothing about the new
        // version, so the journal and rollback copy stay.
        confirm_update_started_at(&exe, "0.0.1");
        mark_update_started_at(&exe, "0.0.1");
        mark_update_clean_exit_at(&exe, "0.0.1");
        assert!(pending_marker_path(&exe).exists());
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), old_bytes);
        assert_eq!(
            read_pending_marker(&exe).unwrap().state,
            PendingState::Fresh
        );
        // The pending version itself unlocking confirms: journal
        // and rollback copy go.
        confirm_update_started_at(&exe, CURRENT_VERSION);
        assert!(!pending_marker_path(&exe).exists());
        assert!(!old_exe_path(&exe).exists());
        // A journal for another version at this exe path (swap
        // never landed) is cleared on launch instead of counting
        // this copy's launches or blocking a retry forever; the
        // exe and .old are left alone.
        std::fs::write(old_exe_path(&exe), &old_bytes).unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        write_pending_marker(&exe, "99.0.0", None, None).unwrap();
        assert!(!update_launch_attempt_at(&exe, CURRENT_VERSION));
        assert!(!pending_marker_path(&exe).exists());
        assert_eq!(std::fs::read(&exe).unwrap(), new_bytes);
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), old_bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_swap_exe_is_recognised_and_old_restored() {
        let dir = std::env::temp_dir().join(format!("aethervault-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let setup = |name: &str| {
            let dir = dir.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let exe = dir.join("AetherVault.exe");
            let prev = pe_fixture();
            let mut new = pe_fixture();
            new[1000] ^= 0xff;
            std::fs::write(old_exe_path(&exe), &prev).unwrap();
            std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
            write_pending_marker(
                &exe,
                CURRENT_VERSION,
                Some((new.len() as u64, sha256_hex(&new))),
                Some((prev.len() as u64, sha256_hex(&prev))),
            )
            .unwrap();
            (exe, prev, new)
        };
        // Copy-fallback died mid-copy: exe is a prefix of the new
        // exe, header intact, size short of the journal.
        let (exe, prev, new) = setup("truncated");
        std::fs::write(&exe, &new[..150_000]).unwrap();
        assert!(interrupted_swap_recovery_needed(&exe));
        assert!(recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), prev);
        assert_eq!(
            std::fs::read(exe.with_file_name("AetherVault.exe.failed")).unwrap(),
            &new[..150_000]
        );
        assert!(!pending_marker_path(&exe).exists());
        let notice = take_update_notice_at(&exe).unwrap();
        assert!(notice.contains("interrupted"), "{notice}");
        // Same size, corrupted bytes: hash against the journal
        // catches what size and PE header cannot.
        let (exe, prev, new) = setup("corrupt");
        let mut corrupt = new.clone();
        corrupt[2000] ^= 0xff;
        std::fs::write(&exe, &corrupt).unwrap();
        assert!(recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), prev);
        // Intact new exe: swap landed, never touched.
        let (exe, _prev, new) = setup("landed");
        std::fs::write(&exe, &new).unwrap();
        assert!(!interrupted_swap_recovery_needed(&exe));
        assert!(!recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), new);
        // Intact previous exe: swap never started, never touched
        // even though it does not match the new fingerprint.
        let (exe, prev, _new) = setup("not-started");
        std::fs::write(&exe, &prev).unwrap();
        assert!(!interrupted_swap_recovery_needed(&exe));
        assert!(!recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), prev);
        // Confirmed journal: the update already unlocked, so a
        // mismatching exe is never treated as a partial swap.
        let (exe, _prev, new) = setup("confirmed");
        let mut pending = read_pending_marker(&exe).unwrap();
        pending.state = PendingState::Confirmed;
        write_pending(&exe, &pending).unwrap();
        let mut corrupt = new.clone();
        corrupt[2000] ^= 0xff;
        std::fs::write(&exe, &corrupt).unwrap();
        assert!(!recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), corrupt);
        // Legacy journal without fingerprints: a plausible PE exe
        // is left alone, an implausible partial is restored.
        let legacy = dir.join("legacy");
        std::fs::create_dir_all(&legacy).unwrap();
        let exe = legacy.join("AetherVault.exe");
        std::fs::write(&exe, pe_fixture()).unwrap();
        std::fs::write(old_exe_path(&exe), b"MZ-old").unwrap();
        std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
        write_pending_marker(&exe, CURRENT_VERSION, None, None).unwrap();
        assert!(!recover_interrupted_swap(&exe));
        std::fs::write(&exe, b"MZ-part").unwrap();
        assert!(recover_interrupted_swap(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_install_over_pending_journal_is_never_rolled_back() {
        let dir = std::env::temp_dir().join(format!("aethervault-manual-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let setup = |name: &str| {
            let dir = dir.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let exe = dir.join("AetherVault.exe");
            let prev = pe_fixture();
            let mut new = pe_fixture();
            new[1000] ^= 0xff;
            let mut manual = pe_fixture();
            manual[2000] ^= 0xff;
            std::fs::write(&exe, &manual).unwrap();
            std::fs::write(old_exe_path(&exe), &prev).unwrap();
            std::fs::write(old_marker_path(&exe), b"aethervault update").unwrap();
            write_pending_marker(
                &exe,
                CURRENT_VERSION,
                Some((new.len() as u64, sha256_hex(&new))),
                Some((prev.len() as u64, sha256_hex(&prev))),
            )
            .unwrap();
            (exe, manual)
        };
        // Newer version installed by hand over the journal.
        let (exe, manual) = setup("newer");
        assert!(!update_launch_attempt_at(&exe, "99.0.0"));
        assert_eq!(std::fs::read(&exe).unwrap(), manual);
        assert!(!pending_marker_path(&exe).exists());
        // Same version, different bytes (hotfix reinstall).
        let (exe, manual) = setup("same-version");
        assert!(!update_launch_attempt_at(&exe, CURRENT_VERSION));
        assert_eq!(std::fs::read(&exe).unwrap(), manual);
        assert!(!pending_marker_path(&exe).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tag_casing_is_kept_and_asset_address_pinned_to_it() {
        let text = r#"{"tag_name":"V2.2.0-Beta","body":"","html_url":"https://github.com/iK4w4/AetherVault/releases/tag/V2.2.0-Beta","assets":[
          {"name":"AetherVault.exe","browser_download_url":"https://github.com/iK4w4/AetherVault/releases/download/V2.2.0-Beta/AetherVault.exe","size":200000}]}"#;
        let r = parse_release_json(text).unwrap();
        assert_eq!(r.tag, "V2.2.0-Beta");
        assert_eq!(r.version, "2.2.0-Beta");
        assert!(r.asset.is_some());
        assert!(r.html_url.ends_with("/tag/V2.2.0-Beta"));
        // Same release, address lowercased: not the pinned address.
        let text = text.replace("download/V2.2.0-Beta", "download/v2.2.0-beta");
        assert!(parse_release_json(&text).unwrap().asset.is_none());
        // A foreign html_url falls back to the releases index.
        let text = r#"{"tag_name":"v2.2.0","body":"","html_url":"https://github.com/evil/AetherVault/releases/tag/v2.2.0","assets":[]}"#;
        assert_eq!(parse_release_json(text).unwrap().html_url, RELEASES_PAGE);
    }

    #[test]
    fn preflight_names_every_block_before_download() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("AetherVault.exe");
        std::fs::write(&exe, b"MZ-old").unwrap();
        let mut r = release("99.0.0", false, false);
        // No asset.
        assert!(install_preflight_reason(&r, &exe)
            .unwrap()
            .contains("no AetherVault.exe"));
        r.asset = Some(ReleaseAsset {
            name: "AetherVault.exe".into(),
            url: "https://github.com/iK4w4/AetherVault/releases/download/v99.0.0/AetherVault.exe"
                .into(),
            size: 200_000,
            sha256: Some("a".repeat(64)),
        });
        assert_eq!(install_preflight_reason(&r, &exe), None);
        // Unmarked .old blocks.
        std::fs::write(old_exe_path(&exe), b"user copy").unwrap();
        assert!(install_preflight_reason(&r, &exe)
            .unwrap()
            .contains("AetherVault.exe.old"));
        std::fs::remove_file(old_exe_path(&exe)).unwrap();
        // Pending unconfirmed update blocks a different version too.
        write_pending_marker(&exe, "98.0.0", None, None).unwrap();
        assert!(install_preflight_reason(&r, &exe)
            .unwrap()
            .contains("98.0.0"));
        // But this copy started and never unlocked: a newer fixed
        // version is not blocked forever by its own journal.
        std::fs::write(
            pending_marker_path(&exe),
            format!("aethervault update pending\n{CURRENT_VERSION}\n1\nstarted\n"),
        )
        .unwrap();
        assert_eq!(install_preflight_reason(&r, &exe), None);
        // A WinGet-installed copy never self-installs, even a
        // fully valid release: WinGet owns that exe.
        let winget_exe = Path::new(
            r"C:\Users\me\AppData\Local\Microsoft\WinGet\Packages\iK4w4.AetherVault_x\AetherVault.exe",
        );
        assert!(install_preflight_reason(&r, winget_exe)
            .unwrap()
            .contains("winget upgrade --id iK4w4.AetherVault"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watcher_only_recovers_when_parent_dead_and_exe_not_ok() {
        // exe_ok is journal-validated intactness, not mere
        // existence: a partial exe recovers like a missing one.
        assert_eq!(watch_action(true, true, 0), WatchAction::Wait);
        assert_eq!(watch_action(false, true, 0), WatchAction::Wait);
        assert_eq!(watch_action(true, false, 0), WatchAction::Done);
        assert_eq!(watch_action(false, false, 0), WatchAction::Recover);
        assert_eq!(watch_action(false, false, 301), WatchAction::GiveUp);
    }

    #[test]
    fn marker_write_is_atomic_and_replaces() {
        let dir = std::env::temp_dir().join(format!("aethervault-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("m");
        write_marker(&marker, "one").unwrap();
        write_marker(&marker, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "two");
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelled_install_cleans_staging() {
        // Cancel already pressed: preflight passes, then the
        // first phase check stops it and the staging folder
        // created beside this test exe is removed again.
        let mut r = release("99.0.0", false, false);
        r.asset = Some(ReleaseAsset {
            name: "AetherVault.exe".into(),
            url: "https://github.com/iK4w4/AetherVault/releases/download/v99.0.0/AetherVault.exe"
                .into(),
            size: 200_000,
            sha256: Some("a".repeat(64)),
        });
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let err = download_and_install_progress(&r, &cancel, &mut |_| true).unwrap_err();
        assert_eq!(err, "cancelled");
        let exe = std::env::current_exe().unwrap();
        assert!(!staging_dir(&exe).unwrap().exists());
    }

    #[test]
    fn status_labels_are_plain() {
        assert_eq!(UpdateStatus::Checking.label(), "Checking for updates…");
        assert!(UpdateStatus::Available(release("2.2.0", false, false))
            .label()
            .contains("2.2.0"));
        assert_eq!(
            UpdateStatus::Downloading {
                release: release("2.2.0", false, false),
                done: 1024 * 1024,
                total: 4 * 1024 * 1024,
            }
            .label(),
            "Downloading… 1.0 MB of 4.0 MB (25%)"
        );
        assert_eq!(format_mb(0), "0.0 MB");
        // Restart-needed never reads as up to date.
        let restart = UpdateStatus::RestartNeeded("2.2.0".into());
        assert!(restart.label().contains("Close and open"));
        assert!(!restart.busy());
        assert!(UpdateStatus::Checking.busy());
        assert!(!UpdateStatus::Idle.busy());
    }
}
