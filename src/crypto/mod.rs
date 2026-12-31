//! AetherVault cryptographic engine.
//!
//! Standards:
//! * KDF: **Argon2id** — 64 MiB memory, 3 iterations, parallelism 4
//!   (OWASP-recommended profile), 32-byte output key, 32-byte salt.
//! * AEAD: **XChaCha20-Poly1305** — 24-byte random nonce per encryption,
//!   128-bit Poly1305 tag. No nonce is ever reused: every vault write and
//!   every key-wrap generates a fresh nonce from the OS CSPRNG.
//! * Key hierarchy: a random 32-byte **master key (MK)** encrypts the vault
//!   payload. The MK itself is *wrapped* (encrypted) by a key-encryption
//!   key (KEK) derived from the master password, and optionally by a
//!   second KEK derived from the recovery key. Changing the password or
//!   rotating the recovery key only re-wraps the SAME MK — the MK does
//!   not rotate and the payload is not re-encrypted under a new key.
//!   So the old credential stops opening the NEW files, but anyone
//!   holding an old copy of the vault file plus the old credential can
//!   still unwrap the MK from that copy, and that MK decrypts future
//!   payloads too. A credential change therefore does not protect
//!   against a compromised old credential combined with an old vault
//!   copy; that requires a fresh vault (a fresh MK).
//! * Memory hygiene: every key, KEK and intermediate byte buffer
//!   lives in a `Zeroizing` / `secrecy::SecretBox` container and is
//!   wiped on drop. The session's cached parsed payload has its
//!   strings overwritten when the session drops (lock/erase), and
//!   the engine wipes the transient full-payload JSON values it
//!   creates while saving, verifying and importing (including on
//!   error paths). The copies the UI works with while unlocked are
//!   wiped on lock by the UI layer, though numbers/booleans in any
//!   copy are not wiped. Plaintext passwords never touch disk or
//!   logs.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::rand_core::UnwrapErr;
use rand::{rngs::SysRng, Rng};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::errors::{Result, VaultError};

/// Argon2id parameters for one key slot (or one backup file).
///
/// Since format v3 the parameters are STORED with the data they
/// protect (per slot in the vault header, per file in a backup),
/// never assumed from the binary: the day the defaults rise,
/// files written with weaker parameters still derive correctly,
/// and a `below_floor` slot can be strengthened at unlock.
/// `LEGACY` pins the exact profile every pre-v3 file was written
/// with (RFC 9106's second RECOMMENDED option) — it is part of
/// the v2 format forever and must never change value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// The pre-v3 compile-time profile: 64 MiB / 3 / 4.
    pub const LEGACY: KdfParams = KdfParams {
        m_kib: 65_536,
        t: 3,
        p: 4,
    };
    /// What new wraps use today. Equal to LEGACY for now; when
    /// it rises, stored parameters keep old files working.
    pub const DEFAULT: KdfParams = KdfParams::LEGACY;

    /// Reject hostile or absurd parameters BEFORE any derivation
    /// runs — a crafted header must not make the app allocate
    /// gigabytes pre-authentication. Out-of-range reads as file
    /// corruption, not a credential failure.
    pub fn check_bounds(&self) -> Result<()> {
        // The ceiling is a pre-authentication resource cap: the
        // header hash guarding these params is unkeyed, so a
        // crafted file sets them. 256 MiB × 3 iterations is 4x
        // the app's own default (64 MiB × 3) — far above any
        // legitimate interactive setting, far below the gigabytes
        // an uncapped header could demand before any password
        // is even checked.
        let ok = (8 * 1024..=256 * 1024).contains(&self.m_kib)
            && (1..=10).contains(&self.t)
            && (1..=16).contains(&self.p)
            && self.m_kib >= 8 * self.p
            && (self.m_kib as u64) * (self.t as u64) <= 256 * 1024 * 3;
        if ok {
            Ok(())
        } else {
            Err(VaultError::CorruptVault(
                "stored key-derivation parameters are out of range — the file was modified".into(),
            ))
        }
    }

    /// Below the current strength floor (RFC 9106's second
    /// profile): such a slot is re-wrapped with DEFAULT
    /// parameters the next time it is used to unlock.
    pub fn below_floor(&self) -> bool {
        (self.m_kib as u64) * (self.t as u64) < (65_536u64) * 3
    }

    /// Short human description for Settings, e.g.
    /// "64 MiB · 3 passes · 4 lanes".
    pub fn describe(&self) -> String {
        format!(
            "{} MiB · {} pass{} · {} lane{}",
            self.m_kib / 1024,
            self.t,
            if self.t == 1 { "" } else { "es" },
            self.p,
            if self.p == 1 { "" } else { "s" }
        )
    }
}
/// Salt length in bytes.
pub const SALT_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length in bytes.
pub const NONCE_LEN: usize = 24;
/// Master / derived key length in bytes.
pub const KEY_LEN: usize = 32;
/// Wrapped master key length: 32-byte key + 16-byte Poly1305 tag.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + 16;

/// The unlocked master key. Held in a `SecretBox` so it is zeroized when
/// the session locks or the app exits. Never cloned as plaintext.
pub struct MasterKey(pub SecretBox<[u8; KEY_LEN]>);

impl MasterKey {
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MasterKey([redacted])")
    }
}

/// Bytes from the OS CSPRNG.
///
/// # Panics
/// Panics if the OS RNG fails: there is no safe fallback
/// randomness for keys, salts or nonces, and continuing with a
/// weaker source would silently produce predictable secrets.
/// Callers are infallible by design (see audit 2026-12-31).
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    UnwrapErr(SysRng).fill_bytes(&mut b);
    b
}

/// The form a credential is derived from: Unicode NFKC. The
/// same password typed on different keyboards / IMEs can arrive
/// as different code points — composed vs decomposed accents,
/// fullwidth vs ASCII, a ligature vs its letters — and raw-byte
/// derivation made those different passwords, locking the owner
/// out for typing what looks identical. New slots and backups
/// derive from this form; readers also try the raw form so
/// vaults and backups written before normalization still open
/// with the exact password they were created with (and a vault
/// that opens that way is re-wrapped to the normalized form at
/// unlock). The copy is wiped on drop like any credential.
pub fn normalize_credential(secret: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(secret.nfkc().collect())
}

/// Derive a 32-byte KEK from a password (or recovery key) + salt
/// using Argon2id with the given parameters. Callers reading
/// parameters from a file must `check_bounds()` first. This is
/// the raw primitive: credential callers pass
/// `normalize_credential` output (and try the raw form only as
/// the pre-normalization compatibility path).
pub fn derive_kek(
    secret: &str,
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|e| VaultError::KdfFailed(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(secret.as_bytes(), salt, &mut *out)
        .map_err(|e| VaultError::KdfFailed(e.to_string()))?;
    Ok(out)
}

/// HMAC-SHA-256 header MAC for format v3, keyed by an
/// HKDF-SHA-256 derivation from the master key (the age/KDBX4
/// pattern): proves the credential was right AND the header was
/// not modified — a verdict a bare slot unwrap cannot give.
pub fn header_mac(mk: &[u8; KEY_LEN], header: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let hk = hkdf::Hkdf::<Sha256>::new(None, mk);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"aethervault-header-v3", &mut *mac_key)
        .expect("32-byte HKDF output is always in range");
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&*mac_key).expect("HMAC accepts a 32-byte key");
    mac.update(header);
    mac.finalize().into_bytes().into()
}

/// Verify a v3 header MAC in constant time.
pub fn header_mac_verify(mk: &[u8; KEY_LEN], header: &[u8], expected: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    header_mac(mk, header).ct_eq(expected).into()
}

/// Unkeyed SHA-256 of a header — catches accidental corruption
/// and tampering BEFORE the expensive KDF runs (and before the
/// unlock throttle can be fed by a damaged file).
pub fn header_hash(header: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(header).into()
}

/// AEAD-encrypt `plaintext` under `key` with a fresh random nonce.
/// Returns `(nonce, ciphertext||tag)`.
pub fn encrypt(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::EncryptionFailed)?;
    Ok((nonce_bytes, ct))
}

/// AEAD-decrypt `ciphertext` under `key`. Any failure (wrong key, tampered
/// bytes, wrong AAD) is reported as `DecryptionFailed`; unlock paths map
/// it to `InvalidCredentials` so no oracle distinguishes the cases.
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(nonce);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Wrap (encrypt) the master key under a KEK. Fresh nonce per wrap.
pub fn wrap_master_key(
    kek: &[u8; KEY_LEN],
    mk: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<([u8; NONCE_LEN], [u8; WRAPPED_KEY_LEN])> {
    let (nonce, ct) = encrypt(kek, mk, aad)?;
    let mut wrapped = [0u8; WRAPPED_KEY_LEN];
    if ct.len() != WRAPPED_KEY_LEN {
        return Err(VaultError::EncryptionFailed);
    }
    wrapped.copy_from_slice(&ct);
    Ok((nonce, wrapped))
}

/// Unwrap the master key with a KEK.
pub fn unwrap_master_key(
    kek: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    wrapped: &[u8; WRAPPED_KEY_LEN],
    aad: &[u8],
) -> Result<MasterKey> {
    let pt = decrypt(kek, nonce, wrapped, aad)?;
    if pt.len() != KEY_LEN {
        return Err(VaultError::DecryptionFailed);
    }
    // Copy the plaintext straight into its heap box: copying
    // through a stack array first would leave a live master-key
    // copy in stack residue past the return.
    let mut boxed = Box::new([0u8; KEY_LEN]);
    boxed.copy_from_slice(&pt);
    Ok(MasterKey(SecretBox::new(boxed)))
}

/// Shannon entropy of a candidate password, in bits, using the
/// character-class pool model: `len * log2(pool)`.
pub fn shannon_entropy_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    let mut pool: u32 = 0;
    let (mut lo, mut up, mut dig, mut sym, mut other) = (false, false, false, false, false);
    for c in password.chars() {
        match c {
            'a'..='z' => lo = true,
            'A'..='Z' => up = true,
            '0'..='9' => dig = true,
            c if c.is_ascii_punctuation() => sym = true,
            _ => other = true,
        }
    }
    if lo {
        pool += 26;
    }
    if up {
        pool += 26;
    }
    if dig {
        pool += 10;
    }
    if sym {
        pool += 33;
    }
    if other {
        pool += 100;
    }
    if pool == 0 {
        return 0.0;
    }
    password.chars().count() as f64 * (pool as f64).log2()
}

/// Strength bands: thresholds 36/56/80, labels
/// Empty/Breached/Weak/Fair/Strong/Excellent. The bits math is
/// `shannon_entropy_bits`; the pattern penalty is a bits
/// multiplier (52%, floor 10) instead of score deductions — so
/// score 0 (active) means exactly "in the common-password list".
pub struct StrengthEval {
    /// 0–4 band.
    pub score: u8,
    /// Effective bits (pattern-discounted; capped at 22 when breached).
    pub bits: f64,
    /// In the embedded common-password list.
    pub breached: bool,
}

/// Stripped-common rule: a trailing 19xx/20xx year
/// (+ symbols), then trailing digits/symbols, are removed
/// before the list lookup — so "password123" and
/// "password2024!" still match "password", while "dragonfly"
/// does not match "dragon". Byte-level (no slicing) so
/// non-ASCII tails cannot panic.
fn strip_common_suffix(lower: &str) -> &str {
    let b = lower.as_bytes();
    let mut end = b.len();
    // (1) trailing year 19xx/20xx + optional [!@#$%^&*].
    let mut sym_end = end;
    while sym_end > 0 && b"!@#$%^&*".contains(&b[sym_end - 1]) {
        sym_end -= 1;
    }
    if sym_end >= 4 {
        let y = &b[sym_end - 4..sym_end];
        if y.iter().all(|c| c.is_ascii_digit()) && (y.starts_with(b"19") || y.starts_with(b"20")) {
            end = sym_end - 4;
        }
    }
    // (2) trailing digits/symbols.
    while end > 0 && (b[end - 1].is_ascii_digit() || b"!@#$%^&*".contains(&b[end - 1])) {
        end -= 1;
    }
    &lower[..end]
}

/// Exact-or-stripped membership in the common-password list.
fn is_common_word(lower: &str) -> bool {
    COMMON_PASSWORDS.contains(&lower) || {
        let stripped = strip_common_suffix(lower);
        stripped.len() >= 4 && COMMON_PASSWORDS.contains(&stripped)
    }
}

/// Repeating a breached password does not make it strong:
/// "passwordpassword" is "password" x2, "qwertyqwerty" is
/// "qwerty" x2. A generated 6-word passphrase is never a
/// repetition of one unit, so this never fires on it.
fn is_repeated_common(lower: &str) -> bool {
    // Every true positive has a SHORT unit (the unit must
    // itself be a common password), so cap the UNIT length,
    // not the input: capping the input let
    // "password".repeat(65) (520 bytes) skip the check
    // entirely. The common-word test runs before the chunk
    // scan, so huge inputs stay linear-ish: at most 512
    // short list lookups, and a full scan only for a unit
    // that is actually a common password.
    let b = lower.as_bytes();
    let n = b.len();
    for unit_len in 1..=(n / 2).min(512) {
        if !n.is_multiple_of(unit_len) || !lower.is_char_boundary(unit_len) {
            continue;
        }
        if !is_common_word(&lower[..unit_len]) {
            continue;
        }
        let unit = &b[..unit_len];
        if b.chunks(unit_len).all(|c| c == unit) {
            return true;
        }
    }
    false
}

pub fn evaluate_strength(password: &str) -> StrengthEval {
    if password.is_empty() {
        return StrengthEval {
            score: 0,
            bits: 0.0,
            breached: false,
        };
    }
    // A full copy of the candidate password: wipe it on drop
    // instead of leaving it in freed heap.
    let lower = Zeroizing::new(password.to_lowercase());
    // EXACT match (whole password, or the stripped form) —
    // NOT a substring match. The Diceware list contains
    // "dragon"/"shadow"/"monkey"/"ninja", so a substring rule
    // would flag every generated passphrase containing one of
    // those words as breached (score 0), which would make
    // master-password validation reject the app's own generated
    // passphrases. Repeating a breached word
    // ("passwordpassword") is still breached — see
    // is_repeated_common.
    let breached = is_common_word(&lower) || is_repeated_common(&lower);
    let mut bits = shannon_entropy_bits(password);
    // Repeated runs / sequences / all-same-char discount
    // the effective bits instead of deducting score points.
    if has_repeat_run(password, 3) || has_sequence(password, 4) {
        // The 10-bit floor must never RAISE the estimate above
        // the raw value (a 2-char password would otherwise
        // report more bits after its "penalty" than before).
        bits = (bits * 0.52).max(10.0).min(bits);
    }
    // A periodic password ("a" x33, "abcabcabc...") carries
    // only its unit's entropy plus the repeat count, however
    // long it is: the pool estimate above scored "a" x33 as
    // Excellent (~81 bits). Cap at unit entropy + log2(repeats).
    if let Some(unit_chars) = periodic_unit_chars(password) {
        let total = password.chars().count() as f64;
        let unit_bits = bits * unit_chars as f64 / total;
        let repeats = total / unit_chars as f64;
        bits = bits.min(unit_bits + repeats.log2() + 1.0);
    }
    if breached {
        return StrengthEval {
            score: 0,
            bits: bits.min(22.0),
            breached: true,
        };
    }
    let len = password.chars().count();
    let score = if len < 8 || bits < 36.0 {
        1
    } else if bits < 56.0 {
        2
    } else if bits < 80.0 {
        3
    } else {
        4
    };
    StrengthEval {
        score,
        bits,
        breached: false,
    }
}

/// Smallest period (in chars) when the whole password is a
/// repetition of one unit at least twice, else None. The char
/// copy is wiped on drop like every credential copy.
fn periodic_unit_chars(s: &str) -> Option<usize> {
    let chars = Zeroizing::new(s.chars().collect::<Vec<char>>());
    let n = chars.len();
    if n < 4 {
        return None;
    }
    for unit in 1..=n / 2 {
        if (unit..n).all(|i| chars[i] == chars[i % unit]) {
            return Some(unit);
        }
    }
    None
}

fn has_sequence(s: &str, n: usize) -> bool {
    let chars = Zeroizing::new(s.chars().collect::<Vec<char>>());
    if chars.len() < n {
        return false;
    }
    for w in chars.windows(n) {
        let asc = w.windows(2).all(|p| p[1] as i32 - p[0] as i32 == 1);
        let desc = w.windows(2).all(|p| p[0] as i32 - p[1] as i32 == 1);
        if asc || desc {
            return true;
        }
    }
    false
}

fn has_repeat_run(s: &str, n: usize) -> bool {
    let mut run = 1usize;
    let mut prev: Option<char> = None;
    for c in s.chars() {
        if Some(c) == prev {
            run += 1;
            if run >= n {
                return true;
            }
        } else {
            run = 1;
            prev = Some(c);
        }
    }
    false
}

const COMMON_PASSWORDS: &[&str] = &[
    "123456",
    "123456789",
    "12345678",
    "12345",
    "1234567",
    "1234567890",
    "password",
    "password1",
    "password123",
    "qwerty",
    "qwerty123",
    "abc123",
    "111111",
    "123123",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "baseball",
    "football",
    "iloveyou",
    "trustno1",
    "sunshine",
    "princess",
    "master",
    "hello",
    "freedom",
    "whatever",
    "qazwsx",
    "1q2w3e4r",
    "1qaz2wsx",
    "zaq12wsx",
    "passw0rd",
    "p@ssword",
    "p@ssw0rd",
    "charlie",
    "michael",
    "shadow",
    "ashley",
    "bailey",
    "superman",
    "batman",
    "hunter2",
    "correcthorsebatterystaple",
    "summer",
    "winter",
    "spring",
    "autumn",
    "welcome123",
    "changeme",
    "secret",
    "test1234",
    "root",
    "toor",
    "default",
    "qwertyuiop",
    "asdfghjkl",
    "654321",
    "000000",
    "987654321",
    "chocolate",
    "cookie",
    "starwars",
    "pokemon",
    "minecraft",
    "roblox",
    "liverpool",
    "arsenal",
    "admin123",
    "pass1234",
    "qwerty1",
    "jordan",
    "harley",
    "ranger",
    "buster",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_is_deterministic_per_salt() {
        let salt = [7u8; SALT_LEN];
        let a =
            derive_kek("correct horse battery staple", &salt, &KdfParams::LEGACY).expect("kdf a");
        let b =
            derive_kek("correct horse battery staple", &salt, &KdfParams::LEGACY).expect("kdf b");
        assert_eq!(&*a, &*b);
        let c = derive_kek("wrong horse", &salt, &KdfParams::LEGACY).expect("kdf c");
        assert_ne!(&*a, &*c);
    }

    #[test]
    fn kdf_params_bounds() {
        assert!(KdfParams::LEGACY.check_bounds().is_ok());
        assert!(KdfParams {
            m_kib: 512 * 1024 * 1024,
            t: 3,
            p: 4
        }
        .check_bounds()
        .is_err());
        assert!(KdfParams {
            m_kib: 1024,
            t: 3,
            p: 4
        }
        .check_bounds()
        .is_err());
        assert!(KdfParams {
            m_kib: 65_536,
            t: 99,
            p: 4
        }
        .check_bounds()
        .is_err());
        assert!(!KdfParams::LEGACY.below_floor());
        assert!(KdfParams {
            m_kib: 19_456,
            t: 2,
            p: 1
        }
        .below_floor());
    }

    #[test]
    fn header_mac_binds_key_and_bytes() {
        let mk = random_bytes::<KEY_LEN>();
        let mac = header_mac(&mk, b"header-bytes");
        assert!(header_mac_verify(&mk, b"header-bytes", &mac));
        assert!(!header_mac_verify(&mk, b"header-bytes!", &mac));
        let other = random_bytes::<KEY_LEN>();
        assert!(!header_mac_verify(&other, b"header-bytes", &mac));
    }

    #[test]
    fn aead_round_trip_and_tamper_detection() {
        let key = random_bytes::<KEY_LEN>();
        let (nonce, ct) = encrypt(&key, b"top secret", b"aad").expect("encrypt");
        let pt = decrypt(&key, &nonce, &ct, b"aad").expect("decrypt");
        assert_eq!(&*pt, b"top secret");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(decrypt(&key, &nonce, &bad, b"aad").is_err());
        assert!(decrypt(&key, &nonce, &ct, b"other-aad").is_err());
    }

    #[test]
    fn wrap_unwrap_round_trip() {
        let salt = random_bytes::<SALT_LEN>();
        let kek = derive_kek("hunter2-but-longer", &salt, &KdfParams::LEGACY).expect("kdf");
        let mk = random_bytes::<KEY_LEN>();
        let (nonce, wrapped) = wrap_master_key(&kek, &mk, b"slot-password").expect("wrap");
        let back = unwrap_master_key(&kek, &nonce, &wrapped, b"slot-password").expect("unwrap");
        assert_eq!(back.expose(), &mk);
    }

    #[test]
    fn strength_scores() {
        assert_eq!(evaluate_strength("password").score, 0);
        assert!(evaluate_strength("X9$kQ!2mZp#8vL4n").score >= 3);
        assert!(evaluate_strength("abc").score <= 1);
    }

    // Bands: thresholds 36/56/80; score 0 (active) means
    // exactly "in the common list"; pattern passwords discount
    // bits instead of deducting score.
    #[test]
    fn strength_bands() {
        let empty = evaluate_strength("");
        assert_eq!(empty.score, 0);
        assert_eq!(empty.bits, 0.0);
        assert!(!empty.breached);

        let breached = evaluate_strength("password");
        assert!(breached.breached);
        assert_eq!(breached.score, 0);
        assert!(breached.bits <= 22.0);

        // 8 chars, no pattern, 41 bits -> Fair. (Not "hello123":
        // "hello" is in the common list, so that one is breached.)
        assert_eq!(evaluate_strength("zelda123").score, 2);
        // Sequence discounts bits below the Fair floor -> Weak.
        assert_eq!(evaluate_strength("abcdefgh").score, 1);
        // 77 bits -> Strong.
        assert_eq!(evaluate_strength("CorrectHorse1").score, 3);
        // 118 bits -> Excellent.
        assert_eq!(evaluate_strength("X9$kQ!2mZp#8vL4n").score, 4);
    }

    #[test]
    fn strength_penalty_never_raises_bits() {
        // "111": raw pool math is 3 * log2(10) ≈ 9.97 bits. The
        // pattern discount's 10-bit floor must not push the
        // reported bits ABOVE that raw value.
        let e = evaluate_strength("111");
        assert!(e.bits < 10.0, "bits: {}", e.bits);
        assert_eq!(e.score, 1);
    }

    // The breach rule is exact-match (+ the stripped
    // suffix), never substring — the Diceware list contains
    // "dragon"/"shadow"/"monkey"/"ninja", so a substring rule
    // would flag generated passphrases built from those words
    // as breached, and master-password validation would reject
    // the app's own generated passphrases.
    #[test]
    fn breach_rule_is_exact_not_substring() {
        // Whole-word common passwords and their suffixed
        // forms are still breached.
        assert!(evaluate_strength("password").breached);
        assert!(evaluate_strength("password123").breached);
        assert!(evaluate_strength("password2024!").breached);
        assert!(evaluate_strength("qwerty").breached);
        assert_eq!(evaluate_strength("password123").score, 0);
        // A longer password merely CONTAINING one is not.
        assert!(!evaluate_strength("dragonfly").breached);
        assert!(!evaluate_strength("mydragonpass1").breached);
        // ...but repeating one is: "passwordpassword" is just
        // "password" twice, and export validation rejects it.
        assert!(evaluate_strength("passwordpassword").breached);
        // Repetition past the old 512-byte cap is still breached.
        assert!(evaluate_strength(&"password".repeat(65)).breached);
        assert_eq!(evaluate_strength(&"password".repeat(65)).score, 0);
        // Periodic passwords are not Excellent however long.
        assert!(evaluate_strength(&"a".repeat(33)).score <= 1);
        assert!(evaluate_strength(&"abc".repeat(20)).score <= 2);
        assert_eq!(evaluate_strength("passwordpassword").score, 0);
        assert!(evaluate_strength("qwertyqwerty").breached);
        // A generated-style passphrase built from list words
        // (incl. "dragon"/"shadow"/"monkey"/"ninja") is not
        // breached and scores high enough to be a master
        // password.
        let pp = evaluate_strength("dragon-shadow-monkey-ninja-castle-river-7");
        assert!(!pp.breached);
        assert!(pp.score >= 2);
    }
}
