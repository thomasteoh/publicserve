//! Key derivation, token hashing, data-key wrapping, chunked file encryption and
//! content capabilities. PRD section 10.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Keys derived from one master key with HKDF-SHA256. `version` numbers the
/// master key: it increments each time the operator rotates it.
#[derive(Clone)]
pub struct Keys {
    pub version: i64,
    kek: [u8; 32],
    token: [u8; 32],
    cap: [u8; 32],
    audit: [u8; 32],
    mfa: [u8; 32],
}

fn derive(master: &[u8; 32], label: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"publicserve"), master);
    let mut out = [0u8; 32];
    hk.expand(label.as_bytes(), &mut out).expect("32 bytes is a valid HKDF length");
    out
}

impl Keys {
    pub fn new(master: &[u8; 32], version: i64) -> Self {
        Keys {
            version,
            kek: derive(master, "publicserve/kek/v1"),
            token: derive(master, "publicserve/token/v1"),
            cap: derive(master, "publicserve/cap/v1"),
            audit: derive(master, "publicserve/audit/v1"),
            mfa: derive(master, "publicserve/mfa/v1"),
        }
    }

    pub fn audit_mac(&self, prev: &[u8], body: &[u8]) -> Vec<u8> {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&self.audit).expect("any key length");
        m.update(prev);
        m.update(body);
        m.finalize().into_bytes().to_vec()
    }

    pub fn token_mac(&self, secret: &str) -> Vec<u8> {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&self.token).expect("any key length");
        m.update(secret.as_bytes());
        m.finalize().into_bytes().to_vec()
    }

    /// Generates a fresh org data key and returns it wrapped under the KEK.
    pub fn new_wrapped_dek(&self, org_id: &str) -> Vec<u8> {
        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);
        self.wrap(org_id, &dek)
    }

    fn wrap(&self, org_id: &str, dek: &[u8; 32]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(&self.kek).expect("32-byte key");
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek, aad: org_id.as_bytes() })
            .expect("encryption with a valid key cannot fail");
        [nonce.as_slice(), &ct].concat()
    }

    pub fn unwrap_dek(&self, org_id: &str, wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
        if wrapped.len() != 12 + 32 + 16 {
            bail!("wrapped key has the wrong length");
        }
        let cipher = Aes256Gcm::new_from_slice(&self.kek).expect("32-byte key");
        let pt = cipher
            .decrypt(Nonce::from_slice(&wrapped[..12]), Payload { msg: &wrapped[12..], aad: org_id.as_bytes() })
            .map_err(|_| anyhow!("org data key failed to unwrap. Wrong master key?"))?;
        pt.try_into().map_err(|_| anyhow!("unwrapped key has the wrong length"))
    }

    fn cap_mac(&self, user_id: &str, version_id: &str, expiry: i64) -> String {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&self.cap).expect("any key length");
        m.update(format!("cap|v1|{user_id}|{version_id}|{expiry}").as_bytes());
        URL_SAFE_NO_PAD.encode(&m.finalize().into_bytes()[..16])
    }

    /// `{userId}.{expiry}.{mac}`, valid for one version. PRD section 8.2.
    pub fn mint_cap(&self, user_id: &str, version_id: &str, expiry: i64) -> String {
        format!("{user_id}.{expiry}.{}", self.cap_mac(user_id, version_id, expiry))
    }

    /// Returns the user id if the capability is authentic and unexpired.
    pub fn verify_cap(&self, cap: &str, version_id: &str, now: i64) -> Option<String> {
        let mut parts = cap.splitn(3, '.');
        let (user_id, expiry, mac) = (parts.next()?, parts.next()?, parts.next()?);
        let expiry: i64 = expiry.parse().ok()?;
        if expiry < now {
            return None;
        }
        let expected = self.cap_mac(user_id, version_id, expiry);
        if bool::from(expected.as_bytes().ct_eq(mac.as_bytes())) { Some(user_id.to_string()) } else { None }
    }
}

/// Seals a small secret (such as source credentials) with an org data key.
/// `aad` binds it to where it's stored.
pub fn seal_blob(dek: &[u8; 32], aad: &str, plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(dek).expect("32-byte key");
    let nonce = random_bytes::<12>();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: aad.as_bytes() })
        .expect("encryption with a valid key cannot fail");
    [nonce.as_slice(), &ct].concat()
}

pub fn open_blob(dek: &[u8; 32], aad: &str, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    if sealed.len() < 12 + 16 {
        bail!("sealed value is truncated");
    }
    let cipher = Aes256Gcm::new_from_slice(dek).expect("32-byte key");
    cipher
        .decrypt(Nonce::from_slice(&sealed[..12]), Payload { msg: &sealed[12..], aad: aad.as_bytes() })
        .map_err(|_| anyhow!("sealed value failed to open"))
}

/// Audit and token keys from an earlier master key version.
#[derive(Clone)]
pub struct RetiredKeys {
    audit: [u8; 32],
    token: [u8; 32],
}

/// The current keys plus the audit and token keys of every earlier version, so
/// anything signed under an old master key still verifies after rotation. Org
/// data keys are all rewrapped during rotation, so only the current KEK exists.
/// Derefs to the current keys, which sign and wrap everything new.
#[derive(Clone)]
pub struct KeyRing {
    pub current: Keys,
    /// Retired versions' keys, and whether tokens and links made under them still work.
    retired: std::collections::HashMap<i64, (RetiredKeys, bool)>,
}

/// A `retired_keys` row: version, wrapped audit key, wrapped token key, and
/// whether tokens and links made under that version are still accepted.
pub type RetiredRow = (i64, Vec<u8>, Vec<u8>, bool);

/// Loads the key ring for the database's current key version. Refuses a master
/// key that doesn't match the one the instance recorded (`instance.key_check`).
pub async fn load_ring(pool: &sqlx::SqlitePool, master: &[u8; 32]) -> anyhow::Result<KeyRing> {
    let (version, check): (i64, Option<Vec<u8>>) =
        sqlx::query_as("SELECT key_version, key_check FROM instance WHERE id = 1").fetch_one(pool).await?;
    let retired: Vec<RetiredRow> =
        sqlx::query_as("SELECT version, audit_key_wrapped, token_key_wrapped, accept_tokens FROM retired_keys")
            .fetch_all(pool)
            .await?;
    let ring = KeyRing::load(master, version, &retired)?;
    if check.is_some_and(|c| !ct_eq(&c, &ring.key_check())) {
        bail!("PUBLICSERVE_MASTER_KEY isn't this instance's master key");
    }
    Ok(ring)
}

fn mac_with(key: &[u8; 32], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

impl Keys {
    /// Seals an authenticator secret for a user.
    pub fn seal_mfa(&self, user_id: &str, secret: &[u8]) -> Vec<u8> {
        seal_blob(&self.mfa, &format!("mfa:{user_id}"), secret)
    }

    pub fn open_mfa(&self, user_id: &str, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        open_blob(&self.mfa, &format!("mfa:{user_id}"), sealed)
    }

    /// A fingerprint of this version's keys, stored so a wrong master key is
    /// caught before anything is signed or wrapped with it.
    pub fn key_check(&self) -> Vec<u8> {
        mac_with(&self.audit, &[b"publicserve key check v1"])
    }

    pub fn retire(&self) -> RetiredKeys {
        RetiredKeys { audit: self.audit, token: self.token }
    }

    /// Wraps a retired version's keys under this version's KEK.
    pub fn wrap_retired(&self, version: i64, r: &RetiredKeys) -> (Vec<u8>, Vec<u8>) {
        (
            self.wrap(&format!("retired:audit:{version}"), &r.audit),
            self.wrap(&format!("retired:token:{version}"), &r.token),
        )
    }

    pub fn unwrap_retired(&self, version: i64, audit: &[u8], token: &[u8]) -> anyhow::Result<RetiredKeys> {
        Ok(RetiredKeys {
            audit: self.unwrap_dek(&format!("retired:audit:{version}"), audit)?,
            token: self.unwrap_dek(&format!("retired:token:{version}"), token)?,
        })
    }

    /// Rewraps an org data key from another key version into this one.
    pub fn rewrap_dek(&self, from: &Keys, org_id: &str, wrapped: &[u8]) -> anyhow::Result<Vec<u8>> {
        let dek = from.unwrap_dek(org_id, wrapped)?;
        Ok(self.wrap(org_id, &dek))
    }
}

impl KeyRing {
    pub fn load(current: &[u8; 32], version: i64, retired: &[RetiredRow]) -> anyhow::Result<Self> {
        let current = Keys::new(current, version);
        let mut map = std::collections::HashMap::new();
        for (v, a, t, accept) in retired {
            let r = current.unwrap_retired(*v, a, t).map_err(|_| {
                anyhow!("retired key {v} won't unwrap. Is PUBLICSERVE_MASTER_KEY the current master key?")
            })?;
            map.insert(*v, (r, *accept));
        }
        Ok(KeyRing { current, retired: map })
    }

    pub fn only(current: Keys) -> Self {
        KeyRing { current, retired: Default::default() }
    }

    pub fn audit_mac_for(&self, version: i64, prev: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        if version == self.current.version {
            return Some(self.current.audit_mac(prev, body));
        }
        self.retired.get(&version).map(|(r, _)| mac_with(&r.audit, &[prev, body]))
    }

    /// A recovery code's stored form: an HMAC bound to the user, under the audit
    /// key of the version it was made with. Audit keys are kept for good, so
    /// codes survive any rotation, and a copy of the database alone can't be
    /// searched for them.
    pub fn recovery_mac_for(&self, version: i64, user_id: &str, code: &str) -> Option<Vec<u8>> {
        let key =
            if version == self.current.version { &self.current.audit } else { &self.retired.get(&version)?.0.audit };
        Some(mac_with(key, &[b"recovery-code v1|", user_id.as_bytes(), b"|", code.as_bytes()]))
    }

    pub fn token_mac_for(&self, version: i64, secret: &str) -> Option<Vec<u8>> {
        if version == self.current.version {
            return Some(self.current.token_mac(secret));
        }
        // After a rotation for an exposed key, old tokens and links stop working.
        self.retired.get(&version).filter(|(_, accept)| *accept).map(|(r, _)| mac_with(&r.token, &[secret.as_bytes()]))
    }
}

impl std::ops::Deref for KeyRing {
    type Target = Keys;
    fn deref(&self) -> &Keys {
        &self.current
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// 32 random bytes, base64url. For session, login and CSRF tokens.
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

/// Random string over [a-z0-9], for API token prefixes and secrets.
pub fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..len).map(|_| CHARS[(rng.next_u32() as usize) % CHARS.len()] as char).collect()
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

// --- Chunked file encryption -------------------------------------------------
//
// Each chunk is up to CHUNK bytes of plaintext sealed with AES-256-GCM, so
// CHUNK + 16 bytes on disk. The nonce ends with the chunk counter (u32 BE) and a
// last-chunk flag, which stops chunks being reordered, dropped or appended. The
// AAD is the storage key, which binds the ciphertext to where it's stored.
//
// PSE2 (written now): MAGIC2 (4) | salt (32) | chunks. Each file has its own
// key, HKDF-SHA256 of the org data key with the salt and the storage key, so
// nonces never repeat under one key however many files an org publishes. The
// nonce is seven zero bytes, the counter and the flag.
//
// PSE1 (read only): MAGIC1 (4) | random nonce prefix (7) | chunks, every file
// under the org data key itself. Random 56-bit prefixes under one long-lived
// key collide too soon for busy orgs, which is why PSE2 replaced it.

pub const MAGIC1: &[u8; 4] = b"PSE1";
pub const MAGIC2: &[u8; 4] = b"PSE2";
pub const CHUNK: usize = 64 * 1024;
pub const SEALED_CHUNK: usize = CHUNK + 16;
const HEADER1: usize = 4 + 7;
const HEADER2: usize = 4 + 32;
/// The longest header any format has. Reading this many bytes is always enough
/// to tell the format and parse its header.
pub const MAX_HEADER: usize = HEADER2;

/// Header length for a file starting with `magic`, if it's one of ours.
pub fn header_len(magic: &[u8]) -> Option<usize> {
    match magic.get(..4)? {
        m if m == MAGIC2 => Some(HEADER2),
        m if m == MAGIC1 => Some(HEADER1),
        _ => None,
    }
}

/// Size on disk of a file of `plain` bytes, header included, in the current format.
pub fn sealed_size(plain: u64) -> u64 {
    let chunks = plain.div_ceil(CHUNK as u64).max(1);
    HEADER2 as u64 + plain + 16 * chunks
}

pub struct FileCipher {
    cipher: Aes256Gcm,
    prefix: [u8; 7],
    aad: Vec<u8>,
    header: usize,
}

fn file_key(dek: &[u8; 32], salt: &[u8], storage_key: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), dek);
    let mut out = [0u8; 32];
    hk.expand(format!("publicserve/file/v2|{storage_key}").as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

impl FileCipher {
    fn nonce(&self, counter: u32, last: bool) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..7].copy_from_slice(&self.prefix);
        n[7..11].copy_from_slice(&counter.to_be_bytes());
        n[11] = last as u8;
        n
    }

    /// The header length of the file this cipher reads or writes.
    pub fn header_len(&self) -> usize {
        self.header
    }

    pub fn for_writing(dek: &[u8; 32], storage_key: &str) -> (Self, Vec<u8>) {
        let salt = random_bytes::<32>();
        let header = [MAGIC2.as_slice(), &salt].concat();
        let fc = FileCipher {
            cipher: Aes256Gcm::new_from_slice(&file_key(dek, &salt, storage_key)).expect("32-byte key"),
            prefix: [0u8; 7],
            aad: storage_key.as_bytes().to_vec(),
            header: HEADER2,
        };
        (fc, header)
    }

    /// A cipher for a stored file, given at least its header (extra bytes are ignored).
    pub fn for_reading(dek: &[u8; 32], storage_key: &str, header: &[u8]) -> anyhow::Result<Self> {
        let len = header_len(header).context("not a PublicServe encrypted file")?;
        let header = header.get(..len).context("encrypted file header is truncated")?;
        let aad = storage_key.as_bytes().to_vec();
        Ok(if len == HEADER2 {
            FileCipher {
                cipher: Aes256Gcm::new_from_slice(&file_key(dek, &header[4..], storage_key)).expect("32-byte key"),
                prefix: [0u8; 7],
                aad,
                header: HEADER2,
            }
        } else {
            FileCipher {
                cipher: Aes256Gcm::new_from_slice(dek).expect("32-byte key"),
                prefix: header[4..].try_into().expect("7 bytes"),
                aad,
                header: HEADER1,
            }
        })
    }

    pub fn seal(&self, counter: u32, last: bool, chunk: &[u8]) -> Vec<u8> {
        self.cipher
            .encrypt(Nonce::from_slice(&self.nonce(counter, last)), Payload { msg: chunk, aad: &self.aad })
            .expect("encryption with a valid key cannot fail")
    }

    pub fn open(&self, counter: u32, last: bool, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.cipher
            .decrypt(Nonce::from_slice(&self.nonce(counter, last)), Payload { msg: sealed, aad: &self.aad })
            .map_err(|_| anyhow!("content chunk {counter} failed authentication"))
    }
}

/// Encrypts a whole buffer. Used by tests and small files.
pub fn encrypt_all(dek: &[u8; 32], storage_key: &str, data: &[u8]) -> Vec<u8> {
    let (fc, mut out) = FileCipher::for_writing(dek, storage_key);
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(CHUNK).collect() };
    let n = chunks.len();
    for (i, c) in chunks.into_iter().enumerate() {
        out.extend(fc.seal(i as u32, i + 1 == n, c));
    }
    out
}

pub fn decrypt_all(dek: &[u8; 32], storage_key: &str, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let fc = FileCipher::for_reading(dek, storage_key, data)?;
    if data.len() < fc.header_len() + 16 {
        bail!("encrypted file is truncated");
    }
    let body = &data[fc.header_len()..];
    let chunks: Vec<&[u8]> = body.chunks(SEALED_CHUNK).collect();
    let n = chunks.len();
    let mut out = Vec::with_capacity(body.len());
    for (i, c) in chunks.into_iter().enumerate() {
        out.extend(fc.open(i as u32, i + 1 == n, c)?);
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn dek_round_trips_and_binds_to_org() {
        let k = Keys::new(&[7u8; 32], 1);
        let w = k.new_wrapped_dek("org-a");
        assert!(k.unwrap_dek("org-a", &w).is_ok());
        assert!(k.unwrap_dek("org-b", &w).is_err());
        assert!(Keys::new(&[8u8; 32], 1).unwrap_dek("org-a", &w).is_err());
    }

    #[test]
    fn file_encryption_round_trips_across_chunk_boundaries() {
        let dek = [1u8; 32];
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let ct = encrypt_all(&dek, "v/x/0", &data);
            assert_eq!(decrypt_all(&dek, "v/x/0", &ct).unwrap(), data, "len {len}");
        }
    }

    /// A file in the old PSE1 format, as earlier releases wrote it.
    pub(crate) fn encrypt_pse1(dek: &[u8; 32], storage_key: &str, data: &[u8]) -> Vec<u8> {
        let prefix = random_bytes::<7>();
        let fc = FileCipher {
            cipher: Aes256Gcm::new_from_slice(dek).unwrap(),
            prefix,
            aad: storage_key.as_bytes().to_vec(),
            header: HEADER1,
        };
        let mut out = [MAGIC1.as_slice(), &prefix].concat();
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(CHUNK).collect() };
        let n = chunks.len();
        for (i, c) in chunks.into_iter().enumerate() {
            out.extend(fc.seal(i as u32, i + 1 == n, c));
        }
        out
    }

    #[test]
    fn new_files_get_their_own_keys_and_old_files_still_read() {
        let dek = [1u8; 32];
        let data = vec![7u8; CHUNK + 3];
        let a = encrypt_all(&dek, "v/x/0", &data);
        let b = encrypt_all(&dek, "v/x/0", &data);
        assert_eq!(&a[..4], b"PSE2");
        assert_eq!(a.len() as u64, sealed_size(data.len() as u64));
        assert_ne!(a[HEADER2..], b[HEADER2..], "same key, same plaintext, different file keys");
        // A PSE2 header with a different salt can't open another file's chunks.
        let mut spliced = b[..HEADER2].to_vec();
        spliced.extend_from_slice(&a[HEADER2..]);
        assert!(decrypt_all(&dek, "v/x/0", &spliced).is_err());
        for len in [0, 5, CHUNK, 2 * CHUNK + 1] {
            let old: Vec<u8> = (0..len).map(|i| (i % 7) as u8).collect();
            let ct = encrypt_pse1(&dek, "v/y/0", &old);
            assert_eq!(decrypt_all(&dek, "v/y/0", &ct).unwrap(), old, "PSE1 len {len}");
        }
    }

    #[test]
    fn file_encryption_detects_swap_and_truncation() {
        let dek = [1u8; 32];
        let data = vec![9u8; 2 * CHUNK + 5];
        let ct = encrypt_all(&dek, "v/x/0", &data);
        assert!(decrypt_all(&dek, "v/x/1", &ct).is_err(), "moved file must fail");
        let truncated = &ct[..HEADER2 + SEALED_CHUNK];
        assert!(decrypt_all(&dek, "v/x/0", truncated).is_err(), "dropping the last chunk must fail");
    }

    #[test]
    fn retired_keys_keep_old_signatures_verifiable() {
        let v1 = Keys::new(&[1u8; 32], 1);
        let v2 = Keys::new(&[2u8; 32], 2);
        let (a, t) = v2.wrap_retired(1, &v1.retire());
        let ring = KeyRing::load(&[2u8; 32], 2, &[(1, a.clone(), t.clone(), true)]).unwrap();
        assert_eq!(ring.audit_mac_for(1, b"p", b"b").unwrap(), v1.audit_mac(b"p", b"b"));
        assert_eq!(ring.token_mac_for(1, "s").unwrap(), v1.token_mac("s"));
        assert_eq!(ring.token_mac_for(2, "s").unwrap(), v2.token_mac("s"));
        assert!(ring.token_mac_for(3, "s").is_none());
        let revoked = KeyRing::load(&[2u8; 32], 2, &[(1, a.clone(), t.clone(), false)]).unwrap();
        assert!(revoked.token_mac_for(1, "s").is_none(), "revoked versions sign no tokens");
        assert!(revoked.audit_mac_for(1, b"p", b"b").is_some(), "but history still verifies");
        assert!(KeyRing::load(&[9u8; 32], 2, &[(1, a, t, true)]).is_err(), "wrong master key is refused");
        let w = v1.new_wrapped_dek("org");
        let rw = v2.rewrap_dek(&v1, "org", &w).unwrap();
        assert!(v2.unwrap_dek("org", &rw).is_ok());
    }

    #[test]
    fn blobs_bind_to_their_aad() {
        let dek = [4u8; 32];
        let sealed = seal_blob(&dek, "source:A", b"secret");
        assert_eq!(open_blob(&dek, "source:A", &sealed).unwrap(), b"secret");
        assert!(open_blob(&dek, "source:B", &sealed).is_err());
    }

    #[test]
    fn capabilities_bind_user_version_and_expiry() {
        let k = Keys::new(&[3u8; 32], 1);
        let cap = k.mint_cap("U1", "V1", 1000);
        assert_eq!(k.verify_cap(&cap, "V1", 999).as_deref(), Some("U1"));
        assert!(k.verify_cap(&cap, "V2", 999).is_none());
        assert!(k.verify_cap(&cap, "V1", 1001).is_none());
        let forged = cap.replacen("U1", "U2", 1);
        assert!(k.verify_cap(&forged, "V1", 999).is_none());
    }
}
