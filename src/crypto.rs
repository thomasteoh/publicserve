//! Key derivation, token hashing, data-key wrapping, chunked file encryption and
//! content capabilities. PRD section 10.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const KEY_VERSION: i64 = 1;

/// Keys derived from the master key with HKDF-SHA256.
#[derive(Clone)]
pub struct Keys {
    kek: [u8; 32],
    token: [u8; 32],
    cap: [u8; 32],
    audit: [u8; 32],
}

fn derive(master: &[u8; 32], label: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"publicserve"), master);
    let mut out = [0u8; 32];
    hk.expand(label.as_bytes(), &mut out).expect("32 bytes is a valid HKDF length");
    out
}

impl Keys {
    pub fn new(master: &[u8; 32]) -> Self {
        Keys {
            kek: derive(master, "publicserve/kek/v1"),
            token: derive(master, "publicserve/token/v1"),
            cap: derive(master, "publicserve/cap/v1"),
            audit: derive(master, "publicserve/audit/v1"),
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
// Layout: MAGIC (4) | nonce prefix (7) | chunks. Each chunk is up to CHUNK bytes
// of plaintext sealed with AES-256-GCM, so CHUNK + 16 bytes on disk. The nonce is
// prefix || counter (u32 BE) || last flag (0 or 1). The AAD is the storage key,
// which binds the ciphertext to where it's stored.

pub const MAGIC: &[u8; 4] = b"PSE1";
pub const CHUNK: usize = 64 * 1024;
pub const SEALED_CHUNK: usize = CHUNK + 16;
pub const HEADER: usize = 4 + 7;

pub struct FileCipher {
    cipher: Aes256Gcm,
    prefix: [u8; 7],
    aad: Vec<u8>,
}

impl FileCipher {
    fn nonce(&self, counter: u32, last: bool) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..7].copy_from_slice(&self.prefix);
        n[7..11].copy_from_slice(&counter.to_be_bytes());
        n[11] = last as u8;
        n
    }

    pub fn for_writing(dek: &[u8; 32], storage_key: &str) -> (Self, Vec<u8>) {
        let prefix = random_bytes::<7>();
        let header = [MAGIC.as_slice(), &prefix].concat();
        let fc = FileCipher {
            cipher: Aes256Gcm::new_from_slice(dek).expect("32-byte key"),
            prefix,
            aad: storage_key.as_bytes().to_vec(),
        };
        (fc, header)
    }

    pub fn for_reading(dek: &[u8; 32], storage_key: &str, header: &[u8]) -> anyhow::Result<Self> {
        if header.len() != HEADER || &header[..4] != MAGIC {
            bail!("not a PublicServe encrypted file");
        }
        Ok(FileCipher {
            cipher: Aes256Gcm::new_from_slice(dek).expect("32-byte key"),
            prefix: header[4..].try_into().expect("7 bytes"),
            aad: storage_key.as_bytes().to_vec(),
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
    if data.len() < HEADER + 16 {
        bail!("encrypted file is truncated");
    }
    let fc = FileCipher::for_reading(dek, storage_key, &data[..HEADER])?;
    let body = &data[HEADER..];
    let chunks: Vec<&[u8]> = body.chunks(SEALED_CHUNK).collect();
    let n = chunks.len();
    let mut out = Vec::with_capacity(body.len());
    for (i, c) in chunks.into_iter().enumerate() {
        out.extend(fc.open(i as u32, i + 1 == n, c)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dek_round_trips_and_binds_to_org() {
        let k = Keys::new(&[7u8; 32]);
        let w = k.new_wrapped_dek("org-a");
        assert!(k.unwrap_dek("org-a", &w).is_ok());
        assert!(k.unwrap_dek("org-b", &w).is_err());
        assert!(Keys::new(&[8u8; 32]).unwrap_dek("org-a", &w).is_err());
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

    #[test]
    fn file_encryption_detects_swap_and_truncation() {
        let dek = [1u8; 32];
        let data = vec![9u8; 2 * CHUNK + 5];
        let ct = encrypt_all(&dek, "v/x/0", &data);
        assert!(decrypt_all(&dek, "v/x/1", &ct).is_err(), "moved file must fail");
        let truncated = &ct[..HEADER + SEALED_CHUNK];
        assert!(decrypt_all(&dek, "v/x/0", truncated).is_err(), "dropping the last chunk must fail");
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
        let k = Keys::new(&[3u8; 32]);
        let cap = k.mint_cap("U1", "V1", 1000);
        assert_eq!(k.verify_cap(&cap, "V1", 999).as_deref(), Some("U1"));
        assert!(k.verify_cap(&cap, "V2", 999).is_none());
        assert!(k.verify_cap(&cap, "V1", 1001).is_none());
        let forged = cap.replacen("U1", "U2", 1);
        assert!(k.verify_cap(&forged, "V1", 999).is_none());
    }
}
