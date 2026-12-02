//! Authenticator-app second factor (TOTP, RFC 6238) and recovery codes.

use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::crypto::random_bytes;

pub const STEP_SECS: u64 = 30;
pub const RECOVERY_CODES: usize = 10;

pub fn new_secret() -> [u8; 20] {
    random_bytes::<20>()
}

pub fn base32(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// The URI authenticator apps read from the QR code.
pub fn otpauth_uri(secret: &[u8], account: &str, issuer: &str) -> String {
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20");
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period={STEP_SECS}",
        enc(issuer),
        enc(account),
        base32(secret),
        enc(issuer)
    )
}

/// The 6-digit code for a time step (RFC 4226 dynamic truncation).
pub fn code_at(secret: &[u8], step: u64) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[offset] & 0x7f, h[offset + 1], h[offset + 2], h[offset + 3]]);
    bin % 1_000_000
}

/// Checks a code against the current step and one either side, for clock
/// drift. Returns the matching step, which must be later than `last_step` so a
/// code can't be used twice.
pub fn verify(secret: &[u8], code: &str, now: u64, last_step: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let now_step = now / STEP_SECS;
    [now_step.saturating_sub(1), now_step, now_step + 1].into_iter().find(|&step| {
        step > last_step && crate::crypto::ct_eq(&code_at(secret, step).to_be_bytes(), &want.to_be_bytes())
    })
}

pub fn qr_svg(data: &str) -> String {
    match qrcode::QrCode::new(data.as_bytes()) {
        Ok(code) => code.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).quiet_zone(true).build(),
        Err(_) => String::new(),
    }
}

/// Ten one-time recovery codes like `k7mq-3xd9-p2wa`: twelve characters from
/// 32 that are hard to confuse, about 60 bits each.
pub fn new_recovery_codes() -> Vec<String> {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    (0..RECOVERY_CODES)
        .map(|_| {
            let raw: String = random_bytes::<12>().iter().map(|b| ALPHABET[(*b as usize) % 32] as char).collect();
            format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..])
        })
        .collect()
}

/// Recovery codes are compared without case, spaces or the hyphen.
pub fn normalise_recovery(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA-1, truncated to 6 digits.
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59 / 30), 287082);
        assert_eq!(code_at(secret, 1111111109 / 30), 81804);
        assert_eq!(code_at(secret, 1234567890 / 30), 5924);
        assert_eq!(code_at(secret, 2000000000 / 30), 279037);
    }

    #[test]
    fn codes_work_once_and_allow_small_drift() {
        let secret = new_secret();
        let now = 1_800_000_000u64;
        let code = format!("{:06}", code_at(&secret, now / 30));
        let step = verify(&secret, &code, now, 0).unwrap();
        assert!(verify(&secret, &code, now, step).is_none(), "replay refused");
        let drift = format!("{:06}", code_at(&secret, now / 30 - 1));
        assert!(verify(&secret, &drift, now, 0).is_some());
        let stale = format!("{:06}", code_at(&secret, now / 30 - 3));
        assert!(verify(&secret, &stale, now, 0).is_none());
        assert!(verify(&secret, "12345", now, 0).is_none());
    }

    #[test]
    fn recovery_codes_look_right() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert!(codes.iter().all(|c| c.len() == 14 && c.as_bytes()[4] == b'-' && c.as_bytes()[9] == b'-'));
        assert_eq!(normalise_recovery(" K7MQ-3XD9 "), "k7mq3xd9");
    }
}
