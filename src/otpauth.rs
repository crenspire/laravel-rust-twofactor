//! `otpauth://` URIs and recovery codes.

use std::fmt::Write as _;

use data_encoding::BASE32_NOPAD;

use crate::totp::{DIGITS, PERIOD, random};

/// How many recovery codes [`enable`](crate::enable) and
/// [`regenerate_recovery_codes`](crate::regenerate_recovery_codes) generate.
pub const RECOVERY_CODE_COUNT: usize = 8;

/// Returns the `otpauth://` URI of a TOTP account, as authenticator apps read it from a QR code.
/// Its label is `issuer:account`.
#[must_use]
pub fn otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
    let mut label = raw_url_encode(account);
    if !issuer.is_empty() {
        label = format!("{}:{label}", raw_url_encode(issuer));
    }
    let mut uri = format!("otpauth://totp/{label}?secret={secret}");
    if !issuer.is_empty() {
        let _ = write!(uri, "&issuer={}", raw_url_encode(issuer));
    }
    let _ = write!(uri, "&algorithm=SHA1&digits={DIGITS}&period={PERIOD}");

    uri
}

/// Percent-encodes every byte except unreserved characters, as RFC 3986 and PHP's `rawurlencode`
/// do, so spaces become `%20`.
fn raw_url_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }

    encoded
}

/// Returns [`RECOVERY_CODE_COUNT`] new random recovery codes, such as `f3kq7m2zxa-p4ub6wn5rc`.
///
/// # Errors
///
/// Fails when the operating system has no randomness to give.
pub fn generate_recovery_codes() -> laravel::Result<Vec<String>> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let mut bytes = [0_u8; 13];
            random(&mut bytes)?;
            let text = BASE32_NOPAD.encode(&bytes).to_ascii_lowercase();

            Ok(format!("{}-{}", &text[..10], &text[10..20]))
        })
        .collect()
}
