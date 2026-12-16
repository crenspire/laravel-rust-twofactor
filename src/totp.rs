//! RFC 6238 time-based one-time passwords, with HMAC-SHA1, 6 digits, and 30-second steps.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// The number of digits in a code.
pub const DIGITS: u32 = 6;

/// How long each code lasts, in seconds.
pub const PERIOD: i64 = 30;

/// The length of a generated secret before base32 encoding: 160 bits, as RFC 4226 recommends.
pub const SECRET_BYTES: usize = 20;

/// The error for a secret that isn't base32 text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The two-factor secret isn't valid base32.")]
pub struct InvalidSecret;

/// Returns a new random secret, base32 encoded without padding, as authenticator apps expect it.
///
/// # Errors
///
/// Fails when the operating system has no randomness to give.
pub fn generate_secret() -> laravel::Result<String> {
    let mut key = [0_u8; SECRET_BYTES];
    random(&mut key)?;

    Ok(BASE32_NOPAD.encode(&key))
}

pub(crate) fn random(bytes: &mut [u8]) -> laravel::Result<()> {
    getrandom::fill(bytes).map_err(|error| laravel::abort_with(500, format!("no randomness available: {error}")))
}

/// Returns the key that a base32 secret holds. It ignores case, spaces, dashes, and padding,
/// which people add when they type a secret by hand.
///
/// # Errors
///
/// Returns [`InvalidSecret`] when the secret isn't base32.
pub fn decode_secret(secret: &str) -> Result<Vec<u8>, InvalidSecret> {
    let normalized: String = secret
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '='))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    match BASE32_NOPAD.decode(normalized.as_bytes()) {
        Ok(key) if !key.is_empty() => Ok(key),
        _ => Err(InvalidSecret),
    }
}

/// Returns the RFC 4226 one-time password for `key` and `counter`, with `digits` digits (6 to 8),
/// computed with HMAC-SHA1.
#[must_use]
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(&counter.to_be_bytes());
    let sum = mac.finalize().into_bytes();

    let offset = usize::from(sum[sum.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([sum[offset], sum[offset + 1], sum[offset + 2], sum[offset + 3]]) & 0x7fff_ffff;

    format!("{:0width$}", value % 10_u32.pow(digits), width = digits as usize)
}

/// Returns the RFC 6238 time step that a Unix time in seconds falls in.
#[must_use]
pub const fn timestep(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(PERIOD)
}

/// Returns the code for `secret` at a Unix time in seconds, as an authenticator app shows it.
/// Tests use it to compute the code a user would type.
///
/// # Errors
///
/// Returns [`InvalidSecret`] when the secret isn't base32.
pub fn code_at(secret: &str, unix_seconds: i64) -> Result<String, InvalidSecret> {
    let key = decode_secret(secret)?;

    Ok(hotp(&key, timestep(unix_seconds) as u64, DIGITS))
}

/// Returns the time step within `window` steps of `now` whose code is `code`. Steps at or before
/// `after` are skipped, so a code can't be used twice. Every step in the window is computed and
/// compared in constant time.
pub(crate) fn match_timestep(key: &[u8], code: &str, now: i64, window: u32, after: Option<i64>) -> Option<i64> {
    let code = normalize_code(code);
    if code.len() != DIGITS as usize {
        return None;
    }

    let current = timestep(now);
    let mut matched = None;
    for offset in -i64::from(window)..=i64::from(window) {
        let step = current + offset;
        if step < 0 {
            continue;
        }
        let candidate = hotp(key, step as u64, DIGITS);
        let equal = bool::from(candidate.as_bytes().ct_eq(code.as_bytes()));
        if equal && after.is_none_or(|after| step > after) && matched.is_none() {
            matched = Some(step);
        }
    }

    matched
}

/// Removes the spaces and dashes people type in codes, such as `123 456`.
pub(crate) fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect::<String>()
        .trim()
        .to_owned()
}
