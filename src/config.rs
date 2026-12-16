//! The package's configuration section.

use laravel::config::Section;

/// The column type of `authenticatable_id`, which must match your users' keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// A big integer column, for integer keys.
    Int,
    /// A UUID column, for `Uuid` keys.
    Uuid,
    /// A string column, for ULIDs and other string keys.
    String,
}

/// The package's settings. Change them in `with_config` with
/// `config.section_mut::<TwoFactorConfig>()`.
#[derive(Debug, Clone, Section)]
pub struct TwoFactorConfig {
    /// Your application's name in authenticator apps. `None` uses `APP_NAME`.
    #[env("TWOFACTOR_ISSUER")]
    pub issuer: Option<String>,
    /// How many 30-second steps before and after the current one a code is still accepted, to
    /// allow for clock drift. Between 0 and 10.
    #[env("TWOFACTOR_WINDOW", default = 1)]
    pub window: u32,
    /// The column type of `authenticatable_id`: `int`, `uuid`, or `string`. Set it before the
    /// first `migrate`.
    #[env("TWOFACTOR_KEY_TYPE", default = "int")]
    pub key_type: String,
    /// Whether to register the challenge, password confirmation, and management routes.
    #[env("TWOFACTOR_ROUTES", default = true)]
    pub routes: bool,
    /// How many challenge attempts a pending login may make per minute.
    #[env("TWOFACTOR_CHALLENGE_LIMIT", default = 5)]
    pub challenge_limit: u32,
    /// How many seconds a pending login waits for its code.
    #[env("TWOFACTOR_CHALLENGE_TIMEOUT", default = 600)]
    pub challenge_timeout: i64,
    /// How many seconds a password confirmation lasts.
    #[env("TWOFACTOR_PASSWORD_TIMEOUT", default = 10800)]
    pub password_timeout: i64,
    /// The width and height of the QR code SVG, in pixels.
    #[section(default = 192)]
    pub qr_code_size: u32,
    /// Where the challenge and the password confirmation send users when no page was intended.
    #[section(default = "/")]
    pub home: String,
    /// Where a request without a pending login is sent: your login page.
    #[section(default = "/login")]
    pub login: String,
}

impl TwoFactorConfig {
    /// The issuer: `TWOFACTOR_ISSUER`, or else `APP_NAME`.
    #[must_use]
    pub fn issuer(&self) -> String {
        match &self.issuer {
            Some(issuer) if !issuer.trim().is_empty() => issuer.clone(),
            _ => laravel::config().app.name.clone(),
        }
    }

    /// The parsed key type, or `None` for a value that isn't `int`, `uuid`, or `string`.
    #[must_use]
    pub fn parsed_key_type(&self) -> Option<KeyType> {
        match self.key_type.as_str() {
            "int" => Some(KeyType::Int),
            "uuid" => Some(KeyType::Uuid),
            "string" => Some(KeyType::String),
            _ => None,
        }
    }

    /// The key type, falling back to `Int` for an invalid value, which `boot` rejects.
    pub(crate) fn key_type(&self) -> KeyType {
        self.parsed_key_type().unwrap_or(KeyType::Int)
    }

    /// Returns a description of the first invalid setting, if any.
    pub(crate) fn problem(&self) -> Option<String> {
        if self.parsed_key_type().is_none() {
            return Some(format!(
                "the key type `{}` isn't one of int, uuid, or string: set TWOFACTOR_KEY_TYPE to the type of your users' IDs",
                self.key_type
            ));
        }
        if self.window > 10 {
            return Some(format!(
                "the window {} isn't between 0 and 10: set TWOFACTOR_WINDOW to the number of 30-second steps to accept on either side, usually 1",
                self.window
            ));
        }
        if self.issuer().trim().is_empty() {
            return Some("the issuer is empty: set TWOFACTOR_ISSUER or APP_NAME to your application's name".to_owned());
        }
        if self.challenge_limit == 0 {
            return Some("TWOFACTOR_CHALLENGE_LIMIT must be at least 1".to_owned());
        }
        if self.challenge_timeout <= 0 || self.password_timeout <= 0 {
            return Some(
                "TWOFACTOR_CHALLENGE_TIMEOUT and TWOFACTOR_PASSWORD_TIMEOUT must be positive numbers of seconds"
                    .to_owned(),
            );
        }

        None
    }
}
