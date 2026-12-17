//! Two-factor authentication for [Laravel Rust](https://github.com/laravel/rust-framework), in
//! the spirit of Laravel Fortify's: codes from an authenticator app (TOTP, RFC 6238), single-use
//! recovery codes, a login challenge after the password, and a password confirmation middleware.
//!
//! Secrets and recovery codes are stored encrypted with the application's key in the
//! `two_factor_authentications` table, keyed polymorphically by the user, so the `users` table
//! needs no new columns:
//!
//! ```no_run
//! # async fn example<U: laravel::model::Model>(user: U, code: &str) -> laravel::Result<()> {
//! let setup = crenspire_twofactor::enable(&user, "taylor@example.com").await?; // show setup.qr_code_svg()
//! let confirmed = crenspire_twofactor::confirm(&user, code).await?; // the first code turns it on
//! let valid = crenspire_twofactor::verify(&user, code).await?; // later codes
//! # Ok(()) }
//! ```
//!
//! Register [`TwoFactorServiceProvider`] with your user type in `src/app.rs`:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(crenspire_twofactor::TwoFactorServiceProvider::<User>::new());
//! })
//! ```
//!
//! This crate targets Laravel Rust 0.4, which is in beta, and may need changes when the framework
//! releases breaking changes.

#![warn(missing_docs)]

mod challenge;
mod config;
mod events;
mod otpauth;
mod password;
mod qrcode;
mod routes;
mod store;
mod totp;

use std::marker::PhantomData;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use crate::challenge::{
    CHALLENGE_PATH, ChallengeForm, TwoFactorUser, challenge, challenge_response, has_pending_challenge, show_challenge,
    store_challenge,
};
pub use crate::config::{KeyType, TwoFactorConfig};
pub use crate::events::{
    ChallengeFailed, ChallengePassed, Confirmed, Disabled, Enabled, RecoveryCodeUsed, RecoveryCodesRegenerated,
};
pub use crate::otpauth::{RECOVERY_CODE_COUNT, generate_recovery_codes, otpauth_uri};
pub use crate::password::{
    CONFIRM_PASSWORD_PATH, ConfirmPasswordForm, confirm_password, password_confirmed_within, require_password,
    show_confirm_password, store_confirm_password,
};
pub use crate::qrcode::{QrCodeTooLong, qr_code_svg};
pub use crate::routes::{
    ConfirmForm, destroy, routes, show_qr_code, show_recovery_codes, show_secret_key, store_confirmation, store_enable,
    store_recovery_codes,
};
pub use crate::store::{
    Credential, Labeled, Setup, TABLE, TwoFactorError, confirm, disable, enable, find, is_enabled, recovery_codes,
    regenerate_recovery_codes, setup_of, use_recovery_code, verify,
};
pub use crate::totp::{
    DIGITS, InvalidSecret, PERIOD, SECRET_BYTES, code_at, decode_secret, generate_secret, hotp, timestep,
};

laravel::db::migrations!(fn migrations = "database/migrations");

/// The package's service provider, for your user type `U`, which the login challenge logs in and
/// the management routes act for. `U` labels its account in authenticator apps with [`Labeled`]:
///
/// ```ignore
/// impl crenspire_twofactor::Labeled for User {
///     fn two_factor_label(&self) -> String {
///         self.email.clone()
///     }
/// }
/// ```
pub struct TwoFactorServiceProvider<U>(PhantomData<fn() -> U>);

impl<U> TwoFactorServiceProvider<U> {
    /// Returns the provider.
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for TwoFactorServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: TwoFactorUser + Labeled> ServiceProvider for TwoFactorServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.views().namespace("twofactor", laravel::embed!("resources/views"));
        if app.config().section::<TwoFactorConfig>().routes {
            app.routing().web(routes::<U>);
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if let Some(problem) = app.config().section::<TwoFactorConfig>().problem() {
            return Err(laravel::abort_with(500, format!("twofactor: {problem}")));
        }

        Ok(())
    }
}
