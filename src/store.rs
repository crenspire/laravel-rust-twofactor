//! The `two_factor_authentications` table: enabling, confirming, verifying, and disabling.

use std::fmt;

use laravel::db::{self, Condition, col, values};
use laravel::errors::Status;
use laravel::model::Model;
use laravel::time::Timestamp;
use subtle::ConstantTimeEq;

use crate::config::{KeyType, TwoFactorConfig};
use crate::events::{Confirmed, Disabled, Enabled, RecoveryCodeUsed, RecoveryCodesRegenerated};
use crate::otpauth::{generate_recovery_codes, otpauth_uri};
use crate::qrcode::{QrCodeTooLong, qr_code_svg};
use crate::totp::{decode_secret, generate_secret, match_timestep};

/// The table the package stores secrets and recovery codes in.
pub const TABLE: &str = "two_factor_authentications";

/// An error that a user can cause, such as confirming two-factor authentication that was never
/// enabled. It renders with its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Status)]
pub enum TwoFactorError {
    /// The model has no two-factor authentication, or, for [`confirm`], no pending setup.
    #[error("Two-factor authentication isn't enabled.")]
    #[status(409)]
    NotEnabled,
    /// [`enable`] was called for a model whose two-factor authentication is confirmed. Disable it
    /// first to start over.
    #[error("Two-factor authentication is already enabled.")]
    #[status(409)]
    AlreadyEnabled,
}

/// A model's row of the `two_factor_authentications` table, decrypted.
#[derive(Clone)]
pub struct Credential {
    /// The row's ID.
    pub id: i64,
    /// The base32 TOTP secret.
    pub secret: String,
    /// The unused recovery codes.
    pub recovery_codes: Vec<String>,
    /// When the user confirmed the secret with a code, or `None` while two-factor authentication
    /// is still being set up.
    pub confirmed_at: Option<Timestamp>,
    /// The time step of the last accepted code, so it can't be used again.
    pub last_used_timestep: Option<i64>,
}

impl Credential {
    /// Whether the user confirmed the secret, which means two-factor authentication is on.
    #[must_use]
    pub const fn confirmed(&self) -> bool {
        self.confirmed_at.is_some()
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credential")
            .field("id", &self.id)
            .field("secret", &"[redacted]")
            .field("recovery_codes", &"[redacted]")
            .field("confirmed_at", &self.confirmed_at)
            .field("last_used_timestep", &self.last_used_timestep)
            .finish()
    }
}

/// The columns of a row as the database holds them, encrypted.
#[derive(db::FromRow)]
struct Row {
    id: i64,
    secret: String,
    recovery_codes: Option<String>,
    confirmed_at: Option<Timestamp>,
    last_used_timestep: Option<i64>,
}

impl Row {
    fn decrypt(self) -> laravel::Result<Credential> {
        Ok(Credential {
            id: self.id,
            secret: laravel::crypt::decrypt_string(&self.secret)?,
            recovery_codes: match &self.recovery_codes {
                Some(codes) => laravel::crypt::decrypt(codes)?,
                None => Vec::new(),
            },
            confirmed_at: self.confirmed_at,
            last_used_timestep: self.last_used_timestep,
        })
    }
}

/// What a user needs to add the account to an authenticator app: the QR code, and the secret for
/// typing it in by hand.
#[derive(Clone)]
pub struct Setup {
    /// The base32 secret.
    pub secret: String,
    /// The `otpauth://` URI that the QR code holds.
    pub uri: String,
    /// The recovery codes. Ask the user to store them somewhere safe.
    pub recovery_codes: Vec<String>,
    qr_code_size: u32,
}

impl Setup {
    /// Returns an SVG image of a QR code holding [`uri`](Self::uri). Render it as HTML without
    /// escaping.
    ///
    /// # Errors
    ///
    /// Returns [`QrCodeTooLong`] when the URI doesn't fit a QR code, which takes an issuer and
    /// account name of thousands of characters.
    pub fn qr_code_svg(&self) -> Result<String, QrCodeTooLong> {
        qr_code_svg(&self.uri, self.qr_code_size)
    }
}

impl fmt::Debug for Setup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Setup")
            .field("uri", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Implemented by models that name their account in authenticator apps, such as by email
/// address. [`enable`] and [`setup_of`] take the label as an argument, so this trait is a
/// convenience for your own code.
pub trait Labeled {
    /// The account's name in authenticator apps.
    fn two_factor_label(&self) -> String;
}

pub(crate) fn settings() -> TwoFactorConfig {
    laravel::config().section::<TwoFactorConfig>().clone()
}

/// The condition that matches `model`'s row.
fn owner<M: Model>(model: &M) -> Condition {
    let key = M::META.key.get(model).clone();
    let id = match settings().key_type() {
        KeyType::String => col("authenticatable_id").eq(key.to_string()),
        _ => col("authenticatable_id").eq(key),
    };

    col("authenticatable_type").eq(M::META.morph) & id
}

fn rows<M: Model>(model: &M) -> db::Builder {
    db::table(TABLE).filter(owner(model))
}

const COLUMNS: [&str; 5] = ["id", "secret", "recovery_codes", "confirmed_at", "last_used_timestep"];

/// Returns `model`'s credential, or `None` if it never enabled two-factor authentication.
///
/// # Errors
///
/// Fails when the query fails or no key decrypts the row.
pub async fn find<M: Model>(model: &M) -> laravel::Result<Option<Credential>> {
    let row: Option<Row> = rows(model).select(COLUMNS).first().await?;

    row.map(Row::decrypt).transpose()
}

/// Whether `model` has confirmed two-factor authentication, so logging in needs a code.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn is_enabled<M: Model>(model: &M) -> laravel::Result<bool> {
    Ok(find(model).await?.is_some_and(|credential| credential.confirmed()))
}

/// Gives `model` a new secret and new recovery codes, and returns what the user needs to add the
/// account to an authenticator app, labeled `label` (such as their email address). Two-factor
/// authentication stays off until [`confirm`] accepts a code from the app. Calling `enable`
/// again before then starts over with a new secret.
///
/// # Errors
///
/// Returns [`TwoFactorError::AlreadyEnabled`] once two-factor authentication is confirmed, and
/// fails when the database or the encrypter fails.
pub async fn enable<M: Model>(model: &M, label: &str) -> laravel::Result<Setup> {
    let secret = generate_secret()?;
    let codes = generate_recovery_codes()?;
    let encrypted_secret = laravel::crypt::encrypt_string(&secret)?;
    let encrypted_codes = laravel::crypt::encrypt(&codes)?;

    db::transaction(async |_| {
        let existing: Option<Row> = rows(model).select(COLUMNS).lock_for_update().first().await?;
        match existing {
            Some(row) if row.confirmed_at.is_some() => Err(TwoFactorError::AlreadyEnabled.into()),
            Some(row) => {
                db::table(TABLE)
                    .filter(col("id").eq(row.id))
                    .update(values! {
                        secret: encrypted_secret.clone(),
                        recovery_codes: encrypted_codes.clone(),
                        confirmed_at: None::<Timestamp>,
                        last_used_timestep: None::<i64>,
                        updated_at: laravel::now().timestamp(),
                    })
                    .await?;
                Ok(())
            }
            None => insert(model, encrypted_secret.clone(), encrypted_codes.clone()).await,
        }
    })
    .await?;

    Enabled { model: model.clone() }.dispatch().await?;

    Ok(setup_for(label, secret, codes))
}

async fn insert<M: Model>(model: &M, secret: String, codes: String) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    let key = M::META.key.get(model).clone();
    let table = db::table(TABLE);
    match settings().key_type() {
        KeyType::String => {
            table
                .insert(values! {
                    authenticatable_type: M::META.morph,
                    authenticatable_id: key.to_string(),
                    secret: secret,
                    recovery_codes: codes,
                    created_at: now,
                    updated_at: now,
                })
                .await?;
        }
        _ => {
            table
                .insert(values! {
                    authenticatable_type: M::META.morph,
                    authenticatable_id: key,
                    secret: secret,
                    recovery_codes: codes,
                    created_at: now,
                    updated_at: now,
                })
                .await?;
        }
    }

    Ok(())
}

/// Returns the setup of `model`'s secret again, such as to show the QR code on a page the user
/// reloads before confirming.
///
/// # Errors
///
/// Returns [`TwoFactorError::NotEnabled`] if `model` has no secret.
pub async fn setup_of<M: Model>(model: &M, label: &str) -> laravel::Result<Setup> {
    let credential = find(model).await?.ok_or(TwoFactorError::NotEnabled)?;

    Ok(setup_for(label, credential.secret, credential.recovery_codes))
}

fn setup_for(label: &str, secret: String, recovery_codes: Vec<String>) -> Setup {
    let config = settings();

    Setup {
        uri: otpauth_uri(&config.issuer(), label, &secret),
        secret,
        recovery_codes,
        qr_code_size: config.qr_code_size,
    }
}

/// Turns on `model`'s two-factor authentication when `code` is the current code of the secret
/// that [`enable`] gave it, and returns whether it was. Returns `true` without checking the code
/// again if `model` already confirmed it.
///
/// # Errors
///
/// Returns [`TwoFactorError::NotEnabled`] if `model` has no secret.
pub async fn confirm<M: Model>(model: &M, code: &str) -> laravel::Result<bool> {
    let credential = find(model).await?.ok_or(TwoFactorError::NotEnabled)?;
    if credential.confirmed() {
        return Ok(true);
    }

    let key = decode_secret(&credential.secret)?;
    let now = laravel::now().timestamp();
    let Some(step) = match_timestep(&key, code, now.as_second(), settings().window, None) else {
        return Ok(false);
    };

    let confirmed = db::table(TABLE)
        .filter(col("id").eq(credential.id) & col("confirmed_at").is_null())
        .update(values! { confirmed_at: now, last_used_timestep: step, updated_at: now })
        .await?;
    if confirmed == 0 {
        return Ok(false);
    }

    Confirmed { model: model.clone() }.dispatch().await?;

    Ok(true)
}

/// Whether `code` is a current code of `model`'s confirmed secret. A code is accepted within the
/// configured window of 30-second steps, and only once: after `verify` accepts a code, neither it
/// nor any earlier code is accepted again. Returns `false` for a model without confirmed
/// two-factor authentication.
///
/// # Errors
///
/// Fails when the database fails or no key decrypts the row.
pub async fn verify<M: Model>(model: &M, code: &str) -> laravel::Result<bool> {
    let Some(credential) = find(model).await?.filter(Credential::confirmed) else {
        return Ok(false);
    };

    let key = decode_secret(&credential.secret)?;
    let now = laravel::now().timestamp();
    let Some(step) = match_timestep(
        &key,
        code,
        now.as_second(),
        settings().window,
        credential.last_used_timestep,
    ) else {
        return Ok(false);
    };

    // Two requests with the same code race to record its step: only the first update matches.
    let updated = db::table(TABLE)
        .filter(
            col("id").eq(credential.id) & (col("last_used_timestep").is_null() | col("last_used_timestep").lt(step)),
        )
        .update(values! { last_used_timestep: step, updated_at: now })
        .await?;

    Ok(updated > 0)
}

/// Whether `code` is one of `model`'s unused recovery codes. Removes the code it accepts, so each
/// code works once. Ignores case and surrounding spaces, and returns `false` for a model without
/// confirmed two-factor authentication.
///
/// # Errors
///
/// Fails when the database or the encrypter fails.
pub async fn use_recovery_code<M: Model>(model: &M, code: &str) -> laravel::Result<bool> {
    let code = code.trim().to_ascii_lowercase();
    if code.is_empty() {
        return Ok(false);
    }

    let remaining = db::transaction(async |_| {
        let row: Option<Row> = rows(model).select(COLUMNS).lock_for_update().first().await?;
        let Some(credential) = row.map(Row::decrypt).transpose()?.filter(Credential::confirmed) else {
            return Ok(None);
        };

        let mut matched = None;
        for (i, stored) in credential.recovery_codes.iter().enumerate() {
            if bool::from(stored.as_bytes().ct_eq(code.as_bytes())) && matched.is_none() {
                matched = Some(i);
            }
        }
        let Some(index) = matched else {
            return Ok(None);
        };

        let mut left = credential.recovery_codes;
        left.remove(index);
        db::table(TABLE)
            .filter(col("id").eq(credential.id))
            .update(values! {
                recovery_codes: laravel::crypt::encrypt(&left)?,
                updated_at: laravel::now().timestamp(),
            })
            .await?;

        Ok(Some(left.len()))
    })
    .await?;

    let Some(remaining) = remaining else {
        return Ok(false);
    };
    RecoveryCodeUsed {
        model: model.clone(),
        remaining,
    }
    .dispatch()
    .await?;

    Ok(true)
}

/// Returns `model`'s unused recovery codes.
///
/// # Errors
///
/// Returns [`TwoFactorError::NotEnabled`] if `model` has no secret.
pub async fn recovery_codes<M: Model>(model: &M) -> laravel::Result<Vec<String>> {
    Ok(find(model).await?.ok_or(TwoFactorError::NotEnabled)?.recovery_codes)
}

/// Replaces `model`'s recovery codes with [`RECOVERY_CODE_COUNT`](crate::RECOVERY_CODE_COUNT) new
/// ones and returns them.
///
/// # Errors
///
/// Returns [`TwoFactorError::NotEnabled`] if `model` has no secret.
pub async fn regenerate_recovery_codes<M: Model>(model: &M) -> laravel::Result<Vec<String>> {
    let codes = generate_recovery_codes()?;
    let updated = rows(model)
        .update(values! {
            recovery_codes: laravel::crypt::encrypt(&codes)?,
            updated_at: laravel::now().timestamp(),
        })
        .await?;
    if updated == 0 {
        return Err(TwoFactorError::NotEnabled.into());
    }

    RecoveryCodesRegenerated { model: model.clone() }.dispatch().await?;

    Ok(codes)
}

/// Removes `model`'s secret and recovery codes, which turns two-factor authentication off.
/// Disabling a model without it does nothing.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn disable<M: Model>(model: &M) -> laravel::Result<()> {
    if rows(model).delete().await? > 0 {
        Disabled { model: model.clone() }.dispatch().await?;
    }

    Ok(())
}
