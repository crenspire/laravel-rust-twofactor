//! The login challenge: after the password, a code or a recovery code.

use std::time::Duration;

use laravel::auth::{Auth, Authenticatable};
use laravel::config::Section;
use laravel::model::Model;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::{InvalidInput, ValidRequest};
use serde_json::json;

use crate::config::TwoFactorConfig;
use crate::events::{ChallengeFailed, ChallengePassed};
use crate::store::{is_enabled, use_recovery_code, verify};
use crate::totp::normalize_code;

/// The path of the challenge page and form.
pub const CHALLENGE_PATH: &str = "/two-factor-challenge";

// Session keys of a login waiting for its code, the same as the Go package's.
const PENDING_ID: &str = "twofactor_login_id";
const PENDING_REMEMBER: &str = "twofactor_login_remember";
const PENDING_AT: &str = "twofactor_login_at";

const INVALID_CODE: &str = "The provided two factor authentication code was invalid.";
const INVALID_RECOVERY_CODE: &str = "The provided two factor recovery code was invalid.";
const MISSING_CODE: &str = "Please enter your authentication code or a recovery code.";

/// A user type that the login challenge can log in: a model whose authentication ID is its key,
/// as `model::Users` requires. Every such model implements it.
pub trait TwoFactorUser: Model + Authenticatable<Id = <Self as Model>::Key> {}

impl<U> TwoFactorUser for U where U: Model + Authenticatable<Id = <U as Model>::Key> {}

/// Starts the login challenge for `user`, who entered the right password, when they have
/// two-factor authentication, and returns whether it did. Instead of logging them in, it
/// remembers them in the session until they enter a code at [`CHALLENGE_PATH`], which then logs
/// them in with `remember`. Call it between `auth.validate` and `auth.login`:
///
/// ```no_run
/// # use laravel::auth::Auth;
/// # use laravel::prelude::*;
/// # #[laravel::model::model] #[derive(laravel::auth::Authenticatable)]
/// # pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
/// # #[laravel::input] #[validate(anyone)] pub struct Login { email: String, password: laravel::hash::Password, #[serde(default)] remember: bool }
/// pub async fn login(auth: Auth<User>, session: Session, form: Valid<Login>) -> laravel::Result<Response> {
///     let Some(user) = auth.validate(&form.email, &form.password).await? else {
///         laravel::validation::invalid!(email => "These credentials do not match our records.");
///     };
///
///     if crenspire_twofactor::challenge(&session, &user, form.remember).await? {
///         return Ok(Redirect::to(crenspire_twofactor::CHALLENGE_PATH).into_response());
///     }
///
///     auth.login(&user).remember(form.remember).await?;
///
///     Ok(Redirect::to("/dashboard").into_response())
/// }
/// ```
///
/// # Errors
///
/// Fails when the database fails.
pub async fn challenge<U: TwoFactorUser>(session: &Session, user: &U, remember: bool) -> laravel::Result<bool> {
    if !is_enabled(user).await? {
        return Ok(false);
    }

    session.put(PENDING_ID, user.auth_id());
    session.put(PENDING_REMEMBER, remember);
    session.put(PENDING_AT, laravel::now().timestamp().as_second());

    Ok(true)
}

/// Sends a browser to the challenge page, and tells a JSON client `{"two_factor": true}`, as
/// Fortify does, so it shows its own form.
#[must_use]
pub fn challenge_response(request: &Request) -> Response {
    if request.wants_json() {
        Json(json!({ "two_factor": true })).into_response()
    } else {
        Redirect::to(CHALLENGE_PATH).into_response()
    }
}

/// Whether the session holds a login waiting for its code that hasn't timed out.
#[must_use]
pub fn has_pending_challenge(session: &Session) -> bool {
    pending::<serde_json::Value>(session).is_some()
}

fn pending<Id: serde::de::DeserializeOwned>(session: &Session) -> Option<Id> {
    let id = session.get::<Id>(PENDING_ID)?;
    let at = session.get::<i64>(PENDING_AT)?;
    let timeout = laravel::config().section::<TwoFactorConfig>().challenge_timeout;
    if laravel::now().timestamp().as_second() - at > timeout {
        forget_pending(session);
        return None;
    }

    Some(id)
}

fn forget_pending(session: &Session) {
    session.forget(PENDING_ID);
    session.forget(PENDING_REMEMBER);
    session.forget(PENDING_AT);
}

/// The input of the challenge: a code from the authenticator app, or else a recovery code.
#[laravel::input]
#[validate(anyone)]
pub struct ChallengeForm {
    /// The code from the authenticator app.
    #[validate(max_length(64))]
    pub code: Option<String>,
    /// A recovery code.
    #[validate(max_length(64))]
    pub recovery_code: Option<String>,
}

/// Answers a challenge request without a pending login as a guest is answered: a redirect to
/// the login page, or a `401`.
fn to_login(request: &Request, config: &TwoFactorConfig) -> laravel::Result<Response> {
    if request.wants_json() {
        return Err(laravel::abort(401));
    }

    Ok(Redirect::to(config.login.clone()).into_response())
}

/// `GET /two-factor-challenge`: the challenge page, `twofactor::challenge`.
///
/// # Errors
///
/// Fails when the view fails to render.
pub async fn show_challenge(
    config: Section<TwoFactorConfig>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    if !has_pending_challenge(&session) {
        return to_login(&request, &config);
    }

    Ok(view("twofactor::challenge", ()).into_response())
}

/// `POST /two-factor-challenge`: checks `code` or `recovery_code` and logs the pending user in.
///
/// # Errors
///
/// Fails with a validation error on the field for a wrong code or too many attempts.
pub async fn store_challenge<U: TwoFactorUser>(
    config: Section<TwoFactorConfig>,
    auth: Auth<U>,
    session: Session,
    input: ValidRequest<ChallengeForm>,
) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    let Some(id) = pending::<U::Id>(&session) else {
        return to_login(&request, &config);
    };

    let code = normalize_code(form.code.as_deref().unwrap_or_default());
    let recovery = code.is_empty()
        && form
            .recovery_code
            .as_deref()
            .is_some_and(|code| !code.trim().is_empty());
    let field = if recovery { "recovery_code" } else { "code" };

    let key = format!("twofactor:{}|{}", serde_json::to_string(&id)?, request.ip());
    if let Err(too_many) = rate_limit::attempt(&key, Limit::per_minute(config.challenge_limit)).await? {
        let seconds = Duration::from(too_many.retry_after()).as_secs().max(1);
        return invalid(
            field,
            format!("Too many attempts. Please try again in {seconds} seconds."),
        );
    }
    if !recovery && code.is_empty() {
        return invalid("code", MISSING_CODE);
    }

    let Some(user) = find_user::<U>(&id).await? else {
        forget_pending(&session);
        return to_login(&request, &config);
    };

    let passed = if recovery {
        use_recovery_code(&user, form.recovery_code.as_deref().unwrap_or_default()).await?
    } else {
        verify(&user, &code).await?
    };
    if !passed {
        ChallengeFailed {
            user,
            recovery_code: recovery,
        }
        .dispatch()
        .await?;
        return invalid(field, if recovery { INVALID_RECOVERY_CODE } else { INVALID_CODE });
    }

    rate_limit::clear(&key).await?;
    let remember = session.get::<bool>(PENDING_REMEMBER).unwrap_or(false);
    forget_pending(&session);
    ChallengePassed {
        user: user.clone(),
        recovery_code: recovery,
    }
    .dispatch()
    .await?;
    auth.login(&user).remember(remember).await?;

    if request.wants_json() {
        return Ok(laravel::http::NoContent.into_response());
    }

    Ok(redirect_home(&session, &config))
}

fn invalid(field: &str, message: impl Into<String>) -> laravel::Result<Response> {
    let mut errors = InvalidInput::new();
    errors.add(field, message);

    Err(errors.into())
}

/// Finds the user with the key `id` in the model's table.
async fn find_user<U: TwoFactorUser>(id: &U::Id) -> laravel::Result<Option<U>> {
    laravel::db::table(U::META.table)
        .filter(laravel::db::col(U::META.key.name()).eq(id.clone()))
        .first()
        .await
}

/// Sends the user to the page they intended to visit, or else to `home`.
pub(crate) fn redirect_home(session: &Session, config: &TwoFactorConfig) -> Response {
    let target = session
        .pull::<String>("url.intended")
        .unwrap_or_else(|| config.home.clone());

    Redirect::to(target).into_response()
}
