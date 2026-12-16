//! Password confirmation, like Laravel's `password.confirm` middleware.

use laravel::config::Section;
use laravel::hash::Password;
use laravel::http::{Method, Next, middleware};
use laravel::prelude::*;
use laravel::validation::ValidRequest;
use serde_json::json;

use crate::challenge::redirect_home;
use crate::config::TwoFactorConfig;

/// The path of the password confirmation page and form.
pub const CONFIRM_PASSWORD_PATH: &str = "/user/confirm-password";

/// The session key of when the user last confirmed their password, in Unix seconds. It is the
/// key Laravel uses in PHP.
const PASSWORD_CONFIRMED_AT: &str = "auth.password_confirmed_at";

/// The session key that `Authenticate` stores the intended URL under, which
/// `Redirect::intended` reads.
const INTENDED: &str = "url.intended";

/// Records in the session that the user confirmed their password now, so [`require_password`]
/// lets them through until `TWOFACTOR_PASSWORD_TIMEOUT` passes. Call it after checking the
/// password yourself, such as with `auth.check_password`.
pub fn confirm_password(session: &Session) {
    session.put(PASSWORD_CONFIRMED_AT, laravel::now().timestamp().as_second());
}

/// Whether the user confirmed their password within the last `seconds` seconds.
#[must_use]
pub fn password_confirmed_within(session: &Session, seconds: i64) -> bool {
    session
        .get::<i64>(PASSWORD_CONFIRMED_AT)
        .is_some_and(|at| laravel::now().timestamp().as_second() - at < seconds)
}

/// A middleware that asks the logged-in user for their password again before a sensitive page.
/// It lets the request through when the user confirmed their password within
/// `TWOFACTOR_PASSWORD_TIMEOUT` seconds. Otherwise it sends a browser to
/// [`CONFIRM_PASSWORD_PATH`], which brings them back afterwards, and answers a JSON request with
/// `423 Locked`. List it after `Authenticate`:
///
/// ```no_run
/// # use laravel::prelude::*;
/// # async fn show() {}
/// # fn routes(route: &mut Router) {
/// use laravel::auth::Authenticate;
///
/// route
///     .middleware(Authenticate)
///     .middleware(crenspire_twofactor::require_password)
///     .group(|route| {
///         route.get("/settings/security", show);
///     });
/// # }
/// ```
///
/// # Errors
///
/// Fails when the user can't be loaded.
#[middleware]
pub async fn require_password(
    config: Section<TwoFactorConfig>,
    session: Session,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    if !request.authenticated().await? {
        if request.wants_json() {
            return Err(laravel::abort(401));
        }
        return Ok(Redirect::to(config.login.clone()).into_response());
    }
    if password_confirmed_within(&session, config.password_timeout) {
        return Ok(next.run(request).await);
    }

    if request.wants_json() {
        return Ok((
            StatusCode::LOCKED,
            Json(json!({ "message": "Password confirmation required." })),
        )
            .into_response());
    }
    if *request.method() == Method::GET {
        session.put(INTENDED, request.full_url().to_string());
    }

    Ok(Redirect::to(CONFIRM_PASSWORD_PATH).into_response())
}

/// The input of the password confirmation: the logged-in user's password.
#[laravel::input]
#[validate(authenticated)]
pub struct ConfirmPasswordForm {
    /// The user's current password.
    #[validate(required, current_password)]
    pub password: Password,
}

/// `GET /user/confirm-password`: the password confirmation page, `twofactor::confirm-password`.
pub async fn show_confirm_password() -> Response {
    view("twofactor::confirm-password", ()).into_response()
}

/// `POST /user/confirm-password`: checks `password`, then sends the user back where they were
/// going.
///
/// # Errors
///
/// Fails with a validation error on `password` for a wrong password.
pub async fn store_confirm_password(
    config: Section<TwoFactorConfig>,
    session: Session,
    input: ValidRequest<ConfirmPasswordForm>,
) -> laravel::Result<Response> {
    let (_, request) = input.into_parts();
    confirm_password(&session);

    if request.wants_json() {
        return Ok((StatusCode::CREATED, Json(json!({ "confirmed": true }))).into_response());
    }

    Ok(redirect_home(&session, &config))
}
