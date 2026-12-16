//! The package's routes. Their paths are Fortify's, so a frontend written for Fortify works.

use laravel::auth::{Authenticate, Authenticated, RedirectIfAuthenticated};
use laravel::prelude::*;
use laravel::validation::ValidRequest;
use serde_json::{Value, json};

use crate::challenge::{CHALLENGE_PATH, TwoFactorUser, show_challenge, store_challenge};
use crate::password::{CONFIRM_PASSWORD_PATH, require_password, show_confirm_password, store_confirm_password};
use crate::store::{Labeled, confirm, disable, enable, recovery_codes, regenerate_recovery_codes, setup_of};

/// Registers the package's routes in the `web` group:
///
/// | Method | Path | Handler |
/// | --- | --- | --- |
/// | `GET` | `/two-factor-challenge` | [`show_challenge`] |
/// | `POST` | `/two-factor-challenge` | [`store_challenge`] |
/// | `GET` | `/user/confirm-password` | [`show_confirm_password`] |
/// | `POST` | `/user/confirm-password` | [`store_confirm_password`] |
/// | `POST` | `/user/two-factor-authentication` | [`store_enable`] |
/// | `DELETE` | `/user/two-factor-authentication` | [`destroy`] |
/// | `POST` | `/user/confirmed-two-factor-authentication` | [`store_confirmation`] |
/// | `GET` | `/user/two-factor-qr-code` | [`show_qr_code`] |
/// | `GET` | `/user/two-factor-secret-key` | [`show_secret_key`] |
/// | `GET` | `/user/two-factor-recovery-codes` | [`show_recovery_codes`] |
/// | `POST` | `/user/two-factor-recovery-codes` | [`store_recovery_codes`] |
pub fn routes<U: TwoFactorUser + Labeled>(route: &mut Router) {
    route.middleware(RedirectIfAuthenticated).group(|route| {
        route.get(CHALLENGE_PATH, show_challenge);
        route.post(CHALLENGE_PATH, store_challenge::<U>);
    });

    route.middleware(Authenticate).group(|route| {
        route.get(CONFIRM_PASSWORD_PATH, show_confirm_password);
        route.post(CONFIRM_PASSWORD_PATH, store_confirm_password);

        route.middleware(require_password).group(|route| {
            route.post("/user/two-factor-authentication", store_enable::<U>);
            route.delete("/user/two-factor-authentication", destroy::<U>);
            route.post("/user/confirmed-two-factor-authentication", store_confirmation::<U>);
            route.get("/user/two-factor-qr-code", show_qr_code::<U>);
            route.get("/user/two-factor-secret-key", show_secret_key::<U>);
            route.get("/user/two-factor-recovery-codes", show_recovery_codes::<U>);
            route.post("/user/two-factor-recovery-codes", store_recovery_codes::<U>);
        });
    });
}

/// The input that confirms two-factor authentication: the first code from the authenticator app.
#[laravel::input]
#[validate(authenticated)]
pub struct ConfirmForm {
    /// The code from the authenticator app.
    #[validate(required, max_length(64))]
    pub code: String,
}

/// Answers a management request: JSON for a JSON client, or a redirect back with `status`
/// flashed, as Fortify does.
fn done(request: &Request, status: &str, body: Option<Value>) -> Response {
    if request.wants_json() {
        return match body {
            Some(body) => Json(body).into_response(),
            None => laravel::http::NoContent.into_response(),
        };
    }

    Redirect::back().with("status", status).into_response()
}

/// `POST /user/two-factor-authentication`: [`enable`].
///
/// # Errors
///
/// Fails with a `409` when two-factor authentication is already confirmed.
pub async fn store_enable<U: TwoFactorUser + Labeled>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    enable(&*user, &user.two_factor_label()).await?;

    Ok(done(&request, "two-factor-authentication-enabled", None))
}

/// `POST /user/confirmed-two-factor-authentication`: [`confirm`] with `code`.
///
/// # Errors
///
/// Fails with a validation error on `code` for a wrong code.
pub async fn store_confirmation<U: TwoFactorUser + Labeled>(
    user: Authenticated<U>,
    input: ValidRequest<ConfirmForm>,
) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    if !confirm(&*user, &form.code).await? {
        laravel::validation::invalid!(code => "The provided two factor authentication code was invalid.");
    }

    Ok(done(&request, "two-factor-authentication-confirmed", None))
}

/// `DELETE /user/two-factor-authentication`: [`disable`].
///
/// # Errors
///
/// Fails when the database fails.
pub async fn destroy<U: TwoFactorUser + Labeled>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    disable(&*user).await?;

    Ok(done(&request, "two-factor-authentication-disabled", None))
}

/// `GET /user/two-factor-qr-code`: `{"svg": "...", "url": "otpauth://..."}`.
///
/// # Errors
///
/// Fails with a `409` when the user has no secret.
pub async fn show_qr_code<U: TwoFactorUser + Labeled>(user: Authenticated<U>) -> laravel::Result<Json<Value>> {
    let setup = setup_of(&*user, &user.two_factor_label()).await?;
    let svg = setup.qr_code_svg()?;

    Ok(Json(json!({ "svg": svg, "url": setup.uri })))
}

/// `GET /user/two-factor-secret-key`: `{"secretKey": "..."}`.
///
/// # Errors
///
/// Fails with a `409` when the user has no secret.
pub async fn show_secret_key<U: TwoFactorUser + Labeled>(user: Authenticated<U>) -> laravel::Result<Json<Value>> {
    let setup = setup_of(&*user, &user.two_factor_label()).await?;

    Ok(Json(json!({ "secretKey": setup.secret })))
}

/// `GET /user/two-factor-recovery-codes`: the recovery codes as a JSON array.
///
/// # Errors
///
/// Fails with a `409` when the user has no secret.
pub async fn show_recovery_codes<U: TwoFactorUser + Labeled>(
    user: Authenticated<U>,
) -> laravel::Result<Json<Vec<String>>> {
    Ok(Json(recovery_codes(&*user).await?))
}

/// `POST /user/two-factor-recovery-codes`: [`regenerate_recovery_codes`].
///
/// # Errors
///
/// Fails with a `409` when the user has no secret.
pub async fn store_recovery_codes<U: TwoFactorUser + Labeled>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let codes = regenerate_recovery_codes(&*user).await?;

    Ok(done(&request, "recovery-codes-generated", Some(json!(codes))))
}
