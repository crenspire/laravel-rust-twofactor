mod common;

use common::{User, code, create_user, enabled_user, now, start, wrong};
use crenspire_twofactor::{ChallengeFailed, ChallengePassed, is_enabled};
use laravel::event;
use laravel::testing::prelude::*;

fn credentials(email: &str) -> [(&'static str, String); 2] {
    [("email", email.to_owned()), ("password", "password".to_owned())]
}

/// The session of a login waiting for its code, as `challenge` leaves it.
fn pending(user: &User) -> serde_json::Value {
    json!({
        "twofactor_login_id": user.id,
        "twofactor_login_remember": false,
        "twofactor_login_at": now(),
    })
}

#[laravel::test(app = common::create)]
async fn users_without_two_factor_authentication_log_in_with_their_password(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@example.com").await?;

    app.post("/login")
        .form(credentials(&user.email))
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_password_starts_the_challenge_instead_of_logging_in(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, _) = enabled_user("taylor@example.com").await?;

    let login = app.post("/login").form(credentials(&user.email)).await;
    login.assert_redirect_to("/two-factor-challenge").assert_guest();

    app.get("/two-factor-challenge")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see("Two-factor authentication");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_logs_the_user_in_with_a_code(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;
    app.travel(30.seconds());
    let valid = code(&setup.secret, 0);
    let events = event::fake();

    app.post("/two-factor-challenge")
        .with_session(pending(&user))
        .form([("code", wrong(&valid))])
        .await
        .assert_invalid(&["code"])
        .assert_guest();
    events.assert_dispatched::<ChallengeFailed<User>>();

    app.post("/two-factor-challenge")
        .with_session(pending(&user))
        .form([("code", valid.as_str())])
        .await
        .assert_redirect_to("/")
        .assert_authenticated_as(&user);
    events.assert_dispatched_where::<ChallengePassed<User>>(|event| event.user.id == user.id && !event.recovery_code);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_accepts_a_recovery_code_once(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;

    app.post("/two-factor-challenge")
        .with_session(pending(&user))
        .form([("recovery_code", setup.recovery_codes[0].as_str())])
        .await
        .assert_redirect_to("/")
        .assert_authenticated_as(&user);

    app.post("/two-factor-challenge")
        .with_session(pending(&user))
        .form([("recovery_code", setup.recovery_codes[0].as_str())])
        .await
        .assert_invalid(&["recovery_code"])
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_needs_a_pending_login(app: Application) {
    app.get("/two-factor-challenge").await.assert_redirect_to("/login");
    app.post("/two-factor-challenge")
        .form([("code", "123456")])
        .await
        .assert_redirect_to("/login");
    app.post("/two-factor-challenge")
        .json(json!({ "code": "123456" }))
        .await
        .assert_status(401);
}

#[laravel::test(app = common::create)]
async fn a_pending_login_times_out(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;
    let session = pending(&user);
    app.travel(11.minutes());

    app.post("/two-factor-challenge")
        .with_session(session)
        .form([("code", code(&setup.secret, 0).as_str())])
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_is_rate_limited(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;
    app.travel(30.seconds());
    let valid = code(&setup.secret, 0);

    for _ in 0..5 {
        app.post("/two-factor-challenge")
            .with_session(pending(&user))
            .form([("code", wrong(&valid))])
            .await
            .assert_invalid(&["code"]);
    }

    // The limit blocks even the right code.
    app.post("/two-factor-challenge")
        .with_session(pending(&user))
        .form([("code", valid.as_str())])
        .await
        .assert_invalid(&["code"])
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn json_clients_are_told_to_send_a_code(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;

    app.post("/login")
        .json(json!({ "email": user.email, "password": "password" }))
        .await
        .assert_ok()
        .assert_json(json!({ "two_factor": true }));

    app.travel(30.seconds());
    app.post("/two-factor-challenge")
        .with_session(pending(&user))
        .json(json!({ "code": code(&setup.secret, 0) }))
        .await
        .assert_no_content()
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn require_password_asks_for_the_password(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@example.com").await?;

    app.get("/secret")
        .acting_as(&user)
        .await
        .assert_redirect_to("/user/confirm-password");
    app.get("/secret")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(423);

    app.post("/user/confirm-password")
        .acting_as(&user)
        .form([("password", "wrong")])
        .await
        .assert_invalid(&["password"]);

    let confirmed = json!({ "auth": { "password_confirmed_at": now() } });
    app.get("/secret")
        .acting_as(&user)
        .with_session(confirmed.clone())
        .await
        .assert_ok()
        .assert_see("secret");

    app.travel((3 * 60 * 60 + 1).seconds());
    app.get("/secret")
        .acting_as(&user)
        .with_session(confirmed)
        .await
        .assert_redirect_to("/user/confirm-password");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_management_routes_enable_and_confirm(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let user = create_user("taylor@example.com").await?;
    let confirmed = json!({ "auth": { "password_confirmed_at": now() } });

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .json(json!({}))
        .await
        .assert_status(423);

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed.clone())
        .json(json!({}))
        .await
        .assert_no_content();

    let secret = app
        .get("/user/two-factor-secret-key")
        .acting_as(&user)
        .with_session(confirmed.clone())
        .header("accept", "application/json")
        .await
        .json()["secretKey"]
        .as_str()
        .expect("the secret key")
        .to_owned();

    let valid = code(&secret, 0);
    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed.clone())
        .json(json!({ "code": wrong(&valid) }))
        .await
        .assert_unprocessable();
    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed.clone())
        .json(json!({ "code": valid }))
        .await
        .assert_no_content();
    assert!(is_enabled(&user).await?);

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed.clone())
        .json(json!({}))
        .await
        .assert_status(409);

    app.delete("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed)
        .header("accept", "application/json")
        .await
        .assert_no_content();
    assert!(!is_enabled(&user).await?);

    Ok(())
}
