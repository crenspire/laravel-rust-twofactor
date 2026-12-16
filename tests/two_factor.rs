mod common;

use common::{User, code, create_user, enabled_user, start};
use crenspire_twofactor::{
    Confirmed, Disabled, Enabled, RecoveryCodeUsed, RecoveryCodesRegenerated, TwoFactorError, confirm, disable, enable,
    is_enabled, recovery_codes, regenerate_recovery_codes, setup_of, use_recovery_code, verify,
};
use laravel::db::{self, col};
use laravel::event;
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn enable_gives_the_user_a_secret_that_needs_confirming(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let user = create_user("taylor@example.com").await?;
    let events = event::fake();

    let setup = enable(&user, &user.email).await?;

    assert_eq!(setup.secret.len(), 32);
    assert_eq!(setup.recovery_codes.len(), 8);
    assert!(setup.uri.starts_with(&format!(
        "otpauth://totp/Acme:taylor%40example.com?secret={}&issuer=Acme",
        setup.secret
    )));
    assert!(setup.qr_code_svg()?.starts_with("<svg"));

    // The row holds ciphertext, not the secret.
    let stored: Option<String> = db::table("two_factor_authentications")
        .filter(col("authenticatable_type").eq("user") & col("authenticatable_id").eq(user.id))
        .value("secret")
        .await?;
    assert!(stored.is_some_and(|stored| stored != setup.secret));
    events.assert_dispatched::<Enabled<User>>();

    assert!(!is_enabled(&user).await?);
    assert!(!verify(&user, &code(&setup.secret, 0)).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn confirm_turns_it_on_with_the_current_code(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let user = create_user("taylor@example.com").await?;
    let setup = enable(&user, &user.email).await?;
    let events = event::fake();
    let current = code(&setup.secret, 0);

    assert!(!confirm(&user, common::wrong(&current)).await?);
    assert!(confirm(&user, &current).await?);
    assert!(is_enabled(&user).await?);
    events.assert_dispatched_times::<Confirmed<User>>(1);

    let error = enable(&user, &user.email).await.expect_err("it's already enabled");
    assert!(error.is::<TwoFactorError>());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn enabling_again_before_confirming_starts_over(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let user = create_user("taylor@example.com").await?;

    let first = enable(&user, &user.email).await?;
    let second = enable(&user, &user.email).await?;

    assert_ne!(first.secret, second.secret);
    assert_eq!(db::table("two_factor_authentications").count().await?, 1);
    assert_eq!(setup_of(&user, &user.email).await?.secret, second.secret);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_works_once_within_the_window(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;

    // Confirming used the current code.
    assert!(!verify(&user, &code(&setup.secret, 0)).await?);

    app.travel(30.seconds());
    let next = code(&setup.secret, 0);
    assert!(verify(&user, &next).await?);
    assert!(!verify(&user, &next).await?);

    // The code of the step before the current one still works, as long as no later code was used.
    app.travel(60.seconds());
    assert!(verify(&user, &code(&setup.secret, -30)).await?);

    // A code from two steps ago is outside the window.
    app.travel(30.seconds());
    assert!(!verify(&user, &code(&setup.secret, -60)).await?);
    assert!(!verify(&user, "12 34 56x").await?);

    Ok(())
}

#[laravel::test]
async fn a_window_of_zero_accepts_only_the_current_code() -> laravel::Result<()> {
    let app = common::configure().with_env("TWOFACTOR_WINDOW", "0").create();

    app.scope(async || {
        start(&app)?;
        let (user, setup) = enabled_user("taylor@example.com").await?;

        app.travel(60.seconds());
        assert!(!verify(&user, &code(&setup.secret, -30)).await?);
        assert!(verify(&user, &code(&setup.secret, 0)).await?);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn recovery_codes_work_once(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;
    let events = event::fake();

    assert!(use_recovery_code(&user, &format!("  {} ", setup.recovery_codes[3].to_uppercase())).await?);
    assert!(!use_recovery_code(&user, &setup.recovery_codes[3]).await?);
    assert!(!use_recovery_code(&user, "not-a-code").await?);

    assert_eq!(recovery_codes(&user).await?.len(), 7);
    events.assert_dispatched_where::<RecoveryCodeUsed<User>>(|event| event.model.id == user.id && event.remaining == 7);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn regenerating_recovery_codes_replaces_them(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;
    let events = event::fake();

    let codes = regenerate_recovery_codes(&user).await?;

    assert_eq!(codes.len(), 8);
    assert_ne!(codes[0], setup.recovery_codes[0]);
    assert!(!use_recovery_code(&user, &setup.recovery_codes[0]).await?);
    assert!(use_recovery_code(&user, &codes[0]).await?);
    events.assert_dispatched::<RecoveryCodesRegenerated<User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn disable_removes_the_secret(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (user, setup) = enabled_user("taylor@example.com").await?;
    let events = event::fake();

    disable(&user).await?;
    disable(&user).await?;

    assert_eq!(db::table("two_factor_authentications").count().await?, 0);
    assert!(!is_enabled(&user).await?);
    app.travel(30.seconds());
    assert!(!verify(&user, &code(&setup.secret, 0)).await?);
    assert!(recovery_codes(&user).await.is_err());
    events.assert_dispatched_times::<Disabled<User>>(1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn each_user_has_their_own_secret(app: Application) -> laravel::Result<()> {
    start(&app)?;
    let (taylor, setup) = enabled_user("taylor@example.com").await?;
    let abigail = create_user("abigail@example.com").await?;

    assert!(!is_enabled(&abigail).await?);
    app.travel(30.seconds());
    assert!(!verify(&abigail, &code(&setup.secret, 0)).await?);
    assert!(verify(&taylor, &code(&setup.secret, 0)).await?);

    Ok(())
}

#[laravel::test]
async fn an_invalid_key_type_stops_the_application_from_booting() {
    let error = common::configure()
        .with_env("TWOFACTOR_KEY_TYPE", "bigint")
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("TWOFACTOR_KEY_TYPE"), "{error}");
}
