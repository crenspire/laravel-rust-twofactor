#![allow(dead_code)]

use crenspire_twofactor::{
    Labeled, TwoFactorServiceProvider, challenge, challenge_response, code_at, require_password,
};
use laravel::auth::{Auth, Authenticatable, Authenticate, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};

/// The start of a 30-second time step, so tests move through steps exactly.
pub const START: i64 = 1_800_000_000;

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: u64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Labeled for User {
    fn two_factor_label(&self) -> String {
        self.email.clone()
    }
}

laravel::db::migrations!(fn test_migrations = "tests/migrations");

#[laravel::input]
#[validate(anyone)]
pub struct Login {
    #[validate(required)]
    pub email: String,
    #[validate(required)]
    pub password: Password,
    #[serde(default)]
    pub remember: bool,
}

/// The test application's login handler, which challenges users with two-factor
/// authentication.
pub async fn login(auth: Auth<User>, session: Session, input: ValidRequest<Login>) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    let Some(user) = auth.validate(&form.email, &form.password).await? else {
        invalid!(email => "These credentials do not match our records.");
    };

    if challenge(&session, &user, form.remember).await? {
        return Ok(challenge_response(&request));
    }

    auth.login(&user).remember(form.remember).await?;

    Ok(Redirect::to("/dashboard").into_response())
}

pub async fn dashboard(user: Authenticated<User>) -> String {
    format!("Hello, {}", user.name)
}

pub async fn secret() -> &'static str {
    "secret"
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", "sqlite::memory:"), ("APP_NAME", "Acme")])
        .with_migrations(test_migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider::<User>::new());
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/login", async || "Log in");
                route.post("/login", login);
                route.middleware(Authenticate).group(|route| {
                    route.get("/dashboard", dashboard);
                    route.get("/secret", secret).middleware(require_password);
                });
            });
        })
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

/// Moves the application's clock to the start of a time step.
pub fn start(app: &Application) -> laravel::Result<()> {
    app.travel_to(Timestamp::from_second(START)?);

    Ok(())
}

/// The application's current time, in Unix seconds.
pub fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// The code an authenticator app shows for `secret`, `offset` seconds from now.
pub fn code(secret: &str, offset: i64) -> String {
    code_at(secret, now() + offset).expect("the secret is base32")
}

/// A code that isn't `valid`.
pub fn wrong(valid: &str) -> &'static str {
    if valid == "000000" { "111111" } else { "000000" }
}

pub async fn create_user(email: &str) -> laravel::Result<User> {
    create!(User {
        name: "Taylor",
        email: email,
        password: "password",
    })
    .await
}

/// Creates a user with confirmed two-factor authentication, and returns its setup.
pub async fn enabled_user(email: &str) -> laravel::Result<(User, crenspire_twofactor::Setup)> {
    let user = create_user(email).await?;
    let setup = crenspire_twofactor::enable(&user, &user.email).await?;
    assert!(crenspire_twofactor::confirm(&user, &code(&setup.secret, 0)).await?);

    Ok((user, setup))
}
