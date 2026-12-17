# Two-Factor Authentication

<!-- crenspire:header -->
![Laravel Rust 0.4](https://img.shields.io/badge/Laravel%20Rust-0.4-ff2d20) ![Rust 1.99+](https://img.shields.io/badge/rust-1.99%2B-dea584) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Go: [crenspire/laravel-go-twofactor](https://github.com/crenspire/laravel-go-twofactor).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-rust-twofactor](https://crenspire.github.io/laravel-rust-twofactor/)

Two-factor authentication for [Laravel Rust](https://github.com/laravel/rust-framework), in the spirit of Laravel Fortify's: codes from an authenticator app (TOTP, RFC 6238), single-use recovery codes, a login challenge after the password, and a password confirmation middleware.

This is the Rust counterpart of the Go package `github.com/crenspire/laravel-go-twofactor`. Both use the same table, columns, and environment variables, so an application moving between stacks can keep its users' secrets.

> [!NOTE]
> Laravel Rust is in beta (0.x). This crate targets `laravel-rust` 0.4 and may need changes when the framework releases breaking changes.

## Installation

```shell
cargo add crenspire-twofactor
```

Until the crate is published on crates.io, add it from GitHub instead:

```shell
cargo add crenspire-twofactor --git https://github.com/crenspire/laravel-rust-twofactor
```

Register the provider with your user type in `src/app.rs`, after registering the session guard:

```rust
use crenspire_twofactor::TwoFactorServiceProvider;

Application::configure()
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
    })
    .with_providers(|providers| {
        providers.add(TwoFactorServiceProvider::<User>::new());
    })
```

Your user names its account in authenticator apps by implementing `Labeled`:

```rust
impl crenspire_twofactor::Labeled for User {
    fn two_factor_label(&self) -> String {
        self.email.clone()
    }
}
```

Then run your migrations. The crate adds one table, `two_factor_authentications`, keyed by `authenticatable_type` (the model's morph name) and `authenticatable_id`, so your `users` table needs no new columns. The secret and recovery codes are encrypted with `APP_KEY`; keep old keys in `APP_PREVIOUS_KEYS` when you rotate it.

```shell
laravel migrate
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `TWOFACTOR_ISSUER` | `APP_NAME` | Your application's name in authenticator apps. |
| `TWOFACTOR_WINDOW` | `1` | How many 30-second steps before and after the current one a code is still accepted (0 to 10). |
| `TWOFACTOR_KEY_TYPE` | `int` | Column type of `authenticatable_id`: `int`, `uuid`, or `string`. Set it before the first `migrate`. |
| `TWOFACTOR_ROUTES` | `true` | Register the challenge, password confirmation, and management routes. |
| `TWOFACTOR_CHALLENGE_LIMIT` | `5` | Challenge attempts per minute for each pending login and IP address. |
| `TWOFACTOR_CHALLENGE_TIMEOUT` | `600` | Seconds a pending login waits for its code. |
| `TWOFACTOR_PASSWORD_TIMEOUT` | `10800` | Seconds a password confirmation lasts. |

`TwoFactorConfig` also has `home` (where the challenge sends users without an intended page, `/`), `login` (where a request without a pending login goes, `/login`), and `qr_code_size` (`192`). Change any setting in `with_config`:

```rust
.with_config(|config, _| {
    config.section_mut::<crenspire_twofactor::TwoFactorConfig>().home = "/dashboard".to_owned();
})
```

A bad setting stops the application from booting.

## Turning it on

`enable` gives the user a new secret and eight recovery codes. Two-factor authentication stays off until `confirm` accepts the current code from the user's app:

```rust
use crenspire_twofactor::{confirm, enable};

let setup = enable(&*user, &user.email).await?;
let svg = setup.qr_code_svg()?; // an <svg> element holding setup.uri; render it unescaped
// Show svg, setup.secret (for typing in by hand) and setup.recovery_codes...

if !confirm(&*user, &form.code).await? {
    laravel::validation::invalid!(code => "The provided two factor authentication code was invalid.");
}
```

The crate draws the QR code itself (byte mode, level M), so it needs no image library; you may also pass `setup.uri` to a JavaScript QR library. Calling `enable` again before confirming starts over; once confirmed, it fails with `TwoFactorError::AlreadyEnabled` (409). `setup_of` shows the current setup again, `disable` turns it off, and `is_enabled` tells you whether it's on. Every function is generic over `laravel::model::Model`, so models other than your user may use it too.

`verify(&user, code)` checks later codes. It accepts `TWOFACTOR_WINDOW` steps on either side, and each code only once: it stores the time step of the last accepted code and rejects that code and every earlier one.

## Logging in

Check the password with `auth.validate`, then call `challenge` before logging in. When it returns `true`, the session remembers the user until they enter a code:

```rust
use crenspire_twofactor::{challenge, challenge_response};

pub async fn login(auth: Auth<User>, session: Session, input: ValidRequest<Login>) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    let Some(user) = auth.validate(&form.email, &form.password).await? else {
        invalid!(email => "These credentials do not match our records.");
    };

    if challenge(&session, &user, form.remember).await? {
        return Ok(challenge_response(&request)); // a redirect, or {"two_factor": true} for JSON
    }

    auth.login(&user).remember(form.remember).await?;

    Ok(Redirect::intended(dashboard::show, ()).into_response())
}
```

`GET /two-factor-challenge` shows the `twofactor::challenge` view, which posts `code` or `recovery_code` to `POST /two-factor-challenge`. A right one logs the user in (with their "remember me" choice) and redirects to the intended page or `home`; a JSON client gets `204`. A wrong one is a validation error on the field. Attempts are limited per pending login and IP address.

## Recovery codes

Each of the eight codes works once. `recovery_codes` lists them, `regenerate_recovery_codes` replaces them, and `use_recovery_code` accepts one yourself.

## Confirming passwords

Laravel Rust has no `password.confirm` middleware yet, so the crate brings `require_password`:

```rust
route.middleware(Authenticate).middleware(crenspire_twofactor::require_password).group(|route| {
    route.get("/settings/security", security::show);
});
```

It sends a browser to `GET /user/confirm-password` (the `twofactor::confirm-password` view) and back afterwards, and answers JSON with `423`. If you check the password yourself, call `confirm_password(&session)`. The time is stored in the session under `auth.password_confirmed_at`, as in Laravel PHP.

## Routes

With `TWOFACTOR_ROUTES` on, the crate registers Fortify's paths in the `web` group: the challenge and password confirmation pages above, and, behind `Authenticate` and `require_password`, `POST`/`DELETE /user/two-factor-authentication`, `POST /user/confirmed-two-factor-authentication`, `GET /user/two-factor-qr-code` (`{"svg", "url"}`), `GET /user/two-factor-secret-key` (`{"secretKey"}`), and `GET`/`POST /user/two-factor-recovery-codes`. Form requests are redirected back with a `status` flash (`two-factor-authentication-enabled`, `-confirmed`, `-disabled`, `recovery-codes-generated`).

Override the views in `resources/views/vendor/twofactor/`. An Inertia application that wants its own challenge page may set `TWOFACTOR_ROUTES=false` and route `store_challenge::<User>` and its own page itself.

## Events

`Enabled<M>`, `Confirmed<M>`, `Disabled<M>`, `RecoveryCodesRegenerated<M>`, `RecoveryCodeUsed<M>` (with `remaining`), `ChallengeFailed<U>`, and `ChallengePassed<U>`.

## Testing

`code_at(&setup.secret, laravel::now().timestamp().as_second())` computes the code an app would show. Travel the clock (`app.travel(30.seconds())`) to move to the next code, since a code works only once. Run the crate's tests with `cargo test`; they include the RFC 6238 and RFC 4226 test vectors.

## Roadmap

- WebAuthn / passkeys.
- Trusted devices.
- A command to disable two-factor authentication for a locked-out user.
- A way to render the challenge page with Inertia without re-registering routes.

## More packages

This package is one of crenspire's community packages for Laravel Rust. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
