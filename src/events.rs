//! Events the package dispatches. `M` is the model the functions were called with, usually your
//! `User`; `U` is the user type of the provider.

use laravel::event::Event;

/// Dispatched when [`enable`](crate::enable) gives a model a new secret, before the user confirms it.
#[derive(Debug, Clone, Event)]
pub struct Enabled<M> {
    /// The model.
    pub model: M,
}

/// Dispatched when [`confirm`](crate::confirm) accepts the first code, which turns two-factor
/// authentication on.
#[derive(Debug, Clone, Event)]
pub struct Confirmed<M> {
    /// The model.
    pub model: M,
}

/// Dispatched when [`disable`](crate::disable) removes a model's two-factor authentication.
#[derive(Debug, Clone, Event)]
pub struct Disabled<M> {
    /// The model.
    pub model: M,
}

/// Dispatched when [`regenerate_recovery_codes`](crate::regenerate_recovery_codes) replaces a
/// model's recovery codes.
#[derive(Debug, Clone, Event)]
pub struct RecoveryCodesRegenerated<M> {
    /// The model.
    pub model: M,
}

/// Dispatched when [`use_recovery_code`](crate::use_recovery_code) accepts a recovery code.
#[derive(Debug, Clone, Event)]
pub struct RecoveryCodeUsed<M> {
    /// The model.
    pub model: M,
    /// How many codes the model has left, so a listener may warn the user when they run low.
    pub remaining: usize,
}

/// Dispatched when the login challenge rejects a code or a recovery code.
#[derive(Debug, Clone, Event)]
pub struct ChallengeFailed<U> {
    /// The user who is logging in.
    pub user: U,
    /// Whether the user sent a recovery code rather than a code.
    pub recovery_code: bool,
}

/// Dispatched when the login challenge accepts a code or a recovery code, right before the user
/// is logged in.
#[derive(Debug, Clone, Event)]
pub struct ChallengePassed<U> {
    /// The user who is logging in.
    pub user: U,
    /// Whether the user sent a recovery code rather than a code.
    pub recovery_code: bool,
}
