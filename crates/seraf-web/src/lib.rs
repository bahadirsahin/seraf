//! Seraf admin UI (ADR 0020): an axum router with askama templates, embedded assets and the
//! browser defenses of the ADR, served over a Unix socket.
//!
//! Everything is behind the `ui` feature, which is off by default. Without it the crate is empty.
//!
//! The UI reaches variables only through [`VariableStore`], which has no method that returns a
//! secured value. All calls into the synchronous `seraf-auth` and `VariableStore` traits run on
//! blocking threads.

#![allow(clippy::missing_errors_doc)]

#[cfg(feature = "ui")]
mod assets;
#[cfg(feature = "ui")]
mod cookie;
#[cfg(all(fuzzing, feature = "ui"))]
pub mod fuzzing;
#[cfg(feature = "ui")]
mod guard;
#[cfg(feature = "ui")]
mod pages;
#[cfg(feature = "ui")]
mod peer;
#[cfg(feature = "ui")]
mod runners;
#[cfg(feature = "ui")]
mod server;
#[cfg(feature = "ui")]
mod settings;
#[cfg(feature = "ui")]
mod state;
#[cfg(feature = "ui")]
mod time;
#[cfg(feature = "ui")]
mod valuefield;
#[cfg(feature = "ui")]
mod vars;
#[cfg(feature = "ui")]
mod views;

#[cfg(all(test, feature = "ui"))]
mod tests;

#[cfg(feature = "ui")]
pub use peer::PeerInfo;
#[cfg(feature = "test-util")]
pub use runners::{FAKE_TOKEN, MemoryRunners};
#[cfg(feature = "ui")]
pub use runners::{
    IssuedToken, RunnerKind, RunnerRow, RunnerScope, RunnerStatus, RunnerStore, RunnerStoreError,
    TTL_CHOICES, TokenFor, UiActor,
};
#[cfg(feature = "ui")]
pub use server::{ServeLimits, router, serve, serve_with};
#[cfg(feature = "ui")]
pub use settings::{
    DeliveryRow, IssuedSecret, NextAttempt, RECENT_SHOWN, Saved, SettingsError, SettingsStore,
    SettingsView, TestResult, UrlProblem, WebhookConfig,
};
#[cfg(feature = "test-util")]
pub use settings::{FAKE_ROTATED_SECRET, FAKE_SECRET, MemorySettings};
#[cfg(feature = "ui")]
pub use state::AppState;
#[cfg(feature = "test-util")]
pub use vars::MemoryVariables;
#[cfg(feature = "ui")]
pub use vars::{
    ExpiryChoice, HistoryEntry, LifecycleEdit, LifecycleResult, LifecycleView, NoteEdit, NoteState,
    NoticeDelivery, NoticeOutcome, NoticeView, OverviewItem, REMINDER_DAYS, RepositoryEntry,
    SaveWhen, SecuredChoice, SeenLifetime, SeenVariable, SetResult, StoreStatus, TargetRef,
    ValueEdit, VarStoreError, VariableNote, VariableRow, VariableStore, WithheldNow,
};
