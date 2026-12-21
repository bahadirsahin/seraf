//! The UI's runner list, on top of the store's access API: [`StoreRunners`] implements
//! `seraf_web::RunnerStore`: the list, enrollment tokens and revoking. Rules stay CLI-only.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use seraf_core::{IdentityKind, IdentityName};
use seraf_pki::EnrollmentToken;
use seraf_store::{
    AccessError, Acting, IdentityInfo, IdentityStatus, Pattern, Rule, SealState, Store, StoreError,
};
use seraf_web::{
    IssuedToken, RunnerKind, RunnerRow, RunnerScope, RunnerStatus, RunnerStore, RunnerStoreError,
    TokenFor, UiActor,
};
use tracing::error;

use crate::ca::{self, CaState};
use crate::control::records::TokenReply;
use crate::control::{AccessReply, Response, Status, token_create};

/// The UI's window onto the shared store's identities and rules.
pub struct StoreRunners {
    store: Arc<Store>,
    server_name: Option<String>,
}

impl StoreRunners {
    /// Wraps the one store `serafd` has open.
    #[must_use]
    pub const fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            server_name: None,
        }
    }

    /// The first `--server-name` of the daemon, for the `seraf enroll` line.
    #[must_use]
    pub fn with_server_name(mut self, server_name: Option<String>) -> Self {
        self.server_name = server_name;
        self
    }
}

fn map_err(e: &AccessError) -> RunnerStoreError {
    match e {
        AccessError::Sealed | AccessError::Store(StoreError::Sealed) => RunnerStoreError::Sealed,
        AccessError::NoSuchIdentity => RunnerStoreError::NotFound,
        AccessError::IdentityExists => RunnerStoreError::Exists,
        AccessError::Store(StoreError::AccessFull { rows, max }) => RunnerStoreError::Full {
            rows: *rows,
            max: *max,
        },
        other => {
            // The text has no secret in it (see AccessError).
            error!("the UI's access call failed: {other}");
            RunnerStoreError::Unavailable
        }
    }
}

/// The store's actor with the session detail; a detail that cannot be built fails the
/// request, so no change is written without its attribution.
fn acting_of(who: &UiActor) -> Result<seraf_store::Acting<'_>, RunnerStoreError> {
    super::acting(who).map_err(|e| {
        error!("the UI cannot build the audit detail: {e}");
        RunnerStoreError::Unavailable
    })
}

fn pattern<T: AsRef<str>>(p: &Pattern<T>) -> String {
    match p {
        Pattern::Any => "*".to_owned(),
        Pattern::Exact(v) => v.as_ref().to_owned(),
    }
}

fn scope_of(rule: &Rule) -> RunnerScope {
    match rule {
        Rule::Global => RunnerScope::Global,
        Rule::Repository(r) => RunnerScope::Repository(pattern(r)),
        Rule::Environment {
            repository,
            environment,
            allow_protected,
        } => RunnerScope::Environment(pattern(repository), pattern(environment), *allow_protected),
    }
}

/// Lowercase hex of a certificate serial.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `None` for a job identity: the page lists runners and personal identities only.
fn row_of(i: &IdentityInfo, scopes: Vec<RunnerScope>) -> Option<RunnerRow> {
    Some(RunnerRow {
        name: i.name.to_string(),
        kind: match i.kind {
            IdentityKind::Runner => RunnerKind::Runner,
            IdentityKind::Personal => RunnerKind::Personal,
            IdentityKind::Job => return None,
        },
        status: match i.status {
            IdentityStatus::Pending => RunnerStatus::Pending,
            IdentityStatus::Active => RunnerStatus::Active,
            IdentityStatus::Revoked => RunnerStatus::Revoked,
        },
        serial: i.certificate_serial.as_ref().map(|s| hex(s)),
        certificate_not_after: i.certificate_not_after,
        last_seen_at: i.last_seen_at,
        verified: i.verified,
        scopes,
    })
}

/// Maps a refusal of [`token_create`] (its message is for the CLI and goes to the log).
fn map_refusal(resp: &Response) -> RunnerStoreError {
    match resp.status {
        Status::InvalidState => RunnerStoreError::Sealed,
        Status::NotFound => RunnerStoreError::NotFound,
        Status::Conflict => RunnerStoreError::Exists,
        Status::BadRequest => RunnerStoreError::BadTtl,
        _ => {
            error!("the UI cannot make a token: {}", resp.message);
            RunnerStoreError::Unavailable
        }
    }
}

/// Makes the identity if it is new, then the token with `token`.
///
/// If the token step fails after this call made the identity, the identity is removed again
/// ([`RunnerStoreError::NewIdentityRemoved`]), but only by id and only while it has no rules
/// or certificates; if that is refused or fails, or the name no longer belongs to the identity
/// made here, nothing is shown and [`RunnerStoreError::NewIdentityLeft`] says it stayed.
fn issue_with(
    store: &Store,
    actor: &UiActor,
    who: &TokenFor,
    ttl_secs: u32,
    token: impl FnOnce(&Store, &IdentityName, Acting<'_>) -> AccessReply,
) -> Result<IssuedToken, RunnerStoreError> {
    if store.state() != SealState::Unsealed {
        return Err(RunnerStoreError::Sealed);
    }
    // Built once, before anything is written: a bad detail fails the request, and the
    // rollback below cannot be skipped by it.
    let acting = acting_of(actor)?;
    let ttl = Duration::from_secs(u64::from(ttl_secs));
    if !(EnrollmentToken::MIN_TTL..=EnrollmentToken::MAX_TTL).contains(&ttl) {
        return Err(RunnerStoreError::BadTtl);
    }
    // No CA, no enrollment: refuse before an identity is made, and before looking one up.
    match ca::cached(store).unwrap_or_else(|| ca::refresh(store)) {
        CaState::Ready(_) => {}
        CaState::Missing => return Err(RunnerStoreError::NoCa),
        CaState::Damaged(why) => {
            error!("the UI cannot make a token: {why}");
            return Err(RunnerStoreError::Unavailable);
        }
    }
    let (name, made) = match who {
        TokenFor::Existing(name) => (name, None),
        TokenFor::New(name, kind) => {
            let kind = match kind {
                RunnerKind::Runner => IdentityKind::Runner,
                RunnerKind::Personal => IdentityKind::Personal,
            };
            let info = store
                .create_identity_as(acting.clone(), name, kind)
                .map_err(|e| map_err(&e))?;
            (name, Some(info.id))
        }
    };
    let issued = token(store, name, acting.clone())
        .map_err(|resp| map_refusal(&resp))
        .and_then(|resp| {
            let reply = TokenReply::decode(&resp.body).map_err(|_| {
                error!("the UI cannot read the token reply");
                RunnerStoreError::Unavailable
            })?;
            // The token's own text carries its id, which is not secret.
            let token_id = EnrollmentToken::parse(reply.token.as_bytes())
                .map_err(|_| RunnerStoreError::Unavailable)?
                .id()
                .to_string();
            Ok(IssuedToken {
                name: name.to_string(),
                created: made.is_some(),
                token: reply.token,
                token_id,
                expires_at: reply.expires_at,
                pin: reply.pin,
                server_name: reply.server_name,
            })
        });
    let Some(expected) = made else {
        return issued;
    };
    match issued {
        Ok(i) => {
            // The token was made for whatever the name meant at that moment: it must be the
            // identity made here.
            // If the check itself fails (sealed in between), the identity stays: say so.
            let Ok(list) = store.list_identities() else {
                error!("the UI could not check its new identity `{name}`: token dropped");
                return Err(RunnerStoreError::NewIdentityLeft);
            };
            let same = list.iter().any(|x| &x.name == name && x.id == expected);
            if same {
                Ok(i)
            } else {
                error!("the UI's new identity `{name}` changed during the request: token dropped");
                Err(RunnerStoreError::NewIdentityLeft)
            }
        }
        Err(e) => match store.delete_identity_if_as(acting, name, expected) {
            Ok(()) => {
                error!("the UI removed the new identity `{name}` again: the token failed ({e})");
                Err(RunnerStoreError::NewIdentityRemoved)
            }
            // Someone else removed it in between: it is gone all the same.
            Err(AccessError::NoSuchIdentity) => {
                error!("the UI's new identity `{name}` was already gone after a failure ({e})");
                Err(RunnerStoreError::NewIdentityRemoved)
            }
            Err(del) => {
                error!("the UI could not remove the new identity `{name}` after a failure: {del}");
                Err(RunnerStoreError::NewIdentityLeft)
            }
        },
    }
}

impl RunnerStore for StoreRunners {
    fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError> {
        // Two separate reads: an identity created or removed between them can show a
        // transient rule mismatch. Harmless.
        let mut identities = self.store.list_identities().map_err(|e| map_err(&e))?;
        let mut by_name: HashMap<IdentityName, Vec<RunnerScope>> = HashMap::new();
        for r in self.store.list_rules(None).map_err(|e| map_err(&e))? {
            by_name
                .entry(r.identity)
                .or_default()
                .push(scope_of(&r.rule));
        }
        identities.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        Ok(identities
            .into_iter()
            .filter_map(|i| {
                let scopes = by_name.remove(&i.name).unwrap_or_default();
                row_of(&i, scopes)
            })
            .collect())
    }

    /// As `serafd identity add` (for a new identity) and `serafd token create`: the token
    /// comes from [`token_create`], the one implementation the CLI uses too. The CA and the
    /// lifetime are checked before a new identity is made, so the usual refusals leave
    /// nothing behind; if the token still fails, the identity this request made is removed.
    fn issue_token(
        &self,
        actor: &UiActor,
        who: &TokenFor,
        ttl_secs: u32,
    ) -> Result<IssuedToken, RunnerStoreError> {
        let server_name = self.server_name.as_deref();
        issue_with(&self.store, actor, who, ttl_secs, |store, name, acting| {
            token_create(store, acting, server_name, name, ttl_secs)
        })
    }

    fn revoke(&self, actor: &UiActor, name: &IdentityName) -> Result<(), RunnerStoreError> {
        self.store
            .revoke_identity_as(acting_of(actor)?, name)
            .map_err(|e| map_err(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seraf_store::{KdfParams, Passphrase, Pattern, RecoveryKey, Rule};

    use crate::control::{Response, Status, WireState};
    use seraf_auth::audit::Actor;

    fn ui_user(name: &str, uid: Option<u32>) -> UiActor {
        UiActor {
            actor: Actor::User(seraf_auth::Username::parse(name).unwrap()),
            peer_uid: uid,
            session: Some("ab12cd34".to_owned()),
        }
    }

    fn store_with_ca() -> Store {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(b"correct horse battery staple 42").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let (record, key, _) = ca::generate(ca::next_id(&store).unwrap(), ca::now()).unwrap();
        store.put_ca(&record, &key).unwrap();
        ca::refresh(&store);
        store
    }

    fn fail(_: &Store, _: &IdentityName, _: Acting<'_>) -> AccessReply {
        Err(Response::new(
            Status::Error,
            WireState::Unsealed,
            "forced failure",
        ))
    }

    fn actions(store: &Store) -> Vec<String> {
        store
            .audit_events(50)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect()
    }

    #[test]
    fn a_failed_token_removes_the_identity_this_call_made() {
        let store = store_with_ca();
        let name = IdentityName::new("ci-runner-07").unwrap();

        // An existing identity stays, and so does the plain error.
        store.create_identity(&name, IdentityKind::Runner).unwrap();
        let e = issue_with(
            &store,
            &UiActor::bare(Actor::Container),
            &TokenFor::Existing(name.clone()),
            900,
            fail,
        )
        .unwrap_err();
        assert_eq!(e, RunnerStoreError::Unavailable);
        assert_eq!(store.list_identities().unwrap().len(), 1);
        store.delete_identity(&name).unwrap();

        // A new one is removed again, and the store's log shows both steps.
        let new = TokenFor::New(name.clone(), RunnerKind::Runner);
        let user = ui_user("alice", Some(501));
        let e = issue_with(&store, &user, &new, 900, fail).unwrap_err();
        assert_eq!(e, RunnerStoreError::NewIdentityRemoved);
        assert_eq!(store.list_identities().unwrap().len(), 0);
        let actions = actions(&store);
        assert!(
            actions.iter().any(|a| a == "identity.create"),
            "{actions:?}"
        );
        assert!(
            actions.iter().any(|a| a == "identity.delete"),
            "{actions:?}"
        );
        // Both steps carry the user, not `container`.
        let events = store.audit_events(50).unwrap();
        for action in ["identity.create", "identity.delete"] {
            let e = events.iter().find(|e| e.action == action).unwrap();
            assert_eq!(e.actor, "user:alice", "{action}");
            assert!(
                e.detail.ends_with(" uid=501 session=ab12cd34"),
                "{action}: {}",
                e.detail
            );
        }
    }

    #[test]
    fn an_identity_that_gained_a_rule_is_left_behind_not_deleted() {
        let store = store_with_ca();
        let name = IdentityName::new("ci-runner-08").unwrap();
        let new = TokenFor::New(name.clone(), RunnerKind::Runner);
        let e = issue_with(
            &store,
            &UiActor::bare(Actor::Container),
            &new,
            900,
            |s, n, a| {
                s.add_rule(n, &Rule::Repository(Pattern::Any)).unwrap();
                fail(s, n, a)
            },
        )
        .unwrap_err();
        assert_eq!(e, RunnerStoreError::NewIdentityLeft);
        assert_eq!(store.list_identities().unwrap().len(), 1);
        assert_eq!(store.list_rules(None).unwrap().len(), 1);
    }

    #[test]
    fn a_token_for_a_replaced_identity_is_not_shown() {
        let store = store_with_ca();
        let name = IdentityName::new("ci-runner-09").unwrap();
        let new = TokenFor::New(name.clone(), RunnerKind::Runner);
        // The identity is removed and made again while the token is made: a token for the
        // other one must not be handed out, and nothing is deleted.
        let e = issue_with(
            &store,
            &UiActor::bare(Actor::Container),
            &new,
            900,
            |s, n, _| {
                s.delete_identity(n).unwrap();
                s.create_identity(n, IdentityKind::Runner).unwrap();
                token_create(s, &Actor::Container, None, n, 900)
            },
        )
        .unwrap_err();
        assert_eq!(e, RunnerStoreError::NewIdentityLeft);
        assert_eq!(store.list_identities().unwrap().len(), 1);
    }

    #[test]
    fn no_ca_comes_before_a_missing_identity() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(b"correct horse battery staple 42").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let name = IdentityName::new("nobody").unwrap();
        let e = issue_with(
            &store,
            &UiActor::bare(Actor::Container),
            &TokenFor::Existing(name),
            900,
            fail,
        )
        .unwrap_err();
        assert_eq!(e, RunnerStoreError::NoCa);
    }

    #[test]
    fn a_ui_token_and_a_revoke_carry_the_uid_and_session_but_cli_rows_do_not() {
        let store = Arc::new(store_with_ca());
        let runners = StoreRunners::new(store.clone());
        let user = ui_user("alice", Some(501));
        let new = TokenFor::New(
            IdentityName::new("ci-runner-10").unwrap(),
            RunnerKind::Runner,
        );
        runners.issue_token(&user, &new, 900).unwrap();
        runners
            .revoke(&user, &IdentityName::new("ci-runner-10").unwrap())
            .unwrap();
        // A CLI-style write on another identity: container, no detail.
        let cli = IdentityName::new("cli-runner").unwrap();
        store.create_identity(&cli, IdentityKind::Runner).unwrap();
        token_create(&store, &Actor::Container, None, &cli, 900).unwrap();

        let events = store.audit_events(50).unwrap();
        let mut ui_rows = 0;
        for e in &events {
            if e.actor == "user:alice" {
                ui_rows += 1;
                assert!(
                    e.detail.ends_with(" uid=501 session=ab12cd34"),
                    "{}: {}",
                    e.action,
                    e.detail
                );
            } else {
                assert!(
                    !e.detail.contains("uid=") && !e.detail.contains("session="),
                    "{}: {}",
                    e.action,
                    e.detail
                );
            }
        }
        // identity create, token create, revoke.
        assert_eq!(ui_rows, 3, "{events:?}");
        assert!(events.iter().any(|e| e.actor == "container"));
    }

    #[test]
    fn a_missing_peer_uid_is_written_as_none_and_a_bad_detail_fails_the_request() {
        let store = Arc::new(store_with_ca());
        let runners = StoreRunners::new(store.clone());
        let name = IdentityName::new("ci-runner-11").unwrap();
        let new = TokenFor::New(name.clone(), RunnerKind::Runner);
        let bad = UiActor {
            session: Some("has space".to_owned()),
            ..ui_user("alice", None)
        };
        assert_eq!(
            runners.issue_token(&bad, &new, 900).err(),
            Some(RunnerStoreError::Unavailable)
        );
        // Nothing was written without attribution.
        assert_eq!(store.list_identities().unwrap().len(), 0);
        runners
            .issue_token(&ui_user("alice", None), &new, 900)
            .unwrap();
        let events = store.audit_events(50).unwrap();
        let ui: Vec<_> = events.iter().filter(|e| e.actor == "user:alice").collect();
        assert_eq!(ui.len(), 2, "{events:?}");
        assert!(
            ui.iter()
                .all(|e| e.detail.ends_with(" uid=none session=ab12cd34"))
        );
    }
}
