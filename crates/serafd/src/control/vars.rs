//! The variable requests: list, set and delete.
//!
//! Values arrive only inside `VarSet` and are never echoed: no message and no
//! body contains one, and nothing here logs a request.

use seraf_core::{
    EnvironmentName, MAX_VALUE_LEN, RepositorySlug, SecretValue, ValueError, VariableName,
};
use seraf_store::{
    ListedVariable, SealState, SecuredChoice, SetOutcome, Store, StoreError, Target,
};
use zeroize::Zeroizing;

use super::protocol::{
    MAX_BODY, Request, Response, Selector, Status, VarEntry, WireState, encode_list,
};

/// Applies a variable request. Any other request is a bad request.
pub(crate) fn handle(store: &Store, req: Request) -> Response {
    let state = WireState::from(store.state());
    let outcome = match req {
        Request::VarList(selector) => list(store, state, &selector),
        Request::VarSet {
            target,
            name,
            secured,
            create,
            value,
        } => set(store, state, &target, &name, secured, create, value),
        Request::VarDelete { target, name } => delete(store, state, &target, &name),
        _ => Err(Response::new(
            Status::BadRequest,
            state,
            "not a variable request: use the `serafd` command of the same version as the daemon",
        )),
    };
    outcome.unwrap_or_else(|refusal| refusal)
}

type Reply = Result<Response, Response>;

fn fail(status: Status, state: WireState, message: impl Into<String>) -> Response {
    Response::new(status, state, message)
}

/// The generic mapping of store errors to responses.
fn store_failure(err: &StoreError, state: WireState) -> Response {
    match err {
        StoreError::Sealed | StoreError::NotInitialized => {
            fail(Status::InvalidState, state, err.to_string())
        }
        _ => fail(Status::Error, state, err.to_string()),
    }
}

/// Refuses early unless the store is unsealed, so the answer does not depend on the request.
fn require_unsealed(store: &Store, state: WireState) -> Result<(), Response> {
    match store.state() {
        SealState::Unsealed => Ok(()),
        SealState::Sealed => Err(store_failure(&StoreError::Sealed, state)),
        SealState::Uninitialized => Err(store_failure(&StoreError::NotInitialized, state)),
    }
}

fn missing_repository(state: WireState, slug: &RepositorySlug) -> Response {
    fail(
        Status::NotFound,
        state,
        format!(
            "repository '{slug}' does not exist: check the spelling (names are case-sensitive), or create it with `serafd var set --create`"
        ),
    )
}

fn missing_environment(state: WireState, slug: &RepositorySlug, env: &EnvironmentName) -> Response {
    fail(
        Status::NotFound,
        state,
        format!(
            "environment '{env}' does not exist in repository '{slug}': check the spelling (names are case-sensitive), or create it with `serafd var set --create`"
        ),
    )
}

/// Looks up the target of a request, creating a missing repository or environment if `create`.
fn resolve(
    store: &Store,
    state: WireState,
    selector: &Selector,
    create: bool,
) -> Result<Target, Response> {
    let err = |e: StoreError| store_failure(&e, state);
    match selector {
        Selector::Global => Ok(Target::Global),
        Selector::Repository(slug) => {
            let repo = if create {
                store.ensure_repository(slug).map_err(err)?
            } else {
                store
                    .find_repository(slug)
                    .map_err(err)?
                    .ok_or_else(|| missing_repository(state, slug))?
            };
            Ok(Target::Repository(repo))
        }
        Selector::Environment(slug, env) => {
            let repo = if create {
                store.ensure_repository(slug).map_err(err)?
            } else {
                store
                    .find_repository(slug)
                    .map_err(err)?
                    .ok_or_else(|| missing_repository(state, slug))?
            };
            let env = if create {
                store.ensure_environment(&repo, env).map_err(err)?
            } else {
                store
                    .find_environment(&repo, env)
                    .map_err(err)?
                    .ok_or_else(|| missing_environment(state, slug, env))?
            };
            Ok(Target::Environment(env))
        }
        Selector::All => Err(fail(
            Status::BadRequest,
            state,
            "a target is needed, not all variables: name one with --global, --repo or --env",
        )),
    }
}

fn entry(listed: &ListedVariable) -> VarEntry {
    VarEntry {
        repository: listed.repository.clone(),
        environment: listed.environment.clone(),
        name: listed.info.name.clone(),
        secured: listed.info.secured,
        version: listed.info.current_version,
        updated_at: listed.info.updated_at,
    }
}

fn selected(selector: &Selector, listed: &ListedVariable) -> bool {
    match selector {
        Selector::All => true,
        Selector::Global => listed.repository.is_none(),
        Selector::Repository(slug) => listed.repository.as_ref() == Some(slug),
        Selector::Environment(slug, env) => {
            listed.repository.as_ref() == Some(slug) && listed.environment.as_ref() == Some(env)
        }
    }
}

fn list(store: &Store, state: WireState, selector: &Selector) -> Reply {
    require_unsealed(store, state)?;
    // A repository or environment that does not exist is an error, not an empty list.
    resolve_for_list(store, state, selector)?;
    let all = store
        .list_all_variables()
        .map_err(|e| store_failure(&e, state))?;
    let entries: Vec<VarEntry> = all
        .iter()
        .filter(|l| selected(selector, l))
        .map(entry)
        .collect();
    list_response(&entries, state, MAX_BODY)
}

/// The listing as a response. A body over `max_body` is an error, never a cut-off list.
fn list_response(entries: &[VarEntry], state: WireState, max_body: usize) -> Reply {
    let body = encode_list(entries).map_err(|_| {
        fail(
            Status::Error,
            state,
            "cannot encode the listing: see the serafd log, then try again",
        )
    })?;
    if body.len() > max_body {
        return Err(fail(
            Status::Error,
            state,
            "too many variables to list: narrow it with --repo or --env",
        ));
    }
    let count = entries.len();
    let noun = if count == 1 { "variable" } else { "variables" };
    Ok(Response::new(Status::Ok, state, format!("{count} {noun}")).with_body(body))
}

fn resolve_for_list(store: &Store, state: WireState, selector: &Selector) -> Result<(), Response> {
    if matches!(selector, Selector::All | Selector::Global) {
        return Ok(());
    }
    resolve(store, state, selector, false).map(|_| ())
}

fn set(
    store: &Store,
    state: WireState,
    target: &Selector,
    name: &VariableName,
    secured: SecuredChoice,
    create: bool,
    mut value: Zeroizing<Vec<u8>>,
) -> Reply {
    require_unsealed(store, state)?;
    let value = value_from_bytes(&mut value, state)?;
    let target = resolve(store, state, target, create)?;
    match store.put_variable(&target, name, &value, secured) {
        Ok(outcome) => Ok(Response::new(
            Status::Ok,
            state,
            set_message(name, &target, outcome),
        )),
        Err(StoreError::CannotUnsecure) => Err(fail(
            Status::Conflict,
            state,
            format!(
                "{name} is secured and cannot be made plain; \
                 delete it with `serafd var rm` and set it again"
            ),
        )),
        Err(e) => Err(store_failure(&e, state)),
    }
}

/// What is wrong with a value, in words that never repeat it.
fn value_problem(err: &ValueError) -> String {
    match err {
        ValueError::TooLong { .. } => format!(
            "the value is too long: the maximum is {MAX_VALUE_LEN} bytes; shorten it and try again"
        ),
        ValueError::ContainsNul => {
            "the value contains a NUL character: remove it and try again".into()
        }
    }
}

/// Moves the bytes into a validated value. The bytes are zeroized on every path.
fn value_from_bytes(
    bytes: &mut Zeroizing<Vec<u8>>,
    state: WireState,
) -> Result<SecretValue, Response> {
    match String::from_utf8(std::mem::take(&mut **bytes)) {
        Ok(text) => {
            SecretValue::new(text).map_err(|e| fail(Status::BadRequest, state, value_problem(&e)))
        }
        Err(e) => {
            // Zeroized when dropped.
            drop(Zeroizing::new(e.into_bytes()));
            Err(fail(
                Status::BadRequest,
                state,
                "the value is not valid UTF-8: use a UTF-8 text value and try again",
            ))
        }
    }
}

fn set_message(name: &VariableName, target: &Target, outcome: SetOutcome) -> String {
    let mut notes = String::from(if outcome.secured { "secured" } else { "plain" });
    if outcome.created {
        notes.push_str(", new");
    }
    if outcome.newly_secured {
        notes.push_str(", now secured");
    }
    format!(
        "{name} set in {}: version {} ({notes})",
        target.describe(),
        outcome.version
    )
}

fn delete(store: &Store, state: WireState, selector: &Selector, name: &VariableName) -> Reply {
    require_unsealed(store, state)?;
    let target = resolve(store, state, selector, false)?;
    match store.delete_variable(&target, name) {
        Ok(true) => Ok(Response::new(
            Status::Ok,
            state,
            format!("{name} deleted from {}", target.describe()),
        )),
        Ok(false) => Err(fail(
            Status::NotFound,
            state,
            format!(
                "{name} does not exist in {}: see `serafd var ls`",
                target.describe()
            ),
        )),
        Err(e) => Err(store_failure(&e, state)),
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use seraf_store::{KdfParams, RecoveryKey};

    use super::*;
    use crate::control::protocol::decode_list;
    use crate::control::server::dispatch;

    const PW: &[u8] = b"a long enough test passphrase";
    const MARKER: &str = "zq-marker-5d1e8b";

    fn secret(b: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b.to_vec())
    }

    fn slug(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn env(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn name(s: &str) -> VariableName {
        VariableName::new(s).unwrap()
    }

    fn kdf() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    fn unsealed_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        let key = RecoveryKey::generate().unwrap();
        let r = dispatch(
            &store,
            kdf(),
            Request::Init {
                passphrase: secret(PW),
                recovery_key: secret(key.to_text().expose_secret().as_bytes()),
            },
        );
        assert_eq!(r.status, Status::Ok);
        store
    }

    fn call(store: &Store, req: Request) -> Response {
        dispatch(store, kdf(), req)
    }

    fn set(
        store: &Store,
        target: Selector,
        n: &str,
        secured: SecuredChoice,
        create: bool,
        value: &[u8],
    ) -> Response {
        call(
            store,
            Request::VarSet {
                target,
                name: name(n),
                secured,
                create,
                value: secret(value),
            },
        )
    }

    fn listing(store: &Store, selector: Selector) -> Vec<String> {
        let r = call(store, Request::VarList(selector));
        assert!(r.status == Status::Ok, "expected an ok response");
        decode_list(&r.body)
            .unwrap()
            .iter()
            .map(|e| {
                format!(
                    "{}/{}/{}{}",
                    e.repository.as_ref().map_or("-", |r| r.as_str()),
                    e.environment.as_ref().map_or("-", |r| r.as_str()),
                    e.name,
                    if e.secured { "!" } else { "" }
                )
            })
            .collect()
    }

    fn env_target() -> Selector {
        Selector::Environment(slug("myapp"), env("production"))
    }

    #[test]
    fn a_sealed_or_uninitialized_store_is_an_invalid_state_for_all_three() {
        let fresh = Store::open_in_memory().unwrap();
        let sealed = unsealed_store();
        sealed.seal();
        for (store, state) in [
            (&fresh, WireState::Uninitialized),
            (&sealed, WireState::Sealed),
        ] {
            for req in [
                Request::VarList(Selector::All),
                Request::VarList(Selector::Global),
                Request::VarSet {
                    target: Selector::Global,
                    name: name("K"),
                    secured: SecuredChoice::Keep,
                    create: false,
                    value: secret(b"v"),
                },
                Request::VarDelete {
                    target: Selector::Global,
                    name: name("K"),
                },
            ] {
                let r = call(store, req);
                assert_eq!((r.status, r.state), (Status::InvalidState, state));
                assert!(r.body.is_empty());
            }
        }
    }

    #[test]
    fn a_missing_repository_or_environment_is_not_found_unless_created() {
        let s = unsealed_store();
        let r = set(
            &s,
            Selector::Repository(slug("myapp")),
            "K",
            SecuredChoice::Keep,
            false,
            b"v",
        );
        assert_eq!(r.status, Status::NotFound);
        assert!(r.message.starts_with("repository 'myapp' does not exist: "));
        let r = set(&s, env_target(), "K", SecuredChoice::Keep, false, b"v");
        assert_eq!(r.status, Status::NotFound);
        assert!(r.message.starts_with("repository 'myapp' does not exist: "));
        // Case matters.
        let r = set(&s, env_target(), "K", SecuredChoice::Keep, true, b"v");
        assert!(r.status == Status::Ok, "expected an ok response");
        assert_eq!(
            r.message,
            "K set in environment myapp/production: version 1 (secured, new)"
        );
        let r = set(
            &s,
            Selector::Environment(slug("myapp"), env("Production")),
            "K",
            SecuredChoice::Keep,
            false,
            b"v",
        );
        assert_eq!(r.status, Status::NotFound);
        assert!(
            r.message
                .starts_with("environment 'Production' does not exist in repository 'myapp': ")
        );
        let r = set(
            &s,
            Selector::Repository(slug("MyApp")),
            "K",
            SecuredChoice::Keep,
            false,
            b"v",
        );
        assert_eq!(r.status, Status::NotFound);
        // The same goes for delete and for listing a specific target.
        let r = call(
            &s,
            Request::VarDelete {
                target: Selector::Repository(slug("nope")),
                name: name("K"),
            },
        );
        assert_eq!(r.status, Status::NotFound);
        assert_eq!(
            call(&s, Request::VarList(Selector::Repository(slug("nope")))).status,
            Status::NotFound
        );
        assert_eq!(
            call(
                &s,
                Request::VarList(Selector::Environment(slug("myapp"), env("nope")))
            )
            .status,
            Status::NotFound
        );
        // A listing of everything or of the global scope never needs a target.
        assert_eq!(call(&s, Request::VarList(Selector::All)).status, Status::Ok);
        assert_eq!(
            call(&s, Request::VarList(Selector::Global)).status,
            Status::Ok
        );
    }

    #[test]
    fn keep_secured_and_plain_behave_as_specified() {
        let s = unsealed_store();
        let g = || Selector::Global;
        let msg = |r: Response| (r.status, r.message);
        use SecuredChoice::{Keep, Plain, Secured};
        assert_eq!(
            msg(set(&s, g(), "A", Keep, false, b"v")),
            (
                Status::Ok,
                "A set in global: version 1 (secured, new)".into()
            )
        );
        assert_eq!(
            msg(set(&s, g(), "B", Plain, false, b"v")),
            (Status::Ok, "B set in global: version 1 (plain, new)".into())
        );
        // Keep leaves a plain variable plain; secured upgrades it for good.
        assert_eq!(
            msg(set(&s, g(), "B", Keep, false, b"w")),
            (Status::Ok, "B set in global: version 2 (plain)".into())
        );
        assert_eq!(
            msg(set(&s, g(), "B", Secured, false, b"x")),
            (
                Status::Ok,
                "B set in global: version 3 (secured, now secured)".into()
            )
        );
        // Plain on a secured variable is a conflict and writes nothing.
        let r = set(&s, g(), "B", Plain, false, b"y");
        assert_eq!(r.status, Status::Conflict);
        assert!(r.message.contains("B is secured and cannot be made plain"));
        assert!(r.message.contains("serafd var rm"));
        assert_eq!(
            msg(set(&s, g(), "B", Keep, false, b"z")),
            (Status::Ok, "B set in global: version 4 (secured)".into())
        );
        assert_eq!(listing(&s, Selector::Global), ["-/-/A!", "-/-/B!"]);
    }

    #[test]
    fn listing_filters_by_scope() {
        let s = unsealed_store();
        use SecuredChoice::{Keep, Plain};
        set(&s, Selector::Global, "G", Plain, false, b"v");
        set(&s, Selector::Repository(slug("a")), "R", Keep, true, b"v");
        set(
            &s,
            Selector::Environment(slug("a"), env("dev")),
            "D",
            Plain,
            true,
            b"v",
        );
        set(
            &s,
            Selector::Environment(slug("a"), env("prod")),
            "P",
            Keep,
            true,
            b"v",
        );
        set(&s, Selector::Repository(slug("b")), "X", Keep, true, b"v");
        assert_eq!(
            listing(&s, Selector::All),
            ["-/-/G", "a/-/R!", "a/dev/D", "a/prod/P!", "b/-/X!"]
        );
        assert_eq!(listing(&s, Selector::Global), ["-/-/G"]);
        // A repository lists its own variables and those of all its environments.
        assert_eq!(
            listing(&s, Selector::Repository(slug("a"))),
            ["a/-/R!", "a/dev/D", "a/prod/P!"]
        );
        assert_eq!(
            listing(&s, Selector::Environment(slug("a"), env("dev"))),
            ["a/dev/D"]
        );
        // An existing repository with no variables lists nothing, and says so.
        set(
            &s,
            Selector::Environment(slug("c"), env("e")),
            "K",
            Keep,
            true,
            b"v",
        );
        let r = call(
            &s,
            Request::VarDelete {
                target: Selector::Environment(slug("c"), env("e")),
                name: name("K"),
            },
        );
        assert_eq!(r.status, Status::Ok);
        let r = call(&s, Request::VarList(Selector::Repository(slug("c"))));
        assert_eq!((r.status, r.message.as_str()), (Status::Ok, "0 variables"));
        assert_eq!(
            call(&s, Request::VarList(Selector::Global)).message,
            "1 variable"
        );
    }

    #[test]
    fn delete_removes_a_variable_and_a_missing_one_is_not_found() {
        let s = unsealed_store();
        set(&s, env_target(), "K", SecuredChoice::Keep, true, b"v");
        let del = |n: &str| {
            call(
                &s,
                Request::VarDelete {
                    target: env_target(),
                    name: name(n),
                },
            )
        };
        let r = del("K");
        assert_eq!(
            (r.status, r.message.as_str()),
            (Status::Ok, "K deleted from environment myapp/production")
        );
        let r = del("K");
        assert_eq!(
            (r.status, r.message.as_str()),
            (
                Status::NotFound,
                "K does not exist in environment myapp/production: see `serafd var ls`"
            )
        );
        assert!(listing(&s, Selector::All).is_empty());
    }

    #[test]
    fn invalid_values_are_bad_requests_without_the_value_in_the_message() {
        let s = unsealed_store();
        for value in [
            &[0xff, 0xfe, b'z'][..],
            b"has\0nul",
            &vec![b'x'; seraf_core::MAX_VALUE_LEN + 1],
        ] {
            let r = set(&s, Selector::Global, "K", SecuredChoice::Keep, false, value);
            assert_eq!(r.status, Status::BadRequest);
            assert!(!r.message.contains("nul") || r.message.contains("NUL"));
        }
        let r = set(
            &s,
            Selector::Global,
            "K",
            SecuredChoice::Keep,
            false,
            &[0xff],
        );
        assert!(r.message.starts_with("the value is not valid UTF-8: "));
        assert!(listing(&s, Selector::All).is_empty());
        // Empty is a valid value.
        let r = set(&s, Selector::Global, "E", SecuredChoice::Keep, false, b"");
        assert_eq!(r.status, Status::Ok);
    }

    #[test]
    fn no_response_ever_contains_the_value() {
        let s = unsealed_store();
        let value = MARKER.as_bytes();
        use SecuredChoice::{Keep, Plain, Secured};
        let mut responses = vec![
            set(&s, env_target(), "K", Keep, false, value),
            set(&s, env_target(), "K", Keep, true, value),
            set(&s, env_target(), "K", Plain, true, value),
            set(&s, env_target(), "K", Secured, true, value),
            set(&s, env_target(), "K", Plain, true, value),
            set(&s, Selector::Global, "K", Keep, false, value),
            set(&s, Selector::Global, "bad", Keep, false, &[0xff, 0xfe]),
            call(&s, Request::VarList(Selector::All)),
            call(&s, Request::VarList(env_target())),
            call(
                &s,
                Request::VarDelete {
                    target: env_target(),
                    name: name("K"),
                },
            ),
            call(
                &s,
                Request::VarDelete {
                    target: env_target(),
                    name: name("K"),
                },
            ),
        ];
        s.seal();
        responses.push(set(&s, Selector::Global, "K", Keep, false, value));
        for r in responses {
            assert!(!r.message.contains(MARKER));
            assert!(!String::from_utf8_lossy(&r.body).contains(MARKER));
        }
        // Nor does any audit entry.
        let s2 = unsealed_store();
        set(&s2, env_target(), "K", Keep, true, value);
        set(&s2, env_target(), "K", Secured, true, value);
        for e in s2.audit_events(100).unwrap() {
            assert!(!e.detail.contains(MARKER) && !e.action.contains(MARKER));
        }
    }

    #[test]
    fn the_listing_is_refused_not_cut_when_it_is_too_large() {
        let entry = |n: &str| VarEntry {
            repository: None,
            environment: None,
            name: name(n),
            secured: true,
            version: 1,
            updated_at: 0,
        };
        let entries = [entry("A"), entry("B"), entry("C")];
        let size = encode_list(&entries).unwrap().len();
        let ok = list_response(&entries, WireState::Unsealed, size).unwrap();
        assert_eq!(ok.body.len(), size);
        let refused = list_response(&entries, WireState::Unsealed, size - 1).unwrap_err();
        assert_eq!(refused.status, Status::Error);
        assert!(refused.message.contains("narrow it"));
        assert!(refused.body.is_empty());
    }
}
