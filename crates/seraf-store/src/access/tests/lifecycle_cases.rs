//! Variable lifecycle (ADR 0024): masking, the fetch path's work class, the audit queue and
//! the integrity of the lifecycle rows.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use seraf_auth::audit::Actor;

use super::*;
use crate::lifecycle::{ExpirySpec, Lifecycle, LifecycleChange, Reminders, Withheld};
use crate::variables::{Gate, TargetName, resolve_in};

fn fixture() -> Fixture {
    let f = with_variables(&[
        Rule::Global,
        repo_rule("web"),
        env_rule(Some("web"), Some("dev"), false),
    ]);
    let web = f.store.ensure_repository(&repo("web")).unwrap();
    let dev = f.store.ensure_environment(&web, &envn("dev")).unwrap();
    f.store
        .set_variable(
            &Target::Environment(dev),
            &var("BOTH"),
            &val("from-env"),
            false,
        )
        .unwrap();
    f
}

fn t_env() -> TargetName {
    TargetName::Environment(repo("web"), envn("dev"))
}
fn t_repo() -> TargetName {
    TargetName::Repository(repo("web"))
}
fn t_global() -> TargetName {
    TargetName::Global
}

fn change(
    store: &Store,
    target: &TargetName,
    name: &str,
    c: LifecycleChange,
) -> Result<crate::LifecycleOutcome, AccessError> {
    store.set_variable_lifecycle_as(&Actor::Container, target, &var(name), &c)
}

fn disable(store: &Store, target: &TargetName, name: &str) {
    change(
        store,
        target,
        name,
        LifecycleChange {
            enabled: Some(false),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
}

fn in_days(days: u32) -> LifecycleChange {
    LifecycleChange {
        expiry: ExpirySpec::Days(days),
        ..LifecycleChange::default()
    }
}

fn get(f: &Fixture, c: &Context, name: &str) -> Option<String> {
    f.store
        .read_variable(&f.principal, c, &var(name), None, peer())
        .unwrap()
        .map(|v| v.value.expose_secret().to_owned())
}

fn bulk(f: &Fixture, c: &Context, only: &[&str]) -> Vec<(String, String)> {
    let only: Vec<VariableName> = only.iter().map(|s| var(s)).collect();
    f.store
        .read_variables(&f.principal, c, true, &only, peer())
        .unwrap()
        .into_iter()
        .map(|v| {
            (
                v.name.as_str().to_owned(),
                v.value.expose_secret().to_owned(),
            )
        })
        .collect()
}

fn listed(f: &Fixture, c: &Context) -> Vec<String> {
    f.store
        .read_variable_names(&f.principal, c, peer())
        .unwrap()
        .into_iter()
        .map(|i| i.name.as_str().to_owned())
        .collect()
}

/// Rewrites a lifecycle row behind the store's back, then seals, unseals and accepts the
/// result as reviewed: the way a test gets a state (such as an expiry in the past) that the
/// normal commands refuse to create.
fn force_row(store: &Store, set_sql: &str, name: &str) {
    exec(
        store,
        &format!("UPDATE variable_lifecycle SET {set_sql} WHERE name = '{name}'"),
    );
    store.seal();
    store.unseal(&pass()).unwrap();
    let report = store.verify_access().unwrap();
    assert!(!report.is_ok());
    assert!(
        report
            .failed_rows
            .iter()
            .all(|(t, _)| *t == Table::VariableLifecycle)
    );
    store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
}

// ---- masking ----

#[test]
fn a_disabled_environment_definition_hides_the_name_at_every_broader_scope() {
    let f = fixture();
    let dev = ctx("web", Some("dev"));
    assert_eq!(get(&f, &dev, "BOTH").as_deref(), Some("from-env"));
    disable(&f.store, &t_env(), "BOTH");
    // The repository and global definitions are not served in its place.
    assert_eq!(get(&f, &dev, "BOTH"), None);
    assert!(!listed(&f, &dev).contains(&"BOTH".to_owned()));
    assert!(bulk(&f, &dev, &[]).iter().all(|(n, _)| n != "BOTH"));
    // Where the environment definition does not apply, the broader ones still work.
    assert_eq!(
        get(&f, &ctx("web", None), "BOTH").as_deref(),
        Some("from-repo")
    );
    // Enabling it again serves it again.
    change(
        &f.store,
        &t_env(),
        "BOTH",
        LifecycleChange {
            enabled: Some(true),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
    assert_eq!(get(&f, &dev, "BOTH").as_deref(), Some("from-env"));
}

#[test]
fn a_disabled_repository_definition_hides_the_global_one_and_leaves_the_environment_one() {
    let f = fixture();
    disable(&f.store, &t_repo(), "BOTH");
    let web = ctx("web", None);
    assert_eq!(get(&f, &web, "BOTH"), None);
    // The environment definition is more specific, so it still wins.
    assert_eq!(
        get(&f, &ctx("web", Some("dev")), "BOTH").as_deref(),
        Some("from-env")
    );
}

#[test]
fn a_disabled_global_definition_hides_only_itself() {
    let f = fixture();
    disable(&f.store, &t_global(), "BOTH");
    assert_eq!(
        get(&f, &ctx("web", None), "BOTH").as_deref(),
        Some("from-repo")
    );
    disable(&f.store, &t_global(), "G_ONLY");
    assert_eq!(get(&f, &ctx("web", None), "G_ONLY"), None);
    assert_eq!(
        get(&f, &ctx("web", None), "S_GLOBAL").as_deref(),
        Some("secret-global")
    );
}

#[test]
fn without_the_global_rule_a_global_row_changes_nothing() {
    let f = with_variables(&[repo_rule("web")]);
    disable(&f.store, &t_global(), "BOTH");
    // The identity cannot see global definitions at all, with or without the row.
    assert_eq!(
        get(&f, &ctx("web", None), "BOTH").as_deref(),
        Some("from-repo")
    );
    assert_eq!(get(&f, &ctx("web", None), "G_ONLY"), None);
    // A repository row still hides what it should.
    disable(&f.store, &t_repo(), "BOTH");
    assert_eq!(get(&f, &ctx("web", None), "BOTH"), None);
}

#[test]
fn a_row_still_hides_the_name_after_its_variable_is_gone() {
    let f = fixture();
    disable(&f.store, &t_repo(), "BOTH");
    // Someone deletes the variable rows behind the store's back, hoping to unmask the
    // global one. The lifecycle row names the variable, so it still withholds.
    exec(
        &f.store,
        "DELETE FROM variables WHERE name = 'BOTH' AND scope = 2",
    );
    assert_eq!(get(&f, &ctx("web", None), "BOTH"), None);
    assert_eq!(
        get(&f, &ctx("web", Some("dev")), "BOTH").as_deref(),
        Some("from-env")
    );
}

#[test]
fn a_withheld_definition_hides_every_version() {
    let f = fixture();
    let c = ctx("web", None);
    let read = |version| {
        f.store
            .read_variable(&f.principal, &c, &var("R1"), version, peer())
            .unwrap()
            .map(|v| v.value.expose_secret().to_owned())
    };
    assert_eq!(read(Some(1)).as_deref(), Some("first"));
    disable(&f.store, &t_repo(), "R1");
    assert_eq!(read(None), None);
    assert_eq!(read(Some(1)), None);
    assert_eq!(read(Some(2)), None);
    // A missing version of a served variable is still just missing.
    change(
        &f.store,
        &t_repo(),
        "R1",
        LifecycleChange {
            enabled: Some(true),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
    assert_eq!(read(Some(2)).as_deref(), Some("second"));
    assert_eq!(read(Some(9)), None);
}

#[test]
fn bulk_reads_leave_withheld_names_out_with_and_without_names() {
    let f = fixture();
    disable(&f.store, &t_repo(), "R1");
    let c = ctx("web", Some("dev"));
    let all = bulk(&f, &c, &[]);
    assert!(all.iter().all(|(n, _)| n != "R1"));
    assert!(all.iter().any(|(n, _)| n == "E1"));
    // Asking for the name does not bring it back, and the others still come.
    assert_eq!(
        bulk(&f, &c, &["R1", "E1"]),
        vec![("E1".to_owned(), "dev-value".to_owned())]
    );
    assert!(bulk(&f, &c, &["R1"]).is_empty());
    assert!(!listed(&f, &c).contains(&"R1".to_owned()));
}

#[test]
fn the_expiry_second_itself_is_expired() {
    let f = fixture();
    let at = change(&f.store, &t_repo(), "R1", in_days(30))
        .unwrap()
        .after
        .expires_at
        .unwrap();
    let rows = snap(&f.store);
    let c = ctx("web", None);
    for (when, served) in [(at - 1, true), (at, false), (at + 1, false)] {
        let mut hits = Vec::new();
        let found = f
            .store
            .with_unsealed(|mk, conn| {
                resolve_in(
                    mk,
                    conn,
                    &c.repository,
                    None,
                    &var("R1"),
                    None,
                    true,
                    Some(&Gate {
                        rows: &rows.data.lifecycle,
                        now: when,
                    }),
                    &mut hits,
                )
            })
            .unwrap();
        assert_eq!(found.is_some(), served, "at {when}");
        assert_eq!(hits.len(), usize::from(!served));
        if !served {
            assert_eq!(hits[0].withheld, Withheld::Expired { at });
        }
    }
}

#[test]
fn enabling_an_expired_variable_keeps_it_withheld_and_says_so() {
    let f = fixture();
    let c = ctx("web", None);
    change(&f.store, &t_repo(), "R1", in_days(30)).unwrap();
    force_row(&f.store, "expires_at = 1", "R1");
    assert_eq!(get(&f, &c, "R1"), None);
    let out = change(
        &f.store,
        &t_repo(),
        "R1",
        LifecycleChange {
            enabled: Some(true),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
    assert_eq!(out.withheld, Some(Withheld::Expired { at: 1 }));
    assert_eq!(get(&f, &c, "R1"), None);
    // A new expiry serves it again.
    change(&f.store, &t_repo(), "R1", in_days(90)).unwrap();
    assert_eq!(get(&f, &c, "R1").as_deref(), Some("second"));
}

#[test]
fn an_unchanged_past_expiry_is_kept_on_a_value_edit_and_a_changed_one_is_refused() {
    let f = fixture();
    change(&f.store, &t_repo(), "R1", in_days(30)).unwrap();
    force_row(&f.store, "expires_at = 1", "R1");
    let before = generation(&f.store);
    // Editing the value does not touch the lifecycle: no generation, no row change.
    f.store
        .put_variable_as(
            &Actor::Container,
            &t_repo(),
            &var("R1"),
            Some(&val("third")),
            crate::SecuredChoice::Keep,
        )
        .unwrap();
    assert_eq!(generation(&f.store), before);
    assert_eq!(
        f.store
            .variable_lifecycle(&t_repo(), &var("R1"))
            .unwrap()
            .expires_at,
        Some(1)
    );
    // Giving the same past time again changes nothing and is accepted.
    let out = change(
        &f.store,
        &t_repo(),
        "R1",
        LifecycleChange {
            expiry: ExpirySpec::At(1),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
    assert_eq!(out.before, out.after);
    assert_eq!(generation(&f.store), before);
    // Another past time is refused, with the server's time in the message.
    let err = change(
        &f.store,
        &t_repo(),
        "R1",
        LifecycleChange {
            expiry: ExpirySpec::At(2),
            ..LifecycleChange::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, AccessError::Lifecycle(_)), "{err:?}");
    assert!(
        err.to_string().contains("has already passed (now: "),
        "{err}"
    );
}

// ---- writes ----

#[test]
fn a_lifecycle_change_writes_no_version_and_keeps_updated_at() {
    let f = fixture();
    let c = ctx("web", None);
    let info = |f: &Fixture| {
        f.store
            .read_variable_names(&f.principal, &c, peer())
            .unwrap()
            .into_iter()
            .find(|i| i.name.as_str() == "R1")
            .unwrap()
    };
    let before = info(&f);
    let versions = count(&f.store, "SELECT count(*) FROM variable_versions");
    change(&f.store, &t_repo(), "R1", in_days(30)).unwrap();
    let after = info(&f);
    assert_eq!(after.current_version, before.current_version);
    assert_eq!(after.updated_at, before.updated_at);
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_versions"),
        versions
    );
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        1
    );
    // The default reminders came with the first expiry.
    let lc = f.store.variable_lifecycle(&t_repo(), &var("R1")).unwrap();
    assert_eq!(lc.reminders, Reminders::DEFAULT);
    assert!(lc.enabled);
}

#[test]
fn a_lifecycle_change_needs_an_existing_variable_and_a_valid_change() {
    let f = fixture();
    let err = change(&f.store, &t_repo(), "NOPE", in_days(30)).unwrap_err();
    assert!(
        matches!(err, AccessError::Store(StoreError::VariableNotFound)),
        "{err:?}"
    );
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        0
    );
    let bad = LifecycleChange {
        reminders: Some(Reminders::DEFAULT),
        ..LifecycleChange::default()
    };
    assert!(matches!(
        change(&f.store, &t_repo(), "R1", bad),
        Err(AccessError::Lifecycle(_))
    ));
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        0
    );
}

#[test]
fn creating_a_variable_removes_a_stale_row_and_deleting_one_removes_its_row() {
    let f = fixture();
    disable(&f.store, &t_repo(), "R1");
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        1
    );
    // Delete through the store: the row goes with the variable, in one generation.
    let g = generation(&f.store);
    assert!(
        f.store
            .delete_variable_as(&Actor::Container, &t_repo(), &var("R1"))
            .unwrap()
    );
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        0
    );
    assert_eq!(generation(&f.store), g + 1);
    assert!(f.store.verify_access().unwrap().is_ok());

    // A stale row (its variable removed behind the store's back) is removed when a variable
    // of that name is created again, which starts enabled.
    disable(&f.store, &t_repo(), "BOTH");
    exec(
        &f.store,
        "DELETE FROM variables WHERE name = 'BOTH' AND scope = 2",
    );
    f.store
        .put_variable_as(
            &Actor::Container,
            &t_repo(),
            &var("BOTH"),
            Some(&val("again")),
            crate::SecuredChoice::Plain,
        )
        .unwrap();
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        0
    );
    assert_eq!(get(&f, &ctx("web", None), "BOTH").as_deref(), Some("again"));
    assert!(f.store.verify_access().unwrap().is_ok());
}

#[test]
fn a_new_variable_can_start_disabled_or_with_an_expiry() {
    let f = fixture();
    let (outcome, lc) = f
        .store
        .put_variable_lifecycle_as(
            &Actor::Container,
            &t_repo(),
            &var("NEW1"),
            Some(&val("v")),
            crate::SecuredChoice::Plain,
            Some(&LifecycleChange {
                enabled: Some(false),
                expiry: ExpirySpec::Days(30),
                reminders: None,
            }),
        )
        .unwrap();
    assert!(outcome.created);
    assert!(!lc.enabled);
    assert!(lc.expires_at.is_some());
    assert_eq!(get(&f, &ctx("web", None), "NEW1"), None);
    // A failed value write leaves no row: a secured variable cannot become plain.
    let before = count(&f.store, "SELECT count(*) FROM variable_lifecycle");
    let err = f
        .store
        .put_variable_lifecycle_as(
            &Actor::Container,
            &t_repo(),
            &var("S_WEB"),
            Some(&val("v")),
            crate::SecuredChoice::Plain,
            Some(&in_days(30)),
        )
        .unwrap_err();
    assert!(
        matches!(err, AccessError::Store(StoreError::CannotUnsecure)),
        "{err:?}"
    );
    assert_eq!(
        count(&f.store, "SELECT count(*) FROM variable_lifecycle"),
        before
    );
    assert!(f.store.verify_access().unwrap().is_ok());
}

#[test]
fn lifecycle_changes_are_audited_with_the_variable_as_subject() {
    let f = fixture();
    change(
        &f.store,
        &t_repo(),
        "R1",
        LifecycleChange {
            enabled: Some(false),
            expiry: ExpirySpec::Days(30),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
    let subject = "variable:repository:web::R1";
    let disabled = audit_actions(&f.store, "variable.disable");
    assert_eq!(disabled.len(), 1);
    assert_eq!(disabled[0].subject.as_deref(), Some(subject));
    assert_eq!(disabled[0].actor, "container");
    assert!(
        disabled[0].detail.contains("generation "),
        "{}",
        disabled[0].detail
    );
    let expiry = audit_actions(&f.store, "variable.expiry");
    assert_eq!(expiry.len(), 1);
    assert_eq!(expiry[0].subject.as_deref(), Some(subject));
    // The value writes carry the subject too.
    let sets = audit_actions(&f.store, "variable.set");
    assert!(sets.iter().all(|e| e.subject.is_some()));
    assert!(
        sets.iter()
            .any(|e| e.subject.as_deref() == Some("variable:global:::G_ONLY"))
    );
    // Nothing in the log carries a value.
    for e in f.store.audit_events(1000).unwrap() {
        for needle in ["first", "second", "from-env", "secret-web"] {
            assert!(!e.detail.contains(needle), "{}", e.detail);
        }
    }
}

#[test]
fn creating_deleting_and_changing_lifecycle_are_refused_while_the_access_data_failed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    let t = TargetName::Repository(repo("web"));
    store
        .put_variable_as(
            &Actor::Container,
            &t,
            &var("A"),
            Some(&val("1")),
            crate::SecuredChoice::Plain,
        )
        .unwrap();
    change(&store, &t, "A", in_days(30)).unwrap();
    drop(store);
    // Tamper with the row, so that the check fails at the next unseal.
    Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE variable_lifecycle SET enabled = 0")
        .unwrap();
    let store = reopen(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    let integrity = |e: &AccessError| matches!(e, AccessError::AccessIntegrity);
    assert!(integrity(
        &change(&store, &t, "A", in_days(90)).unwrap_err()
    ));
    assert!(integrity(
        &store
            .put_variable_as(
                &Actor::Container,
                &t,
                &var("B"),
                Some(&val("1")),
                crate::SecuredChoice::Plain
            )
            .map_err(|e| match e {
                StoreError::AccessIntegrity => AccessError::AccessIntegrity,
                other => AccessError::Store(other),
            })
            .unwrap_err()
    ));
    assert!(matches!(
        store.delete_variable_as(&Actor::Container, &t, &var("A")),
        Err(StoreError::AccessIntegrity)
    ));
    assert!(integrity(
        &store.variable_lifecycle(&t, &var("A")).unwrap_err()
    ));
    // Updating the value of an existing variable still works.
    store
        .put_variable_as(
            &Actor::Container,
            &t,
            &var("A"),
            Some(&val("2")),
            crate::SecuredChoice::Keep,
        )
        .unwrap();
    let text = StoreError::AccessIntegrity.to_string();
    assert!(text.contains("serafd access verify"), "{text}");
}

// ---- the fetch path ----

/// Counts the log events of the closure.
fn log_events<T>(f: impl FnOnce() -> T) -> (T, usize) {
    struct Counting(Arc<AtomicUsize>);
    impl tracing::Subscriber for Counting {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let n = Arc::new(AtomicUsize::new(0));
    let out = tracing::subscriber::with_default(Counting(Arc::clone(&n)), f);
    (out, n.load(Ordering::SeqCst))
}

#[test]
fn a_withheld_name_does_the_same_work_as_a_missing_one() {
    let f = fixture();
    let c = ctx("web", None);
    disable(&f.store, &t_repo(), "R1");
    change(&f.store, &t_repo(), "BOTH", in_days(30)).unwrap();
    force_row(&f.store, "expires_at = 1", "BOTH");
    let measure = |name: &str| {
        crate::probe::reset();
        let (got, logs) = log_events(|| get(&f, &c, name));
        (got, crate::probe::read(), logs)
    };
    let (missing, w_missing, l_missing) = measure("NOPE");
    let (disabled, w_disabled, l_disabled) = measure("R1");
    let (expired, w_expired, l_expired) = measure("BOTH");
    assert_eq!((missing, disabled, expired), (None, None, None));
    // No value read, no decryption, no audit write and no log line, the same for all three.
    assert_eq!(w_missing, crate::probe::Work::default());
    assert_eq!(w_disabled, w_missing);
    assert_eq!(w_expired, w_missing);
    assert_eq!((l_missing, l_disabled, l_expired), (0, 0, 0));
    // The same holds for a named bulk read and the names list.
    for names in [&["NOPE"][..], &["R1"], &["BOTH"]] {
        crate::probe::reset();
        let (got, logs) = log_events(|| bulk(&f, &c, names));
        assert!(got.is_empty());
        assert_eq!(crate::probe::read(), crate::probe::Work::default());
        assert_eq!(logs, 0);
    }
    // A served name does read and decrypt one value, so the counters do count.
    let (served, w_served, _) = measure("G_ONLY");
    assert_eq!(served.as_deref(), Some("global-only"));
    assert_eq!(w_served.value_reads, 1);
    assert_eq!(w_served.decryptions, 1);
}

#[test]
fn withheld_and_missing_names_read_neither_the_value_nor_the_format_columns() {
    // ADR 0026: the format and the file name are read with the served winner's value, after
    // the lifecycle decision, so a withheld name costs what a missing one does.
    use crate::variables::ValueChange;
    use seraf_core::{FileName, ValueFormat};

    let f = fixture();
    let c = ctx("web", None);
    let web = f.store.ensure_repository(&repo("web")).unwrap();
    let file = FileName::new("release.jks").unwrap();
    let put = |name: &str, value: &str, format: ValueFormat, file_name: Option<&FileName>| {
        f.store
            .put_variable_change(
                &Target::Repository(web.clone()),
                &var(name),
                ValueChange::New {
                    value: &val(value),
                    format,
                    file_name,
                },
                crate::SecuredChoice::Plain,
            )
            .unwrap();
    };
    put("FILE_OFF", "AAEC", ValueFormat::File, Some(&file));
    put("FILE_OLD", "AAEC", ValueFormat::File, None);
    put("ML_OFF", "a\nb\n", ValueFormat::Multiline, None);
    put("FILE_ON", "AAEC", ValueFormat::File, Some(&file));
    disable(&f.store, &t_repo(), "FILE_OFF");
    disable(&f.store, &t_repo(), "ML_OFF");
    change(&f.store, &t_repo(), "FILE_OLD", in_days(30)).unwrap();
    force_row(&f.store, "expires_at = 1", "FILE_OLD");

    let measure = |name: &str| {
        crate::probe::reset();
        let got = get(&f, &c, name);
        (got, crate::probe::read())
    };
    for withheld_or_missing in ["NOPE", "FILE_OFF", "FILE_OLD", "ML_OFF"] {
        let (got, work) = measure(withheld_or_missing);
        assert_eq!(got, None, "{withheld_or_missing}");
        assert_eq!(work, crate::probe::Work::default(), "{withheld_or_missing}");
        assert_eq!(work.format_reads, 0);
    }
    for names in [&["NOPE"][..], &["FILE_OFF"], &["FILE_OLD"], &["ML_OFF"]] {
        crate::probe::reset();
        assert!(bulk(&f, &c, names).is_empty());
        assert_eq!(crate::probe::read(), crate::probe::Work::default());
    }

    // A served name reads its value and its format together, once.
    crate::probe::reset();
    let served = f
        .store
        .read_variable(&f.principal, &c, &var("FILE_ON"), None, peer())
        .unwrap()
        .unwrap();
    let work = crate::probe::read();
    assert_eq!(served.format, ValueFormat::File);
    assert_eq!(
        served.file_name.as_ref().map(FileName::as_str),
        Some("release.jks")
    );
    assert_eq!(
        (work.value_reads, work.format_reads, work.decryptions),
        (1, 1, 1)
    );

    // The names list reads the format of each served name and of no other, and opens nothing.
    crate::probe::reset();
    let names = listed(&f, &c);
    let work = crate::probe::read();
    assert!(names.contains(&"FILE_ON".to_owned()));
    for hidden in ["FILE_OFF", "FILE_OLD", "ML_OFF"] {
        assert!(!names.contains(&hidden.to_owned()), "{hidden}");
    }
    assert_eq!(work.format_reads, u64::try_from(names.len()).unwrap());
    assert_eq!((work.value_reads, work.decryptions), (0, 0));
}

#[test]
fn refusals_are_queued_and_written_by_a_flush_with_the_reason_and_the_subject() {
    let f = fixture();
    let c = ctx("web", None);
    disable(&f.store, &t_repo(), "R1");
    change(&f.store, &t_repo(), "BOTH", in_days(30)).unwrap();
    force_row(&f.store, "expires_at = 1", "BOTH");
    let rows = |f: &Fixture| audit_actions(&f.store, "variable.withheld");
    assert!(rows(&f).is_empty());

    // Missing names are not queued; withheld ones are, once per minute each.
    assert_eq!(get(&f, &c, "NOPE"), None);
    assert_eq!(get(&f, &c, "R1"), None);
    assert_eq!(get(&f, &c, "R1"), None);
    assert_eq!(bulk(&f, &c, &["BOTH"]).len(), 0);
    // A listing of everything and the names list ask for nothing specific.
    bulk(&f, &c, &[]);
    listed(&f, &c);
    assert_eq!(f.store.withheld.lock().unwrap().len(), 2);
    // Nothing is written during the requests.
    assert!(rows(&f).is_empty());

    f.store.flush_withheld();
    let written = rows(&f);
    assert_eq!(written.len(), 2);
    let r1 = written.iter().find(|e| e.detail.contains("R1")).unwrap();
    assert_eq!(r1.actor, "identity:reader");
    assert_eq!(r1.outcome, AuditOutcome::Denied);
    assert!(r1.detail.contains("reason=disabled"), "{}", r1.detail);
    assert!(r1.detail.contains("127.0.0.1:4000"), "{}", r1.detail);
    assert_eq!(r1.subject.as_deref(), Some("variable:repository:web::R1"));
    let both = written.iter().find(|e| e.detail.contains("BOTH")).unwrap();
    assert!(both.detail.contains("reason=expired"), "{}", both.detail);
    assert!(both.detail.contains("expired_at="), "{}", both.detail);
    // The queue is empty after a flush, and a flush with nothing queued writes nothing.
    f.store.flush_withheld();
    assert_eq!(rows(&f).len(), 2);
    // Within the minute the same identity, variable and reason is still throttled; the
    // throttle marks survive only while they matter.
    assert_eq!(get(&f, &c, "R1"), None);
    assert_eq!(f.store.withheld.lock().unwrap().len(), 0);
    // No value is in any of it.
    for e in &written {
        assert!(!e.detail.contains("first") && !e.detail.contains("from-repo"));
    }
}

#[test]
fn queued_refusals_are_written_when_the_store_is_sealed() {
    let f = fixture();
    disable(&f.store, &t_repo(), "R1");
    assert_eq!(get(&f, &ctx("web", None), "R1"), None);
    assert_eq!(f.store.withheld.lock().unwrap().len(), 1);
    f.store.seal();
    assert_eq!(f.store.withheld.lock().unwrap().len(), 0);
    assert_eq!(
        count(
            &f.store,
            "SELECT count(*) FROM audit_log WHERE action = 'variable.withheld'"
        ),
        1
    );
}

#[test]
fn the_names_list_reports_an_expiry_only_for_served_variables() {
    let f = fixture();
    let c = ctx("web", None);
    change(&f.store, &t_repo(), "R1", in_days(30)).unwrap();
    change(&f.store, &t_repo(), "BOTH", in_days(90)).unwrap();
    disable(&f.store, &t_repo(), "BOTH");
    let infos = f
        .store
        .read_variable_names_with_expiry(&f.principal, &c, peer())
        .unwrap();
    let expiry = |n: &str| {
        infos
            .iter()
            .find(|(i, _)| i.name.as_str() == n)
            .map(|(_, e)| *e)
    };
    assert!(expiry("R1").flatten().is_some());
    assert_eq!(expiry("G_ONLY"), Some(None));
    // The disabled variable is not listed at all, and nothing says it exists.
    assert_eq!(expiry("BOTH"), None);
}

// ---- integrity ----

fn lifecycle_failures(store: &Store) -> Vec<String> {
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("expected the access data to have failed its check");
    };
    report
        .failed_rows
        .iter()
        .filter(|(t, _)| *t == Table::VariableLifecycle)
        .map(|(_, k)| k.clone())
        .collect()
}

fn file_with_rows() -> (tempfile::TempDir, std::path::PathBuf, PresentedCertificate) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "reader", IdentityKind::Runner, 1, T0);
    store.add_rule(&n("reader"), &repo_rule("web")).unwrap();
    for name in ["A", "B"] {
        store
            .put_variable_as(
                &Actor::Container,
                &t_repo(),
                &var(name),
                Some(&val("v")),
                crate::SecuredChoice::Plain,
            )
            .unwrap();
    }
    change(&store, &t_repo(), "A", in_days(30)).unwrap();
    disable(&store, &t_repo(), "B");
    drop(store);
    (dir, path, cert)
}

#[test]
fn every_column_of_a_lifecycle_row_is_covered_by_its_mac() {
    // Row A has an expiry and reminders and is enabled; row B is disabled with no expiry.
    for (name, edit) in [
        ("A", "enabled = 0"),
        ("A", "expires_at = expires_at + 60"),
        ("A", "expires_at = NULL, remind_mask = 0, enabled = 0"),
        ("A", "remind_mask = 1"),
        ("A", "updated_at = updated_at + 1"),
        ("B", "enabled = 1, expires_at = 4000000000"),
        ("B", "expires_at = 4000000000"),
    ] {
        let (_dir, path, cert) = file_with_rows();
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "UPDATE variable_lifecycle SET {edit} WHERE name = '{name}'"
            ))
            .unwrap();
        let store = reopen(&path);
        assert_eq!(lifecycle_failures(&store).len(), 1, "{name}: {edit}");
        // The runner API is closed.
        assert!(matches!(
            store.authenticate(&cert, T0 + 1, peer()),
            Err(AccessError::AccessIntegrity)
        ));
    }
}

#[test]
fn inserting_moving_deleting_or_replaying_a_row_fails_the_check() {
    // Insert a row (with no valid MAC).
    let (_dir, path, _) = file_with_rows();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
             expires_at, remind_mask, updated_at, mac) \
             VALUES (2, 'web', '', 'C', 0, NULL, 0, 1, zeroblob(32))",
        )
        .unwrap();
    assert_eq!(lifecycle_failures(&reopen(&path)).len(), 1);

    // Move a row to another name, scope and repository: the key is under the MAC.
    for edit in [
        "name = 'Z'",
        "scope = 1, repository = '', environment = ''",
        "repository = 'other'",
    ] {
        let (_dir, path, _) = file_with_rows();
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "UPDATE variable_lifecycle SET {edit} WHERE name = 'B'"
            ))
            .unwrap();
        assert_eq!(lifecycle_failures(&reopen(&path)).len(), 1, "{edit}");
    }

    // Delete a row: every remaining row verifies, and the set MAC does not.
    let (_dir, path, _) = file_with_rows();
    Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM variable_lifecycle WHERE name = 'B'")
        .unwrap();
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("a deleted row must fail the set MAC");
    };
    assert!(report.failed_rows.is_empty());
    assert!(!report.set_mac_ok);
    assert!(
        report.advice().contains("deleted or rolled back"),
        "{}",
        report.advice()
    );

    // Replay an older copy of a row: its own MAC is valid, the set (with the generation) is not.
    let (_dir, path, _) = file_with_rows();
    let conn = Connection::open(&path).unwrap();
    let old: (i64, Option<i64>, i64, i64, Vec<u8>) = conn
        .query_row(
            "SELECT enabled, expires_at, remind_mask, updated_at, mac FROM variable_lifecycle \
             WHERE name = 'A'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    drop(conn);
    let store = reopen(&path);
    // A later legitimate change of the same row.
    change(&store, &t_repo(), "A", in_days(365)).unwrap();
    drop(store);
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE variable_lifecycle SET enabled = ?1, expires_at = ?2, remind_mask = ?3, \
             updated_at = ?4, mac = ?5 WHERE name = 'A'",
            rusqlite::params![old.0, old.1, old.2, old.3, old.4],
        )
        .unwrap();
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("a replayed row must fail the set MAC");
    };
    assert!(report.failed_rows.is_empty(), "{:?}", report.failed_rows);
    assert!(!report.set_mac_ok);
}

#[test]
fn an_unreadable_or_invalid_row_fails_whatever_its_mac_says() {
    // A row with reminders but no expiry cannot be written through SQLite's CHECK constraints, so the
    // schema check and the CHECK constraints already refuse it; a row that parses is covered above.
    let (_dir, path, _) = file_with_rows();
    let conn = Connection::open(&path).unwrap();
    let err = conn.execute_batch(
        "UPDATE variable_lifecycle SET expires_at = NULL, remind_mask = 5, enabled = 0 WHERE name = 'B'",
    );
    assert!(err.is_err());
}

#[test]
fn accepting_reviewed_lifecycle_rows_makes_the_store_verify_again() {
    let (_dir, path, cert) = file_with_rows();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE variable_lifecycle SET expires_at = expires_at + 60 WHERE name = 'A'",
        )
        .unwrap();
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("expected a failure");
    };
    // `verify` lists the failing row by variable.
    assert_eq!(report.failed_rows.len(), 1);
    assert_eq!(report.failed_rows[0].1, "variable:repository:web::A");
    assert!(report.failed_details[0].contains("variable:repository:web::A"));
    store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
    assert!(store.authenticate(&cert, T0 + 1, peer()).is_ok());
}

type RowValues = (i64, Option<i64>, i64, i64, Vec<u8>);

fn row_of(path: &std::path::Path, name: &str) -> RowValues {
    row_in(&Connection::open(path).unwrap(), name)
}

fn row_in(conn: &Connection, name: &str) -> RowValues {
    conn.query_row(
        "SELECT enabled, expires_at, remind_mask, updated_at, mac FROM variable_lifecycle \
         WHERE name = ?1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )
    .unwrap()
}

/// Puts an older copy of a row back, with its valid MAC.
fn replay(path: &std::path::Path, name: &str, old: &RowValues) {
    replay_in(&Connection::open(path).unwrap(), name, old);
}

fn replay_in(conn: &Connection, name: &str, old: &RowValues) {
    conn.execute(
        "UPDATE variable_lifecycle SET enabled = ?1, expires_at = ?2, remind_mask = ?3, \
             updated_at = ?4, mac = ?5 WHERE name = ?6",
        rusqlite::params![old.0, old.1, old.2, old.3, old.4, name],
    )
    .unwrap();
}

#[test]
fn reset_disables_a_replayed_enabled_row_and_keeps_its_expiry() {
    let (_dir, path, _) = file_with_rows();
    let old = row_of(&path, "A");
    assert_eq!(old.0, 1);
    let store = reopen(&path);
    disable(&store, &t_repo(), "A");
    drop(store);
    // The older copy passes its own MAC; only the set MAC notices.
    replay(&path, "A", &old);
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("a replayed row must fail the set MAC");
    };
    assert!(report.failed_rows.is_empty());

    let outcome = store.reset_access().unwrap();
    assert!(outcome.lifecycle_kept.is_empty());
    assert_eq!(
        outcome.lifecycle_disabled,
        ["variable:repository:web::A", "variable:repository:web::B"]
    );
    let notice = outcome.notice().unwrap();
    assert!(notice.contains("may be an older copy"), "{notice}");
    assert!(notice.contains("serafd var enable"), "{notice}");
    assert!(notice.contains("Check the expiry"), "{notice}");
    assert!(store.verify_access().unwrap().is_ok());
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert_eq!(a.expires_at, old.1);
    // The disabled rows survive an unseal, and the admin enables one deliberately.
    drop(store);
    let store = reopen(&path);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(store.list_variable_lifecycles().unwrap().len(), 2);
    change(
        &store,
        &t_repo(),
        "A",
        LifecycleChange {
            enabled: Some(true),
            ..LifecycleChange::default()
        },
    )
    .unwrap();
    assert!(
        store
            .variable_lifecycle(&t_repo(), &var("A"))
            .unwrap()
            .enabled
    );
}

#[test]
fn reset_keeps_a_replayed_later_expiry_but_disables_the_row() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    change(&store, &t_repo(), "A", in_days(365)).unwrap();
    drop(store);
    let late = row_of(&path, "A");
    let store = reopen(&path);
    change(&store, &t_repo(), "A", in_days(30)).unwrap();
    drop(store);
    replay(&path, "A", &late);
    let store = reopen(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    let outcome = store.reset_access().unwrap();
    assert!(
        outcome
            .lifecycle_disabled
            .contains(&"variable:repository:web::A".to_owned())
    );
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert_eq!(a.expires_at, late.1);
}

#[test]
fn reset_with_the_verified_copy_restores_a_deleted_row_disabled_and_keeps_the_untouched_ones() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    store
        .put_variable_as(
            &Actor::Container,
            &t_repo(),
            &var("C"),
            Some(&val("v")),
            crate::SecuredChoice::Plain,
        )
        .unwrap();
    change(&store, &t_repo(), "C", in_days(90)).unwrap();
    let old_a = store.with_conn_raw(|c| row_in(c, "A"));
    let c_before = store.with_conn_raw(|c| row_in(c, "C"));
    // A legitimate later change of A, then the older copy put back and B deleted, behind the
    // running store's back; the next change notices.
    disable(&store, &t_repo(), "A");
    store.with_conn_raw(|c| replay_in(c, "A", &old_a));
    exec(&store, "DELETE FROM variable_lifecycle WHERE name = 'B'");
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));

    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_kept, ["variable:repository:web::C"]);
    assert_eq!(
        outcome.lifecycle_disabled,
        ["variable:repository:web::A", "variable:repository:web::B"]
    );
    assert!(store.verify_access().unwrap().is_ok());
    let c = store.variable_lifecycle(&t_repo(), &var("C")).unwrap();
    assert!(c.enabled);
    assert_eq!(c.expires_at, Some(c_before.1.unwrap()));
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert_eq!(a.expires_at, old_a.1);
    // B comes back from the verified copy, disabled.
    let b = store.variable_lifecycle(&t_repo(), &var("B")).unwrap();
    assert!(!b.enabled);
    assert_eq!(count(&store, "SELECT count(*) FROM variable_lifecycle"), 3);
}

#[test]
fn a_whole_older_copy_of_the_access_data_does_not_survive_a_reset() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    // An older, consistent copy of the lifecycle table and the integrity row: all MACs valid.
    exec(
        &store,
        "CREATE TABLE old_lc AS SELECT * FROM variable_lifecycle; \
         CREATE TABLE old_int AS SELECT * FROM access_integrity;",
    );
    let before = generation(&store);
    disable(&store, &t_repo(), "A");
    let verified_generation = generation(&store);
    assert!(verified_generation > before);
    exec(
        &store,
        "DELETE FROM variable_lifecycle; INSERT INTO variable_lifecycle SELECT * FROM old_lc; \
         DELETE FROM access_integrity; INSERT INTO access_integrity SELECT * FROM old_int; \
         DROP TABLE old_lc; DROP TABLE old_int;",
    );
    assert_eq!(
        count(
            &store,
            "SELECT enabled FROM variable_lifecycle WHERE name = 'A'"
        ),
        1
    );
    // The next change notices the mismatch with the copy in memory.
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    // The older set verifies on its own, but a verified copy is held, so reset compares.
    let report = store.verify_access().unwrap();
    assert!(report.failed_rows.is_empty());
    let outcome = store.reset_access().unwrap();
    assert!(
        outcome
            .lifecycle_disabled
            .contains(&"variable:repository:web::A".to_owned()),
        "{outcome:?}"
    );
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert!(a.expires_at.is_some());
    // B was the same in both copies.
    assert_eq!(outcome.lifecycle_kept, ["variable:repository:web::B"]);
    // The generation is above the verified one, without any workaround.
    assert!(generation(&store) > verified_generation);
}

#[test]
fn a_whole_older_copy_written_back_while_ready_does_not_survive_a_reset() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    exec(
        &store,
        "CREATE TABLE old_lc AS SELECT * FROM variable_lifecycle; \
         CREATE TABLE old_int AS SELECT * FROM access_integrity;",
    );
    disable(&store, &t_repo(), "A");
    let verified_generation = generation(&store);
    exec(
        &store,
        "DELETE FROM variable_lifecycle; INSERT INTO variable_lifecycle SELECT * FROM old_lc; \
         DELETE FROM access_integrity; INSERT INTO access_integrity SELECT * FROM old_int; \
         DROP TABLE old_lc; DROP TABLE old_int;",
    );
    // Still Ready: nothing has noticed the older set, which verifies on its own.
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    store.reset_access().unwrap();
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert!(generation(&store) > verified_generation);
}

#[test]
fn a_rolled_back_database_generation_cannot_lower_the_reset_generation() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    disable(&store, &t_repo(), "A");
    let verified_generation = generation(&store);
    assert!(verified_generation > 1);
    exec(&store, "UPDATE access_integrity SET generation = 1");
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    store.reset_access().unwrap();
    assert!(generation(&store) > verified_generation);
}

#[test]
fn a_row_that_differs_from_the_verified_copy_gets_the_copies_expiry() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    change(&store, &t_repo(), "A", in_days(365)).unwrap();
    let late = store.with_conn_raw(|c| row_in(c, "A"));
    change(&store, &t_repo(), "A", in_days(30)).unwrap();
    let verified_expiry = store.with_conn_raw(|c| row_in(c, "A")).1;
    assert_ne!(late.1, verified_expiry);
    store.with_conn_raw(|c| replay_in(c, "A", &late));
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    store.reset_access().unwrap();
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert_eq!(a.expires_at, verified_expiry);
}

#[test]
fn control_characters_of_a_planted_row_are_escaped_in_every_report() {
    let (_dir, path, _) = file_with_rows();
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
             expires_at, remind_mask, updated_at, mac) VALUES (2, 'web', '', ?1, 0, NULL, 0, 1, \
             zeroblob(32))",
            ["BAD\n\u{1b}[31mX"],
        )
        .unwrap();
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    let keys: Vec<&String> = report.failed_rows.iter().map(|(_, k)| k).collect();
    assert!(!keys.is_empty());
    assert!(
        keys.iter().all(|k| !k.chars().any(char::is_control)),
        "{keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.contains("\\n") && k.contains("\\u{1b}"))
    );
    let outcome = store.reset_access().unwrap();
    let notice = outcome.notice().unwrap();
    assert!(!notice.chars().any(char::is_control), "{notice:?}");
    // The names are listed after the message, one on each line, escaped.
    let names = outcome.name_lines().concat();
    assert!(
        names.lines().all(|l| !l.chars().any(char::is_control)),
        "{names:?}"
    );
    assert!(names.contains("\\u{1b}"), "{names}");
    // A literal backslash and `n` is not a newline: the two subjects differ.
    let key = |name: &str| crate::access::LifecycleKey {
        scope: 2,
        repository: "web".to_owned(),
        environment: String::new(),
        name: name.to_owned(),
    };
    assert_ne!(key("a\\nb").subject(), key("a\nb").subject());
    assert_eq!(key("a\\nb").subject(), "variable:repository:web::a\\\\nb");
    assert_eq!(key("a\nb").subject(), "variable:repository:web::a\\nb");
    // Valid names are unchanged.
    assert_eq!(key("API_KEY").subject(), "variable:repository:web::API_KEY");
}

#[test]
fn reset_with_a_matching_set_mac_leaves_every_row_as_it_is() {
    let (_dir, path, _) = file_with_rows();
    let store = reopen(&path);
    assert!(store.verify_access().unwrap().is_ok());
    let outcome = store.reset_access().unwrap();
    assert_eq!(
        outcome.lifecycle_kept,
        ["variable:repository:web::A", "variable:repository:web::B"]
    );
    assert!(outcome.lifecycle_disabled.is_empty());
    assert!(outcome.lifecycle_removed.is_empty());
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(a.enabled);
    assert!(a.expires_at.is_some());
}

#[test]
fn a_row_that_failed_its_own_check_is_disabled_without_its_expiry() {
    let (_dir, path, _) = file_with_rows();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE variable_lifecycle SET expires_at = expires_at + 60 WHERE name = 'A'",
        )
        .unwrap();
    let store = reopen(&path);
    let outcome = store.reset_access().unwrap();
    assert!(outcome.lifecycle_kept.is_empty());
    assert!(
        outcome
            .lifecycle_disabled
            .contains(&"variable:repository:web::A".to_owned())
    );
    let a = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert!(!a.enabled);
    assert_eq!(a.expires_at, None);
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn rows_that_name_no_possible_variable_fail_the_check_and_are_removed_by_reset() {
    let (_dir, path, _) = file_with_rows();
    let long_repository = "a".repeat(300);
    let accents = "\u{e9}".repeat(100);
    {
        let conn = Connection::open(&path).unwrap();
        for (scope, repository, name) in [
            (2_i64, "web".to_owned(), accents),
            (2, long_repository, "OKAY".to_owned()),
            (2, "web".to_owned(), "1BAD".to_owned()),
        ] {
            conn.execute(
                "INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
                 expires_at, remind_mask, updated_at, mac) VALUES (?1, ?2, '', ?3, 0, NULL, 0, 1, \
                 zeroblob(32))",
                rusqlite::params![scope, repository, name],
            )
            .unwrap();
        }
    }
    // The check fails (it does not fail to load), with the rows named in the report.
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    assert!(!report.is_ok());
    assert_eq!(
        report
            .failed_rows
            .iter()
            .filter(|(t, _)| *t == Table::VariableLifecycle)
            .count(),
        3
    );
    // Accepting is refused while a row cannot be read; reset removes them and succeeds.
    assert!(
        store
            .accept_access(report.generation.unwrap(), &report.fingerprint())
            .is_err()
    );
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_removed.len(), 3);
    let notice = outcome.notice().unwrap();
    assert!(
        notice.contains("lifecycle row(s) that could not be trusted were removed"),
        "{notice}"
    );
    assert_eq!(count(&store, "SELECT count(*) FROM variable_lifecycle"), 2);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(store.list_variable_lifecycles().unwrap().len(), 2);
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    drop(store);
    let store = reopen(&path);
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
}

#[test]
fn an_over_long_protected_environment_is_a_failed_row_not_a_failed_load() {
    let (_dir, path, _) = file_with_rows();
    let long = "e".repeat(300);
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO protected_environments (repository, environment, created_at, mac) \
             VALUES ('web', ?1, 1, zeroblob(32))",
            [long],
        )
        .unwrap();
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    assert!(!report.is_ok());
    assert!(
        report
            .failed_rows
            .iter()
            .any(|(t, _)| *t == Table::ProtectedEnvironments)
    );
}

#[test]
fn the_list_of_lifecycles_names_each_variable() {
    let f = fixture();
    change(&f.store, &t_env(), "E1", in_days(30)).unwrap();
    disable(&f.store, &t_global(), "G_ONLY");
    let all = f.store.list_variable_lifecycles().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].scope, Scope::Global);
    assert!(all[0].repository.is_none());
    assert_eq!(all[1].scope, Scope::Environment);
    assert_eq!(all[1].repository.as_ref().unwrap().as_str(), "web");
    assert_eq!(all[1].environment.as_ref().unwrap().as_str(), "dev");
    assert!(all[1].lifecycle.expires_at.is_some());
    assert_eq!(all[0].lifecycle.withheld(0), Some(Withheld::Disabled));
}

#[test]
fn rekey_recomputes_lifecycle_rows_also_with_no_ca() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    store
        .put_variable_as(
            &Actor::Container,
            &t_repo(),
            &var("A"),
            Some(&val("v")),
            crate::SecuredChoice::Plain,
        )
        .unwrap();
    change(&store, &t_repo(), "A", in_days(30)).unwrap();
    assert!(store.cas().unwrap().is_empty());
    let before = generation(&store);
    let expires = store
        .variable_lifecycle(&t_repo(), &var("A"))
        .unwrap()
        .expires_at;
    store
        .rekey(
            &pass(),
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    assert_eq!(generation(&store), before + 1);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(
        store
            .variable_lifecycle(&t_repo(), &var("A"))
            .unwrap()
            .expires_at,
        expires
    );
    drop(store);
    let store = reopen(&path);
    assert!(store.verify_access().unwrap().is_ok());
    let lc: Lifecycle = store.variable_lifecycle(&t_repo(), &var("A")).unwrap();
    assert_eq!(lc.expires_at, expires);
}

#[test]
fn the_acting_detail_is_carried_into_every_lifecycle_audit_entry() {
    use crate::audit::{Acting, AuditDetail};
    let f = fixture();
    let actor = Actor::Container;
    let acting = || Acting::with_detail(&actor, AuditDetail::new([("request", "r-1")]).unwrap());
    f.store
        .set_variable_lifecycle_as(
            acting(),
            &t_repo(),
            &var("R1"),
            &LifecycleChange {
                enabled: Some(false),
                expiry: ExpirySpec::Days(30),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    f.store
        .put_variable_lifecycle_as(
            acting(),
            &t_repo(),
            &var("NEW2"),
            Some(&val("v")),
            crate::SecuredChoice::Plain,
            Some(&in_days(30)),
        )
        .unwrap();
    for action in ["variable.disable", "variable.expiry", "variable.set"] {
        let events = audit_actions(&f.store, action);
        assert!(!events.is_empty(), "{action}");
        assert!(
            events[0].detail.ends_with(" request=r-1")
                || events[0].detail.contains("generation ")
                    && events[0].detail.contains("request=r-1"),
            "{action}: {}",
            events[0].detail
        );
    }
}

#[test]
fn enable_and_disable_entries_have_the_fixed_machine_readable_text() {
    let f = fixture();
    let at = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
        + 30 * 86_400;
    let apply = |enabled: bool, expiry: ExpirySpec| {
        change(
            &f.store,
            &t_global(),
            "G_ONLY",
            LifecycleChange {
                enabled: Some(enabled),
                expiry,
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    };
    // The expiry in force right after the change: a time, or none.
    apply(false, ExpirySpec::At(at));
    apply(true, ExpirySpec::Never);
    apply(false, ExpirySpec::Keep);

    // The text is `<word> expires=<unix|none>`, then the store's own `; generation N`.
    let texts = |name: &str| -> Vec<String> {
        audit_actions(&f.store, name)
            .into_iter()
            .rev()
            .map(|e| e.detail)
            .collect()
    };
    let head = |d: &str| d.split_once("; generation ").unwrap().0.to_owned();
    let disabled: Vec<_> = texts("variable.disable").iter().map(|d| head(d)).collect();
    assert_eq!(
        disabled,
        vec![
            format!("disabled expires={at}"),
            "disabled expires=none".to_owned()
        ]
    );
    let enabled: Vec<_> = texts("variable.enable").iter().map(|d| head(d)).collect();
    assert_eq!(enabled, vec!["enabled expires=none".to_owned()]);

    // The pairs after the word are valid under the rules of `AuditDetail`.
    for text in disabled.iter().chain(&enabled) {
        let (word, pairs) = text.split_once(' ').unwrap();
        assert!(matches!(word, "enabled" | "disabled"));
        let pairs: Vec<(&str, &str)> = pairs
            .split(' ')
            .map(|p| p.split_once('=').unwrap())
            .collect();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "expires");
        crate::AuditDetail::new(pairs).unwrap();
    }
}
