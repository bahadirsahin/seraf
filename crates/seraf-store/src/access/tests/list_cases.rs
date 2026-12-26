//! Lists built one row at a time against the list reads as they were before (kept in the
//! `reference` modules): on random stores and requests, who is given which variable, in what
//! order, with which error, which withheld names are noted and what is audited must be equal.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::ControlFlow;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use seraf_auth::audit::Actor;
use seraf_core::{FileName, ValueFormat};

use super::*;
use crate::lifecycle::{ExpirySpec, LifecycleChange, WithheldQueue};
use crate::probe;
use crate::variables::reference::{resolve_all_in as old_resolve_all_in, resolve_info_in};
use crate::variables::tests::{ID_COLUMNS_TAKE_ANYTHING, ID_COLUMNS_TAKE_INTEGERS, edit};
use crate::variables::{
    Gate, Hit, SecuredChoice, TargetName, ValueChange, VariableInfo, resolve_each_in,
};

/// Byte order differs from alphabetical order here.
const NAMES: [&str; 5] = ["A", "B_1", "Z", "_x", "a"];
const MISSING: &str = "MISSING";
/// global, repository `web`, repository `api`, environment `web/dev`, environment `web/prod`.
const PLACES: usize = 5;

#[derive(Clone, Debug)]
struct Def {
    name: usize,
    place: usize,
    secured: bool,
    format: u8,
    /// 0 as it is, 1 disabled, 2 expired, 3 expires later.
    lifecycle: u8,
    /// 0 none; 1 the value is overwritten; 2 the current version is gone; 3 the variable is
    /// removed and its lifecycle row stays; 4 the stored name is invalid; 5 to 8 the row
    /// breaks the table's CHECK.
    mutation: u8,
}

#[derive(Clone, Debug)]
struct Request {
    repository: usize,
    environment: usize,
    include_secured: bool,
    include_global: bool,
    /// Indexes into `NAMES`; `NAMES.len()` is a missing name. Empty means all.
    only: Vec<usize>,
}

#[derive(Clone, Debug)]
struct Scenario {
    defs: Vec<Def>,
    personal: bool,
    rules: u8,
    protect_prod: bool,
    requests: Vec<Request>,
}

fn def() -> impl Strategy<Value = Def> {
    (
        0..NAMES.len(),
        0..PLACES,
        prop::bool::weighted(0.3),
        prop_oneof![6 => Just(0u8), 1 => Just(1), 1 => Just(2)],
        prop_oneof![10 => Just(0u8), 1 => Just(1), 1 => Just(2), 1 => Just(3)],
        prop_oneof![60 => Just(0u8), 1 => Just(1), 1 => Just(2), 3 => Just(3), 1 => Just(4),
            1 => Just(5), 1 => Just(6), 1 => Just(7), 1 => Just(8)],
    )
        .prop_map(|(name, place, secured, format, lifecycle, mutation)| Def {
            name,
            place,
            secured,
            format,
            lifecycle,
            mutation,
        })
}

fn request() -> impl Strategy<Value = Request> {
    (
        prop_oneof![6 => Just(0usize), 2 => Just(1), 1 => Just(2)],
        prop_oneof![3 => Just(0usize), 3 => Just(1), 2 => Just(2), 1 => Just(3)],
        any::<bool>(),
        any::<bool>(),
        prop_oneof![
            Just(Vec::new()),
            prop::collection::vec(0..=NAMES.len(), 1..6)
        ],
    )
        .prop_map(
            |(repository, environment, include_secured, include_global, only)| Request {
                repository,
                environment,
                include_secured,
                include_global,
                only,
            },
        )
}

fn scenario() -> impl Strategy<Value = Scenario> {
    (
        prop::collection::vec(def(), 0..18),
        prop::bool::weighted(0.25),
        any::<u8>(),
        any::<bool>(),
        prop::collection::vec(request(), 4..9),
    )
        .prop_map(|(mut defs, personal, rules, protect_prod, requests)| {
            let mut seen = std::collections::BTreeSet::new();
            defs.retain(|d| seen.insert((d.name, d.place)));
            Scenario {
                defs,
                personal,
                rules,
                protect_prod,
                requests,
            }
        })
}

fn context_of(r: &Request) -> Context {
    ctx(
        ["web", "api", "ghost"][r.repository],
        [None, Some("dev"), Some("prod"), Some("nope")][r.environment],
    )
}

fn only_of(r: &Request) -> Vec<VariableName> {
    r.only
        .iter()
        .map(|&i| var(NAMES.get(i).copied().unwrap_or(MISSING)))
        .collect()
}

struct World {
    store: Store,
    principal: Principal,
}

fn build(s: &Scenario) -> World {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let kind = if s.personal {
        IdentityKind::Personal
    } else {
        IdentityKind::Runner
    };
    let cert = enroll(&store, "reader", kind, 1, T0);
    let rules = [
        Rule::Global,
        repo_rule("web"),
        repo_rule("api"),
        env_rule(Some("web"), Some("dev"), false),
        env_rule(Some("web"), Some("prod"), true),
        env_rule(None, None, false),
        env_rule(Some("web"), None, true),
        Rule::Repository(Pattern::Any),
    ];
    for (i, rule) in rules.iter().enumerate() {
        // The repository rule of `web` is rarely left out, so that most requests get in.
        if s.rules & (1 << i) != 0 || (i == 1 && !s.rules.is_multiple_of(5)) {
            store.add_rule(&n("reader"), rule).unwrap();
        }
    }
    let web = store.ensure_repository(&repo("web")).unwrap();
    let api = store.ensure_repository(&repo("api")).unwrap();
    let dev = store.ensure_environment(&web, &envn("dev")).unwrap();
    let prod = store.ensure_environment(&web, &envn("prod")).unwrap();
    store
        .set_environment_protected(&repo("web"), &envn("prod"), s.protect_prod)
        .unwrap();
    let targets = [
        Target::Global,
        Target::Repository(web),
        Target::Repository(api),
        Target::Environment(dev),
        Target::Environment(prod),
    ];
    let names = [
        TargetName::Global,
        TargetName::Repository(repo("web")),
        TargetName::Repository(repo("api")),
        TargetName::Environment(repo("web"), envn("dev")),
        TargetName::Environment(repo("web"), envn("prod")),
    ];
    for d in &s.defs {
        let value = val(&format!("value of {} at {}", NAMES[d.name], d.place));
        let file = FileName::new("key.bin").unwrap();
        let (format, file_name) = match d.format {
            0 => (ValueFormat::Text, None),
            1 => (ValueFormat::Multiline, None),
            _ => (ValueFormat::File, Some(&file)),
        };
        let value = if d.format == 2 {
            val("aGVsbG8=")
        } else {
            value
        };
        let choice = if d.secured {
            SecuredChoice::Secured
        } else {
            SecuredChoice::Plain
        };
        let change = ValueChange::New {
            value: &value,
            format,
            file_name,
        };
        store
            .put_variable_change(&targets[d.place], &var(NAMES[d.name]), change, choice)
            .unwrap();
        if d.lifecycle != 0 {
            let change = LifecycleChange {
                enabled: (d.lifecycle == 1).then_some(false),
                expiry: match d.lifecycle {
                    2 => ExpirySpec::Days(30),
                    3 => ExpirySpec::Days(90),
                    _ => ExpirySpec::Keep,
                },
                reminders: None,
            };
            store
                .set_variable_lifecycle_as(
                    &Actor::Container,
                    &names[d.place],
                    &var(NAMES[d.name]),
                    &change,
                )
                .unwrap();
        }
    }
    if s.defs.iter().any(|d| d.lifecycle == 2) {
        expire(&store);
    }
    for d in &s.defs {
        mutate(&store, d);
    }
    let principal = store.authenticate(&cert, T0 + 1, peer()).unwrap();
    World { store, principal }
}

/// Moves the expiries that were set 30 days ahead into the past, behind the store's back, and
/// accepts the rows as reviewed.
fn expire(store: &Store) {
    exec(
        store,
        "UPDATE variable_lifecycle SET expires_at = 100 \
         WHERE expires_at < unixepoch() + 40 * 86400",
    );
    store.seal();
    store.unseal(&pass()).unwrap();
    let report = store.verify_access().unwrap();
    store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
}

fn mutate(store: &Store, d: &Def) {
    if d.mutation == 0 {
        return;
    }
    let scope = [1, 2, 2, 3, 3][d.place];
    let repository = [
        "NULL",
        "(SELECT id FROM repositories WHERE slug = 'web')",
        "(SELECT id FROM repositories WHERE slug = 'api')",
        "(SELECT id FROM repositories WHERE slug = 'web')",
        "(SELECT id FROM repositories WHERE slug = 'web')",
    ][d.place];
    let environment = ["", "", "", "dev", "prod"][d.place];
    let row = format!(
        "name = '{}' AND scope = {scope} AND repository_id IS {repository} AND environment_id IS \
         (SELECT id FROM environments WHERE name = '{environment}')",
        NAMES[d.name]
    );
    let web = "(SELECT id FROM repositories WHERE slug = 'web')";
    let dev = "(SELECT id FROM environments WHERE name = 'dev')";
    // A copy of the row with other ids: then the name has two rows at one scope.
    let copy = |repo_id: &str, env_id: &str| {
        format!(
            "INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
             current_version, created_at, updated_at) SELECT scope, {repo_id}, {env_id}, name, \
             secured, current_version, created_at, updated_at FROM variables WHERE {row}"
        )
    };
    let change = match d.mutation {
        1 => format!(
            "UPDATE variable_versions SET value_blob = zeroblob(3) WHERE variable_id = \
             (SELECT id FROM variables WHERE {row})"
        ),
        2 => format!(
            "DELETE FROM variable_versions WHERE variable_id = \
             (SELECT id FROM variables WHERE {row})"
        ),
        3 => format!("DELETE FROM variables WHERE {row}"),
        4 => format!("UPDATE variables SET name = '1-{}' WHERE {row}", d.name),
        // Global with a repository id, or 0, or an environment id; a repository row with an
        // environment id.
        5 if scope == 1 => format!("UPDATE variables SET repository_id = {web} WHERE {row}"),
        6 if scope == 1 => format!("UPDATE variables SET repository_id = 0 WHERE {row}"),
        7 if scope == 1 => format!("UPDATE variables SET environment_id = {dev} WHERE {row}"),
        8 if scope == 1 => copy(web, "environment_id"),
        5 | 7 if scope == 2 => format!("UPDATE variables SET environment_id = {dev} WHERE {row}"),
        6 if scope == 2 => format!("UPDATE variables SET environment_id = 0 WHERE {row}"),
        8 if scope == 2 => copy("repository_id", dev),
        _ => return,
    };
    exec(
        store,
        &format!(
            "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF; {change}; \
             PRAGMA foreign_keys = ON; PRAGMA ignore_check_constraints = OFF;"
        ),
    );
}

type Row = (
    String,
    String,
    bool,
    Scope,
    u32,
    ValueFormat,
    Option<String>,
);

fn row(v: &Variable) -> Row {
    (
        v.name.as_str().to_owned(),
        v.value.expose_secret().to_owned(),
        v.secured,
        v.scope,
        v.version,
        v.format,
        v.file_name.as_ref().map(|n| n.as_str().to_owned()),
    )
}

fn info_row(v: &(VariableInfo, Option<i64>)) -> String {
    format!("{v:?}")
}

fn error<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

/// As [`error`], with the reason of a refused context, which the error does not print.
fn refusal(e: AccessError) -> String {
    match e {
        AccessError::ContextDenied(why) => format!("ContextDenied({why:?})"),
        other => error(other),
    }
}

type AuditRow = (String, String, String, String, Option<String>);

fn last_audit_id(store: &Store) -> i64 {
    count(store, "SELECT ifnull(max(id), 0) FROM audit_log")
}

/// Every audit row a call causes, the queued ones written out, and forgets what would make a
/// second call differ: the throttle and the queue.
fn audit_of(store: &Store, call: impl FnOnce()) -> Vec<AuditRow> {
    store.throttle.lock().unwrap().clear();
    *store.withheld.lock().unwrap() = WithheldQueue::default();
    let after = last_audit_id(store);
    call();
    store.flush_withheld();
    store.with_conn_raw(|c| {
        c.prepare(
            "SELECT actor, action, outcome, detail, subject FROM audit_log WHERE id > ?1 \
             ORDER BY id",
        )
        .unwrap()
        .query_map([after], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    })
}

fn hit_rows(hits: &[Hit]) -> Vec<String> {
    hits.iter()
        .map(|h| format!("{} {:?} {:?}", h.name, h.scope, h.withheld))
        .collect()
}

#[derive(Default)]
struct Seen(BTreeMap<&'static str, u32>);

impl Seen {
    fn note(&mut self, what: &'static str, is: bool) {
        *self.0.entry(what).or_default() += u32::from(is);
    }
}

const OCCURS: [&str; 30] = [
    "override served",
    "secured served",
    "secured winner hidden",
    "disabled withheld",
    "expired withheld",
    "withheld without a definition",
    "unknown repository",
    "unknown environment",
    "protected environment refused",
    "context refused",
    "global left out of a context that has some",
    "global served",
    "filter with a missing name",
    "filter with a duplicate",
    "filter with a withheld name",
    "one secured value audited with its subject",
    "several secured values audited",
    "integrity error",
    "invalid stored name",
    "format of a file",
    "names with an expiry",
    "irregular rows, list of values",
    "irregular rows, list with a filter",
    "irregular rows, list of names",
    "irregular row served in a list of names",
    "irregular row and a regular one of the same name",
    "empty answer",
    "environment definition served",
    "hits from the inner functions",
    "personal identity served",
];

/// The rows that break the table's CHECK.
const IRREGULAR: &str = "(scope = 1 AND (repository_id IS NOT NULL OR environment_id IS NOT \
                         NULL)) OR (scope = 2 AND environment_id IS NOT NULL)";

fn check(s: &Scenario, seen: &mut Seen) {
    let w = build(s);
    let (store, principal) = (&w.store, &w.principal);
    let irregular = |sql: &str| {
        count(
            store,
            &format!("SELECT count(*) FROM variables WHERE {sql}"),
        )
    };
    let irregular_rows = irregular(IRREGULAR);
    let twins = irregular(&format!(
        "({IRREGULAR}) AND EXISTS (SELECT 1 FROM variables o WHERE o.name = variables.name AND \
         o.scope = variables.scope AND o.id <> variables.id)"
    ));
    for r in &s.requests {
        let (context, only) = (context_of(r), only_of(r));
        let filtered = !only.is_empty();

        // The list of values, through the principal.
        let mut old = None;
        let old_audit = audit_of(store, || {
            old = Some(
                store
                    .old_read_variables(principal, &context, r.include_secured, &only, peer())
                    .map(|v| v.iter().map(row).collect::<Vec<_>>())
                    .map_err(refusal),
            );
        });
        let mut new = None;
        let new_audit = audit_of(store, || {
            new = Some(
                store
                    .read_variables(principal, &context, r.include_secured, &only, peer())
                    .map(|v| v.iter().map(row).collect::<Vec<_>>())
                    .map_err(refusal),
            );
        });
        let (old, new) = (old.unwrap(), new.unwrap());
        assert_eq!(old, new, "{r:?}");
        assert_eq!(old_audit, new_audit, "{r:?}");

        // The list of names.
        let mut old_names = None;
        let old_names_audit = audit_of(store, || {
            old_names = Some(
                store
                    .old_read_variable_names_with_expiry(principal, &context, peer())
                    .map_err(refusal),
            );
        });
        let mut new_names = None;
        let new_names_audit = audit_of(store, || {
            new_names = Some(
                store
                    .read_variable_names_with_expiry(principal, &context, peer())
                    .map_err(refusal),
            );
        });
        let (old_names, new_names) = (old_names.unwrap(), new_names.unwrap());
        let shown = |l: &Result<Vec<(VariableInfo, Option<i64>)>, String>| {
            l.as_ref()
                .map(|v| v.iter().map(info_row).collect::<Vec<_>>())
                .map_err(Clone::clone)
        };
        assert_eq!(shown(&old_names), shown(&new_names), "{r:?}");
        assert_eq!(old_names_audit, new_names_audit, "{r:?}");

        // The inner functions, with every choice of the global scope, and the noted names.
        let access = snap(store);
        let gate = Gate {
            rows: &access.data.lifecycle,
            now: crate::keystore::now(),
        };
        let env = context.environment.as_ref();
        let (mut old_hits, mut new_hits) = (Vec::new(), Vec::new());
        let old_inner = store
            .with_unsealed(|mk, conn| {
                old_resolve_all_in(
                    mk,
                    conn,
                    &context.repository,
                    env,
                    r.include_secured,
                    &only,
                    r.include_global,
                    Some(&gate),
                    &mut old_hits,
                )
            })
            .map(|v| v.iter().map(row).collect::<Vec<_>>())
            .map_err(error);
        let new_inner = store
            .with_unsealed(|mk, conn| {
                let mut found = Vec::new();
                let flow = resolve_each_in(
                    mk,
                    conn,
                    &context.repository,
                    env,
                    r.include_secured,
                    &only,
                    r.include_global,
                    Some(&gate),
                    &mut new_hits,
                    &mut |v| {
                        found.push(row(&v));
                        ControlFlow::Continue(())
                    },
                )?;
                assert!(flow.is_continue());
                Ok(found)
            })
            .map_err(error);
        assert_eq!(old_inner, new_inner, "{r:?}");
        assert_eq!(hit_rows(&old_hits), hit_rows(&new_hits), "{r:?}");
        let old_info = store
            .with_unsealed(|_, conn| {
                resolve_info_in(
                    conn,
                    &context.repository,
                    env,
                    r.include_global,
                    Some(&gate),
                )
            })
            .map(|v| v.iter().map(info_row).collect::<Vec<_>>())
            .map_err(error);
        let new_info = store
            .with_unsealed(|_, conn| {
                let mut found = Vec::new();
                let _ = crate::variables::resolve_info_each_in(
                    conn,
                    &context.repository,
                    env,
                    r.include_global,
                    Some(&gate),
                    &mut |i, e| {
                        found.push(info_row(&(i, e)));
                        ControlFlow::Continue(())
                    },
                )?;
                Ok(found)
            })
            .map_err(error);
        assert_eq!(old_info, new_info, "{r:?}");

        // What occurred.
        let err = new.as_ref().err().map_or("", String::as_str);
        let served: &[Row] = new.as_ref().map_or(&[], Vec::as_slice);
        let has_def = |i: usize, place: usize| {
            s.defs
                .iter()
                .any(|d| d.name == i && d.place == place && d.mutation == 0)
        };
        let own_env = match (r.repository, r.environment) {
            (0, 1) => Some(3),
            (0, 2) => Some(4),
            _ => None,
        };
        let visible: Vec<usize> = [
            Some(0),
            (r.repository < 2).then_some(r.repository + 1),
            own_env,
        ]
        .into_iter()
        .flatten()
        .collect();
        seen.note(
            "override served",
            served.iter().any(|v| {
                NAMES
                    .iter()
                    .position(|n| *n == v.0)
                    .is_some_and(|i| visible.iter().filter(|p| has_def(i, **p)).count() > 1)
            }),
        );
        seen.note("secured served", served.iter().any(|v| v.2));
        seen.note(
            "secured winner hidden",
            !r.include_secured
                && new.is_ok()
                && new_names
                    .as_ref()
                    .is_ok_and(|l| l.iter().any(|(i, _)| i.secured)),
        );
        let noted = |part: &str| new_audit.iter().any(|a| a.3.contains(part));
        seen.note(
            "disabled withheld",
            new_audit.iter().any(|a| a.1 == "variable.withheld") && noted("disabled"),
        );
        seen.note(
            "expired withheld",
            new_audit.iter().any(|a| a.1 == "variable.withheld") && noted("expired"),
        );
        seen.note(
            "withheld without a definition",
            new_hits.iter().any(|h| {
                s.defs
                    .iter()
                    .any(|d| d.mutation == 3 && NAMES[d.name] == h.name.as_str())
            }),
        );
        seen.note("unknown repository", r.repository == 2 && new.is_ok());
        seen.note("unknown environment", r.environment == 3 && new.is_ok());
        seen.note("protected environment refused", err.contains("NeedsAllow"));
        seen.note("context refused", err.contains("NoRule"));
        seen.note(
            "global left out of a context that has some",
            new.is_ok() && s.rules & 1 == 0 && (0..NAMES.len()).any(|i| has_def(i, 0)),
        );
        seen.note("global served", served.iter().any(|v| v.3 == Scope::Global));
        seen.note(
            "environment definition served",
            served.iter().any(|v| v.3 == Scope::Environment),
        );
        seen.note(
            "filter with a missing name",
            new.is_ok() && r.only.contains(&NAMES.len()),
        );
        let mut distinct = r.only.clone();
        distinct.sort_unstable();
        distinct.dedup();
        seen.note(
            "filter with a duplicate",
            new.is_ok() && distinct.len() < r.only.len(),
        );
        seen.note(
            "filter with a withheld name",
            filtered && !new_hits.is_empty(),
        );
        seen.note("hits from the inner functions", !new_hits.is_empty());
        for a in new_audit.iter().filter(|a| a.1 == "variable.read") {
            seen.note("one secured value audited with its subject", a.4.is_some());
            seen.note("several secured values audited", a.4.is_none());
        }
        seen.note("integrity error", err.contains("Integrity"));
        seen.note(
            "invalid stored name",
            err.contains("Integrity") && s.defs.iter().any(|d| d.mutation == 4),
        );
        seen.note(
            "format of a file",
            served
                .iter()
                .any(|v| v.5 == ValueFormat::File && v.6.is_some()),
        );
        seen.note(
            "names with an expiry",
            new_names
                .as_ref()
                .is_ok_and(|l| l.iter().any(|(_, e)| e.is_some())),
        );
        let irregular_seen = irregular_rows > 0 && !err.contains("ContextDenied");
        seen.note(
            "irregular rows, list of values",
            irregular_seen && !filtered,
        );
        seen.note(
            "irregular rows, list with a filter",
            irregular_seen && filtered,
        );
        seen.note(
            "irregular rows, list of names",
            irregular_seen && new_names.is_ok(),
        );
        seen.note(
            "irregular row served in a list of names",
            new_names.as_ref().is_ok_and(|l| {
                l.iter().any(|(i, _)| {
                    s.defs.iter().any(|d| {
                        d.mutation >= 5
                            && d.place <= 1
                            && NAMES[d.name] == i.name.as_str()
                            && i.scope
                                == if d.place == 0 {
                                    Scope::Global
                                } else {
                                    Scope::Repository
                                }
                    })
                })
            }),
        );
        seen.note(
            "irregular row and a regular one of the same name",
            twins > 0 && new_names.is_ok(),
        );
        seen.note("empty answer", new.as_ref().is_ok_and(Vec::is_empty));
        seen.note("personal identity served", s.personal && !served.is_empty());
    }
}

#[test]
fn lists_built_row_by_row_equal_the_lists_built_at_once() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 600,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    let seen = RefCell::new(Seen::default());
    runner
        .run(&scenario(), |s| {
            check(&s, &mut seen.borrow_mut());
            Ok(())
        })
        .unwrap();
    let seen = seen.into_inner();
    println!("{:#?}", seen.0);
    for what in OCCURS {
        assert!(
            seen.0.get(what).copied().unwrap_or(0) >= 5,
            "too rare: {what}: {:?}",
            seen.0.get(what)
        );
    }
    assert_eq!(seen.0.len(), OCCURS.len());
}

/// Global `A` (secured), `B_1` and `Z` (secured), and a rule that sees them.
fn small() -> World {
    build(&Scenario {
        defs: (0..3)
            .map(|name| Def {
                name,
                place: 0,
                secured: name != 1,
                format: 0,
                lifecycle: 0,
                mutation: 0,
            })
            .collect(),
        personal: false,
        rules: 0b11,
        protect_prod: false,
        requests: Vec::new(),
    })
}

#[test]
fn a_list_that_is_stopped_reads_no_more_and_is_not_audited_as_read() {
    let w = small();
    let context = ctx("web", None);
    let mut handed = 0;
    probe::reset();
    let audit = audit_of(&w.store, || {
        let flow = w
            .store
            .read_variables_each(&w.principal, &context, true, &[], peer(), |_| {
                handed += 1;
                ControlFlow::Break(())
            })
            .unwrap();
        assert!(flow.is_break());
    });
    assert_eq!(handed, 1);
    assert_eq!(probe::read().value_reads, 1);
    assert!(audit.is_empty(), "{audit:?}");

    let mut handed = 0;
    let flow = w
        .store
        .read_variable_names_each(&w.principal, &context, peer(), |_, _| {
            handed += 1;
            ControlFlow::Break(())
        })
        .unwrap();
    assert!(flow.is_break());
    assert_eq!(handed, 1);
}

#[test]
fn a_stopped_list_with_a_filter_still_notes_the_withheld_names() {
    let w = small();
    w.store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &var("Z"),
            &LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    let only = [var("A"), var("B_1"), var("Z")];
    probe::reset();
    let audit = audit_of(&w.store, || {
        let flow = w
            .store
            .read_variables_each(&w.principal, &ctx("web", None), true, &only, peer(), |_| {
                ControlFlow::Break(())
            })
            .unwrap();
        assert!(flow.is_break());
    });
    assert_eq!(probe::read().value_reads, 1);
    let actions: Vec<&str> = audit.iter().map(|a| a.1.as_str()).collect();
    assert_eq!(actions, ["variable.withheld"]);
}

#[test]
fn a_list_has_its_audit_entry_and_fails_if_that_cannot_be_written() {
    let w = small();
    let context = ctx("web", None);
    let audit = audit_of(&w.store, || {
        let found = w
            .store
            .read_variables(&w.principal, &context, true, &[], peer())
            .unwrap();
        assert_eq!(names(&found), ["A", "B_1", "Z"]);
    });
    assert_eq!(audit.len(), 1);
    assert!(
        audit[0]
            .3
            .contains("A (Global, version 1), Z (Global, version 1); ")
    );
    assert_eq!(audit[0].4, None);
    exec(
        &w.store,
        "CREATE TRIGGER no_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'no'); END",
    );
    // The values were handed out inside the store, and the call fails: nothing may be sent.
    assert!(matches!(
        w.store
            .read_variables_each(&w.principal, &context, true, &[], peer(), |_| {
                ControlFlow::Continue(())
            }),
        Err(AccessError::Store(_))
    ));
}

#[test]
fn a_stored_invalid_name_fails_every_list_as_before() {
    let w = small();
    exec(
        &w.store,
        "UPDATE variables SET name = '1z' WHERE name = 'Z'",
    );
    let context = ctx("web", None);
    for only in [vec![], vec![var("A")]] {
        probe::reset();
        let new = w
            .store
            .read_variables(&w.principal, &context, true, &only, peer())
            .map(|_| ())
            .map_err(error);
        // Checked before any value is read, though the bad name sorts after others.
        assert_eq!(probe::read().value_reads, 0);
        let old = w
            .store
            .old_read_variables(&w.principal, &context, true, &only, peer())
            .map(|_| ())
            .map_err(error);
        assert_eq!(new, old);
        assert_eq!(new, Err("Store(Integrity)".to_owned()));
    }
    let new = w
        .store
        .read_variable_names(&w.principal, &context, peer())
        .map(|_| ())
        .map_err(error);
    assert_eq!(new, Err("Store(Integrity)".to_owned()));
}

fn edit_file(store: &Store, sql: &str) {
    store.with_conn_raw(|c| edit(c, sql));
}

/// Global `A` and `B_1`, and a secured `A` in `web/dev` that hides the global one. The rest is
/// not seen from there: it fills the index around that row.
fn covered() -> World {
    build(&Scenario {
        defs: [(0, 0), (1, 0), (0, 3)]
            .into_iter()
            .chain((0..NAMES.len()).flat_map(|name| [(name, 2), (name, 4)]))
            .map(|(name, place)| Def {
                name,
                place,
                secured: place == 3,
                format: 0,
                lifecycle: 0,
                mutation: 0,
            })
            .collect(),
        personal: false,
        rules: 0b1011,
        protect_prod: false,
        requests: Vec::new(),
    })
}

/// The unfiltered list of values and the list of names in `web/dev`, as names or an error.
fn both_lists(w: &World) -> [Result<Vec<String>, String>; 2] {
    let context = ctx("web", Some("dev"));
    [
        w.store
            .read_variables(&w.principal, &context, false, &[], peer())
            .map(|found| found.iter().map(|v| v.name.to_string()).collect())
            .map_err(error),
        w.store
            .read_variable_names(&w.principal, &context, peer())
            .map(|found| found.iter().map(|v| v.name.to_string()).collect())
            .map_err(error),
    ]
}

/// SQLite finds an id stored as text too. Such a row cannot be read: the list fails, as it
/// always did, and does not serve the broader definition that the row covers.
#[test]
fn a_definition_with_a_text_id_fails_the_lists_and_uncovers_nothing() {
    for column in ["repository_id", "environment_id"] {
        let w = covered();
        let context = ctx("web", Some("dev"));
        assert_eq!(both_lists(&w)[0], Ok(vec!["B_1".to_owned()]));
        edit_file(
            &w.store,
            &format!(
                "PRAGMA foreign_keys = OFF; {ID_COLUMNS_TAKE_ANYTHING} \
                 UPDATE variables SET {column} = CAST({column} AS TEXT) WHERE scope = 3; \
                 {ID_COLUMNS_TAKE_INTEGERS} PRAGMA foreign_keys = ON;"
            ),
        );
        for only in [vec![], vec![var("A")]] {
            let read = |old: bool| {
                if old {
                    w.store
                        .old_read_variables(&w.principal, &context, false, &only, peer())
                } else {
                    w.store
                        .read_variables(&w.principal, &context, false, &only, peer())
                }
                .map(|found| found.len())
                .map_err(error)
            };
            assert!(read(false).is_err(), "{column}");
            assert_eq!(read(false), read(true), "{column}");
        }
        assert!(both_lists(&w)[1].is_err(), "{column}");
    }
}

/// An index with `columns` under the schema text of the real one.
fn swap_index(store: &Store, columns: &str) {
    edit_file(
        store,
        &format!(
            "CREATE TEMP TABLE kept AS SELECT sql FROM sqlite_schema \
                 WHERE name = 'variables_identity'; \
             DROP INDEX variables_identity; \
             CREATE UNIQUE INDEX variables_identity ON variables ({columns}); \
             PRAGMA writable_schema = ON; \
             UPDATE sqlite_schema SET sql = (SELECT sql FROM kept) \
                 WHERE name = 'variables_identity'; \
             PRAGMA writable_schema = RESET; DROP TABLE kept;"
        ),
    );
}

/// With a damaged index, a covered `A` could come twice, or the row that covers it not at all.
/// That is an error, not an answer.
#[test]
fn a_damaged_index_fails_the_lists() {
    for columns in [
        "scope, ifnull(repository_id, 0), ifnull(environment_id, 0), name DESC",
        "scope, ifnull(repository_id, 0), ifnull(environment_id, 0) DESC, name",
        "scope, ifnull(repository_id, 0), -id, name",
    ] {
        let w = covered();
        assert_eq!(both_lists(&w)[0], Ok(vec!["B_1".to_owned()]));
        swap_index(&w.store, columns);
        for list in both_lists(&w) {
            assert_eq!(list, Err("Store(Integrity)".to_owned()), "{columns}");
        }
    }
}
