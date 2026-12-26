//! The seeds of the fuzz targets in `fuzz/` (see `fuzz/README.md`).
//!
//! `committed_seeds_still_decode` is a normal test: when a format changes (a control protocol
//! version, a protobuf field, a record layout) it fails until the seeds are written again with
//!
//! ```text
//! cargo test -p serafd --test fuzz_seeds -- --ignored write_fuzz_seeds
//! ```
//!
//! Everything here is made up for the test: random test keys, a throwaway store with weak KDF
//! parameters, and no private key in any seed (a PEM private key would also look like a leaked
//! one to a secret scanner). The files are made fresh on every run, so a rewrite changes all of
//! them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use seraf_auth::{Role, Username};
use seraf_core::{
    EnvironmentName, IdentityKind, IdentityName, RepositorySlug, SecretValue, ValueFormat,
    VariableName,
};
use seraf_pki::{
    Ca, CaCertificate, CertificateDer, ClientCertRequest, ClientKey, EnrollmentToken, IdentityId,
    TokenMacKey, UnixTime, VerifiedCsr, certificates_from_pem, certificates_to_pem,
    parse_client_certificate,
};
use seraf_proto::v1::{
    Context, EnrollRequest, GetVariableRequest, ListVariableNamesRequest, ListVariablesRequest,
    RenewRequest,
};
use seraf_store::{
    ExpirySpec, IdentityStatus, KdfParams, LifecycleChange, OidcRemoval, OidcRowId, OidcRowState,
    Passphrase, Pattern, RecoveryKey, Rule, SecuredChoice, Store, Target, restore,
};
use serafd::control::protocol::{
    CaAction, NoteAction, Request, Response, Secret, Selector, Status, VarEntry, WebhookRequest,
    WireRecovery, WireState, decode_list, encode_list, read_request, read_response, write_request,
    write_response,
};
use serafd::control::records::{
    EnvEntry, IdentityEntry, RekeyPlanRecord, RuleEntry, decode_envs, decode_generation,
    decode_identities, decode_reset_body, decode_rules, encode_envs, encode_generation,
    encode_identities, encode_reset_body, encode_rules,
};
use serafd::control::rows_removal::{PlanLine, RemovalPlanRecord};
use serafd::control::{UserEntry, VarLifecycle, decode_users, encode_users};
use tonic_prost::prost::Message;
use zeroize::Zeroizing;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256,
    RsaEncoding, RsaKeyPair,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use seraf_oidc::{
    Algorithm, ClaimMap, Field, IssuerRules, KeySet, Presence, UnverifiedToken, parse_discovery,
};

/// The targets that have seeds. `access_rows` has none: its input is a stream of choices for
/// the columns of a table, which only the fuzzer writes usefully.
const TARGETS: [&str; 10] = [
    "api_enroll",
    "api_requests",
    "pki_der",
    "control_request",
    "control_reply",
    "store_blob",
    "restore_input",
    "ui_headers",
    "oidc_token",
    "oidc_documents",
];

fn seeds_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds")
}

fn t(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

fn secret(text: &str) -> Secret {
    Zeroizing::new(text.as_bytes().to_vec())
}

fn slug(s: &str) -> RepositorySlug {
    RepositorySlug::new(s).unwrap()
}

fn env(s: &str) -> EnvironmentName {
    EnvironmentName::new(s).unwrap()
}

fn runner(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn vname(s: &str) -> VariableName {
    VariableName::new(s).unwrap()
}

fn with_prefix(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(body);
    out
}

type Seed = (&'static str, String, Vec<u8>);

fn seed(target: &'static str, name: &str, bytes: Vec<u8>) -> Seed {
    (target, name.to_owned(), bytes)
}

// ---- network -------------------------------------------------------------------------------

fn network_seeds(out: &mut Vec<Seed>) {
    let key = ClientKey::generate().unwrap();
    let csr = key.csr_der().unwrap();
    let new_token = EnrollmentToken::generate(
        &TokenMacKey::from_bytes(&[7; 32]),
        IdentityId::generate().unwrap(),
        IdentityKind::Runner,
        t(1_800_000_000),
        EnrollmentToken::DEFAULT_TTL,
    )
    .unwrap();
    let text = new_token.token.to_text().expose_secret().to_owned();

    out.push(seed(
        "api_enroll",
        "enroll",
        EnrollRequest {
            token: text.clone(),
            csr: csr.clone(),
        }
        .encode_to_vec(),
    ));
    out.push(seed(
        "api_enroll",
        "enroll-token-only",
        EnrollRequest {
            token: text.clone(),
            csr: Vec::new(),
        }
        .encode_to_vec(),
    ));
    out.push(seed(
        "api_enroll",
        "renew",
        RenewRequest { csr }.encode_to_vec(),
    ));
    out.push(seed("api_enroll", "token-text", text.into_bytes()));

    let context = Some(Context {
        repository: "myapp".to_owned(),
        environment: "production".to_owned(),
        environment_from_token: false,
    });
    let get = GetVariableRequest {
        context: context.clone(),
        name: "DATABASE_URL".to_owned(),
        version: Some(2),
    };
    out.push(seed(
        "api_requests",
        "get",
        with_prefix(0, &get.encode_to_vec()),
    ));
    let list = ListVariablesRequest {
        context: context.clone(),
        include_secured: true,
        names: vec!["DATABASE_URL".to_owned()],
    };
    out.push(seed(
        "api_requests",
        "list",
        with_prefix(1, &list.encode_to_vec()),
    ));
    let names = ListVariableNamesRequest { context };
    out.push(seed(
        "api_requests",
        "names",
        with_prefix(2, &names.encode_to_vec()),
    ));
    let repository = GetVariableRequest {
        context: Some(Context {
            repository: "myapp".to_owned(),
            environment: String::new(),
            environment_from_token: false,
        }),
        name: "API_HOST".to_owned(),
        version: None,
    };
    out.push(seed(
        "api_requests",
        "get-repository",
        with_prefix(0, &repository.encode_to_vec()),
    ));
}

fn pki_seeds(out: &mut Vec<Seed>) {
    let now = t(1_800_000_000);
    let ca = Ca::generate(now).unwrap();
    let key = ClientKey::generate().unwrap();
    let csr_der = key.csr_der().unwrap();
    let csr = VerifiedCsr::from_der(&csr_der).unwrap();
    let name = runner("runner-01");
    let issued = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &name,
                not_after_cap: None,
            },
            now,
        )
        .unwrap();
    let ca_der = ca.certificate().der().clone();
    out.push(seed("pki_der", "csr.der", csr_der));
    out.push(seed(
        "pki_der",
        "client-cert.der",
        issued.der.as_ref().to_vec(),
    ));
    out.push(seed("pki_der", "ca-cert.der", ca_der.as_ref().to_vec()));
    out.push(seed(
        "pki_der",
        "ca-cert.pem",
        certificates_to_pem(&[ca_der]).into_bytes(),
    ));
}

// ---- control socket ------------------------------------------------------------------------

#[allow(clippy::too_many_lines)] // one entry per request
fn requests() -> Vec<(&'static str, Request)> {
    let lifecycle = LifecycleChange {
        enabled: Some(true),
        expiry: ExpirySpec::Days(90),
        reminders: None,
    };
    let environment_rule = Rule::Environment {
        repository: Pattern::Exact(slug("myapp")),
        environment: Pattern::Any,
        allow_protected: false,
    };
    vec![
        ("status", Request::Status),
        ("seal", Request::Seal),
        (
            "unseal",
            Request::Unseal(secret("a test passphrase, not real")),
        ),
        (
            "init",
            Request::Init {
                passphrase: secret("a test passphrase, not real"),
                recovery_key: secret("not a recovery key"),
            },
        ),
        (
            "change-passphrase",
            Request::ChangePassphrase {
                current: secret("one test passphrase"),
                new: secret("another test passphrase"),
            },
        ),
        ("rekey-plan", Request::RekeyPlan),
        ("ca-init", Request::CaInit),
        ("ca-plan", Request::CaPlan(CaAction::Rotate)),
        (
            "ca-replace",
            Request::CaReplace {
                planned_ids: vec![1, 2],
            },
        ),
        ("var-list", Request::VarList(Selector::All)),
        (
            "var-set",
            Request::VarSet {
                target: Selector::Environment(slug("myapp"), env("production")),
                name: vname("DATABASE_URL"),
                secured: SecuredChoice::Secured,
                create: true,
                lifecycle,
                format: ValueFormat::Text,
                file_name: None,
                value: secret("postgres://example.invalid/db"),
            },
        ),
        (
            "var-set-file",
            Request::VarSet {
                target: Selector::Global,
                name: vname("TLS_BUNDLE"),
                secured: SecuredChoice::Keep,
                create: false,
                lifecycle: LifecycleChange::default(),
                format: ValueFormat::File,
                file_name: Some("bundle.pem".to_owned()),
                value: secret("Zm9v"),
            },
        ),
        (
            "var-expire",
            Request::VarExpire {
                target: Selector::Repository(slug("myapp")),
                name: vname("API_KEY"),
                change: LifecycleChange {
                    enabled: None,
                    expiry: ExpirySpec::Days(30),
                    reminders: None,
                },
            },
        ),
        (
            "var-enable",
            Request::VarEnable {
                target: Selector::Global,
                name: vname("API_KEY"),
                enable: false,
            },
        ),
        (
            "var-note-show",
            Request::VarNote {
                target: Selector::Global,
                name: vname("API_KEY"),
                action: NoteAction::Show,
            },
        ),
        (
            "var-note-set",
            Request::VarNote {
                target: Selector::Environment(slug("myapp"), env("production")),
                name: vname("API_KEY"),
                action: NoteAction::Set(secret("Who to ask: the platform team")),
            },
        ),
        (
            "var-note-clear",
            Request::VarNote {
                target: Selector::Repository(slug("myapp")),
                name: vname("API_KEY"),
                action: NoteAction::Clear,
            },
        ),
        (
            "var-delete",
            Request::VarDelete {
                target: Selector::Global,
                name: vname("API_KEY"),
            },
        ),
        (
            "identity-add",
            Request::IdentityAdd {
                name: runner("runner-01"),
                kind: IdentityKind::Runner,
            },
        ),
        ("identity-list", Request::IdentityList),
        (
            "identity-revoke",
            Request::IdentityRevoke(runner("runner-01")),
        ),
        (
            "rule-add",
            Request::RuleAdd {
                identity: runner("runner-01"),
                rule: environment_rule,
            },
        ),
        (
            "rule-delete",
            Request::RuleDelete {
                identity: runner("runner-01"),
                rule: Rule::Repository(Pattern::Any),
            },
        ),
        ("rule-list", Request::RuleList(Some(runner("runner-01")))),
        (
            "token-create",
            Request::TokenCreate {
                identity: runner("runner-01"),
                ttl_secs: 900,
            },
        ),
        (
            "env-protect",
            Request::EnvProtect {
                protect: true,
                repository: slug("myapp"),
                environment: env("production"),
            },
        ),
        (
            "access-accept",
            Request::AccessAccept {
                generation: 3,
                fingerprint: "00112233445566778899aabbccddeeff".to_owned(),
            },
        ),
        ("access-reset", Request::AccessReset { generation: 3 }),
        ("access-reset-names", Request::AccessResetNames { start: 4 }),
        ("access-verify", Request::AccessVerify { start: None }),
        (
            "access-verify-page",
            Request::AccessVerify { start: Some(200) },
        ),
        (
            "access-remove-plan",
            Request::AccessRemovePlan(OidcRemoval::Rows(row_ids())),
        ),
        (
            "access-remove-plan-all",
            Request::AccessRemovePlan(OidcRemoval::AllInDoubt),
        ),
        (
            "access-remove",
            Request::AccessRemove {
                what: OidcRemoval::Rows(row_ids()),
                digest: [0x5a; 32],
            },
        ),
        (
            "access-remove-all",
            Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: [0xa5; 32],
            },
        ),
        (
            "user-add",
            Request::UserAdd {
                name: Username::parse("alice").unwrap(),
                role: Role::User,
                expires_secs: 3600,
            },
        ),
        ("user-list", Request::UserList),
        (
            "backup",
            Request::Backup {
                dir: None,
                staging: true,
            },
        ),
        ("webhook-show", Request::Webhook(WebhookRequest::Show)),
        (
            "webhook-set",
            Request::Webhook(WebhookRequest::Set {
                url: Zeroizing::new("https://hooks.example.invalid/seraf".to_owned()),
                allow_internal: false,
            }),
        ),
    ]
}

fn row_ids() -> Vec<OidcRowId> {
    [
        "oidc_trust:0123456789abcdef",
        "oidc_repositories:fedcba9876543210",
        "oidc_issuers:00112233445566ff",
    ]
    .map(|id| id.parse().unwrap())
    .to_vec()
}

#[allow(clippy::too_many_lines)]
fn control_seeds(out: &mut Vec<Seed>) {
    for (name, request) in requests() {
        let mut bytes = Vec::new();
        write_request(&mut bytes, &request).unwrap_or_else(|e| panic!("{name}: {e}"));
        out.push(seed("control_request", name, bytes));
    }

    let entry = |name: &str, secured: bool| VarEntry {
        repository: Some(slug("myapp")),
        environment: Some(env("production")),
        name: vname(name),
        secured,
        version: 3,
        updated_at: 1_800_000_000,
        format: ValueFormat::Text,
        file_name: None,
        file_size: None,
        lifecycle: Some(VarLifecycle {
            enabled: true,
            expires_at: Some(1_900_000_000),
        }),
    };
    let reply = |status, message: &str| {
        let mut bytes = Vec::new();
        let response = Response::new(status, WireState::Unsealed, message)
            .with_recovery(WireRecovery::NotReported);
        write_response(&mut bytes, &response).unwrap();
        bytes
    };
    out.push(seed(
        "control_reply",
        "response-ok",
        with_prefix(0, &reply(Status::Ok, "unsealed")),
    ));
    out.push(seed(
        "control_reply",
        "response-refused",
        with_prefix(0, &reply(Status::Forbidden, "refused for this user")),
    ));
    let listing = encode_list(
        &[entry("DATABASE_URL", true), entry("API_HOST", false)],
        1_800_000_100,
    )
    .unwrap();
    out.push(seed("control_reply", "var-list", with_prefix(5, &listing)));
    out.push(seed(
        "control_reply",
        "generation",
        with_prefix(8, &encode_generation(7)),
    ));
    out.push(seed(
        "control_reply",
        "reset-body",
        with_prefix(9, &encode_reset_body(7, "  V_1\n  V_2\n", Some(3))),
    ));
    let identity = IdentityEntry {
        name: runner("runner-01"),
        kind: IdentityKind::Runner,
        status: IdentityStatus::Active,
        verified: true,
        expires_at: None,
        enrolled_at: Some(1_800_000_000),
        last_seen_at: Some(1_800_000_050),
        certificate_not_after: Some(1_800_086_400),
    };
    out.push(seed(
        "control_reply",
        "identities",
        with_prefix(1, &encode_identities(&[identity]).unwrap()),
    ));
    let rule = RuleEntry {
        identity: runner("runner-01"),
        rule: Rule::Repository(Pattern::Exact(slug("myapp"))),
        verified: true,
    };
    out.push(seed(
        "control_reply",
        "rules",
        with_prefix(2, &encode_rules(&[rule]).unwrap()),
    ));
    let protected = EnvEntry {
        repository: slug("myapp"),
        environment: env("production"),
        verified: true,
    };
    out.push(seed(
        "control_reply",
        "envs",
        with_prefix(3, &encode_envs(&[protected]).unwrap()),
    ));
    // As many blockers as an answer carries, and none more.
    let rekey = RekeyPlanRecord {
        master_key_id: 1,
        values: 12,
        notes: 3,
        credentials: 2,
        ca_keys: 1,
        generation: 7,
        unused_tokens: 1,
        token_identities: vec!["runner-01".to_owned()],
        users_signed_out_count: 1,
        users_signed_out: vec!["alice".to_owned()],
        database_bytes: 65_536,
        free_bytes: Some(1 << 30),
        blockers: vec!["b".to_owned(); 50],
    };
    out.push(seed(
        "control_reply",
        "rekey-plan",
        with_prefix(11, &rekey.encode().unwrap()),
    ));
    let plan = RemovalPlanRecord {
        digest: [0x3c; 32],
        rows_total: 5,
        would_apply_total: 4,
        rows_hidden_current: 1,
        would_apply_hidden_current: 2,
        rows: vec![
            PlanLine {
                id: "oidc_issuers:00112233445566ff".parse().unwrap(),
                goes_along: false,
                state: OidcRowState::Failed,
                detail: "issuer example, url \"https://ci.example.com\", enabled".to_owned(),
            },
            PlanLine {
                id: "oidc_repositories:fedcba9876543210".parse().unwrap(),
                goes_along: true,
                state: OidcRowState::Changed,
                detail: "issuer 11111111-1111-4111-a111-111111111111, external id \"74\""
                    .to_owned(),
            },
            PlanLine {
                id: "oidc_trust:0123456789abcdef".parse().unwrap(),
                goes_along: true,
                state: OidcRowState::InDoubt,
                detail: "issuer 11111111-1111-4111-a111-111111111111, ref \"refs/heads/main\""
                    .to_owned(),
            },
        ],
        would_apply: vec![PlanLine {
            id: "oidc_trust:89abcdef01234567".parse().unwrap(),
            goes_along: false,
            state: OidcRowState::Current,
            detail: "issuer 11111111-1111-4111-a111-111111111111, any ref".to_owned(),
        }],
    };
    out.push(seed(
        "control_reply",
        "removal-plan",
        with_prefix(20, &plan.encode().unwrap()),
    ));
    let user = UserEntry {
        name: Username::parse("alice").unwrap(),
        role: Role::User,
        state: seraf_auth::UserState::Active,
        disabled: false,
        temp_used: true,
        last_login_at: Some(1_800_000_000),
        temp_expires_at: None,
    };
    out.push(seed(
        "control_reply",
        "users",
        with_prefix(4, &encode_users(&[user]).unwrap()),
    ));
}

// ---- store ---------------------------------------------------------------------------------

/// A private directory with a real path (a backup directory may not have a symlink in its
/// path, and the temporary directory is one on macOS).
fn private_dir() -> tempfile::TempDir {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = tempfile::Builder::new()
        .prefix("fz")
        .tempdir_in(base)
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn read_column(db: &Path, sql: &str) -> Vec<u8> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn store_seeds(out: &mut Vec<Seed>) {
    let pass = Passphrase::from_bytes(b"a throwaway test passphrase").unwrap();
    let work = private_dir();
    let db = work.path().join("seraf.db");
    let store = Store::open(&db).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    store
        .initialize(&pass, &recovery, KdfParams::insecure_for_tests())
        .unwrap();
    store
        .set_variable(
            &Target::Global,
            &vname("SEED_VALUE"),
            &SecretValue::new("a made-up value".to_owned()).unwrap(),
            true,
        )
        .unwrap();
    store
        .create_identity(&runner("seed-runner"), IdentityKind::Runner)
        .unwrap();

    let backups = private_dir();
    let (path, _) = store.backup_into(backups.path(), false).unwrap();
    out.push(seed(
        "restore_input",
        "backup-with-data",
        fs::read(path).unwrap(),
    ));
    // The store holds its database exclusively; the blobs are read once it is closed.
    drop(store);

    // The recovery key text is made up for this run and opens nothing else.
    out.push(seed(
        "store_blob",
        "recovery-text",
        with_prefix(3, recovery.to_text().expose_secret().as_bytes()),
    ));
    let value = read_column(&db, "SELECT value_blob FROM variable_versions LIMIT 1");
    out.push(seed("store_blob", "value-blob", with_prefix(0, &value)));
    let wrapped = read_column(&db, "SELECT wrapped_master_key FROM keystore WHERE id = 1");
    out.push(seed("store_blob", "wrapped-key", with_prefix(1, &wrapped)));
    out.push(seed(
        "store_blob",
        "passphrase",
        with_prefix(4, b"a throwaway test passphrase"),
    ));
    // A saved refusal (ADR 0029) with made-up facts. Its MAC is not right under any key: the
    // target writes the right one. A unit test of seraf-store checks the form.
    let refusal = format!(
        "seraf-access-refused 1\nmaster-key 2\nnoticed-at 1766188800\nverified-generation 15\n\
         verified-set-mac {}\nverified-ca 1 {}\nverified-ca 3 {}\nmac {}\n",
        "b2".repeat(32),
        "a1".repeat(32),
        "a3".repeat(32),
        "00".repeat(32),
    );
    out.push(seed(
        "store_blob",
        "refusal-file",
        with_prefix(5, refusal.as_bytes()),
    ));
    // The same with the entries of version 2 (the data an `accept` is about to accept).
    let refusal_accepting = format!(
        "seraf-access-refused 2\nmaster-key 2\nnoticed-at 1766188800\nverified-generation 15\n\
         verified-set-mac {}\nverified-ca 1 {}\nverified-ca 3 {}\naccepting-generation 16\n\
         accepting-set-mac {}\naccepting-generation 17\naccepting-set-mac {}\nmac {}\n",
        "b2".repeat(32),
        "a1".repeat(32),
        "a3".repeat(32),
        "c4".repeat(32),
        "d5".repeat(32),
        "00".repeat(32),
    );
    out.push(seed(
        "store_blob",
        "refusal-file-accepting",
        with_prefix(5, refusal_accepting.as_bytes()),
    ));

    let plain = private_dir();
    let empty = Store::open(&plain.path().join("seraf.db")).unwrap();
    empty
        .initialize(
            &pass,
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    let backups = private_dir();
    let (path, _) = empty.backup_into(backups.path(), false).unwrap();
    out.push(seed(
        "restore_input",
        "backup-empty",
        fs::read(path).unwrap(),
    ));
}

fn ui_seeds(out: &mut Vec<Seed>) {
    let token = "A".repeat(43);
    let cases: [(&str, Vec<u8>); 8] = [
        (
            "cookie",
            with_prefix(0, format!("seraf_session={token}").as_bytes()),
        ),
        (
            "cookie-two",
            with_prefix(
                0,
                format!("theme=dark; seraf_session={token}; x=y").as_bytes(),
            ),
        ),
        ("host-localhost", with_prefix(1, b"localhost:8080")),
        ("host-ipv6", with_prefix(1, b"[::1]:8080")),
        ("host-subdomain", with_prefix(1, b"seraf.localhost")),
        (
            "request-target",
            with_prefix(2, b"http://127.0.0.1:8080/login\xff127.0.0.1:8080"),
        ),
        ("session-token", with_prefix(3, token.as_bytes())),
        (
            "password-hash",
            with_prefix(4, b"$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQ$aGFzaA"),
        ),
    ];
    for (name, bytes) in cases {
        out.push(seed("ui_headers", name, bytes));
    }
}

// ---- OIDC tokens and documents -------------------------------------------------------------

// These repeat the layout and the rules of `fuzz/fuzz_targets/oidc_token.rs`: change both together.
const OIDC_ISSUER: &str = "https://issuer.test";
const OIDC_AUDIENCE: &str = "seraf.test";
const OIDC_NOW_BASE: u64 = 1_799_999_000;
const OIDC_SETTINGS_LEN: usize = 11;
const OIDC_IAT: u64 = 1_800_000_000;

fn ec_pair() -> EcdsaKeyPair {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap()
}

/// The public half of a key as a JWK member (never the private half).
fn ec_jwk(kid: &str, pair: &EcdsaKeyPair) -> String {
    let point = pair.public_key().as_ref();
    format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","x":"{}","y":"{}"}}"#,
        Base64UrlUnpadded::encode_string(&point[1..33]),
        Base64UrlUnpadded::encode_string(&point[33..]),
    )
}

/// The public half of an RSA-2048 key as a JWK member. Its DER `RSAPublicKey` always has the same
/// layout: 9 bytes before the 256 of the modulus, and `02 03` before the exponent 65537.
fn rsa_jwk(kid: &str, pair: &RsaKeyPair) -> String {
    let der = pair.public_key().as_ref();
    assert_eq!(der.len(), 270, "unexpected public key size");
    assert_eq!(der[265..], [2, 3, 1, 0, 1]);
    format!(
        r#"{{"kty":"RSA","kid":"{kid}","n":"{}","e":"{}"}}"#,
        Base64UrlUnpadded::encode_string(&der[9..265]),
        Base64UrlUnpadded::encode_string(&der[267..]),
    )
}

fn oidc_claim_map() -> ClaimMap {
    ClaimMap::new("repository_id")
        .and_then(|m| m.with(Field::Owner, "owner_id", Presence::Optional))
        .and_then(|m| m.with(Field::Ref, "ref", Presence::Optional))
        .and_then(|m| m.with(Field::Environment, "environment", Presence::Optional))
        .and_then(|m| m.with(Field::Pipeline, "pipeline", Presence::Optional))
        .and_then(|m| m.with(Field::Step, "step", Presence::Optional))
        .and_then(|m| m.with(Field::Trigger, "event_name", Presence::Optional))
        .unwrap()
}

fn oidc_header(alg: &str, kid: &str) -> String {
    format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#)
}

fn oidc_payload() -> String {
    format!(
        r#"{{"iss":"{OIDC_ISSUER}","aud":"{OIDC_AUDIENCE}","sub":"job-1","jti":"jti-1","exp":{},"iat":{OIDC_IAT},"repository_id":"repo-1","owner_id":"owner-1","ref":"refs/heads/main","event_name":"push"}}"#,
        OIDC_IAT + 600
    )
}

/// Settings of mode 2: `now` is 10 s after `iat`, skew 60, age limit 900, lifetime limit 86400.
fn oidc_settings() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        &u16::try_from(OIDC_IAT + 10 - OIDC_NOW_BASE)
            .unwrap()
            .to_be_bytes(),
    );
    out.push(60);
    out.extend_from_slice(&899_u32.to_be_bytes());
    out.extend_from_slice(&86_399_u32.to_be_bytes());
    out
}

fn oidc_seeds(out: &mut Vec<Seed>) {
    // Mode 1: header, payload and a signature of made-up bytes, all plain.
    let mut plain = vec![1];
    plain.extend_from_slice(oidc_header("ES256", "key-1").as_bytes());
    plain.push(0xff);
    plain.extend_from_slice(oidc_payload().as_bytes());
    plain.push(0xff);
    plain.extend_from_slice(&[0x5a; 64]);
    out.push(seed("oidc_token", "plain-parts", plain));
    // Mode 2: settings, header and payload; the harness signs them. First byte: 2 plus 3 times
    // the signing key.
    for (first, name, alg, kid) in [
        (2, "signed-by-harness", "ES256", "key-1"),
        (5, "signed-rs256", "RS256", "key-2"),
        (8, "signed-ps256", "PS256", "key-2"),
    ] {
        let mut signed = vec![first];
        signed.extend_from_slice(&oidc_settings());
        signed.extend_from_slice(oidc_header(alg, kid).as_bytes());
        signed.push(0xff);
        signed.extend_from_slice(oidc_payload().as_bytes());
        out.push(seed("oidc_token", name, signed));
    }

    let (a, b) = (ec_pair(), ec_pair());
    let one = format!(r#"{{"keys":[{}]}}"#, ec_jwk("key-1", &a));
    out.push(seed(
        "oidc_documents",
        "keys-one",
        with_prefix(0, one.as_bytes()),
    ));
    let two = format!(
        r#"{{"keys":[{},{},{{"kty":"oct","kid":"skipped"}}]}}"#,
        ec_jwk("key-1", &a),
        ec_jwk("key-2", &b)
    );
    out.push(seed(
        "oidc_documents",
        "keys-two",
        with_prefix(0, two.as_bytes()),
    ));
    let doc = format!(
        r#"{{"issuer":"{OIDC_ISSUER}","jwks_uri":"{OIDC_ISSUER}/jwks","response_types_supported":["id_token"],"id_token_signing_alg_values_supported":["ES256","RS256"]}}"#
    );
    out.push(seed(
        "oidc_documents",
        "discovery",
        with_prefix(1, doc.as_bytes()),
    ));
}

/// Signs with a fresh key, as the harness does: 0 ES256, 1 RS256, 2 PS256. Returns the public key
/// as a JWK and the signature.
fn oidc_sign(variant: u8, signed: &[u8]) -> (String, Vec<u8>) {
    let rng = SystemRandom::new();
    let padding: &'static dyn RsaEncoding = match variant % 3 {
        0 => {
            let pair = ec_pair();
            let signature = pair.sign(&rng, signed).unwrap();
            return (ec_jwk("key-1", &pair), signature.as_ref().to_vec());
        }
        1 => &RSA_PKCS1_SHA256,
        _ => &RSA_PSS_SHA256,
    };
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let mut signature = vec![0; pair.public_modulus_len()];
    pair.sign(padding, &rng, signed, &mut signature).unwrap();
    (rsa_jwk("key-2", &pair), signature)
}

/// Mode 2: the plain bytes must turn into a token that a fresh key signs and that passes every
/// check (signature, issuer, audience, times, claim map).
fn oidc_signed_passes(variant: u8, rest: &[u8]) -> bool {
    let Some((settings, body)) = rest.split_at_checked(OIDC_SETTINGS_LEN) else {
        return false;
    };
    let number = |b: &[u8]| b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x));
    let now = OIDC_NOW_BASE + number(&settings[0..2]);
    let skew = u64::from(settings[2]) % 301;
    let limit = 7 * 86_400;
    let age = 1 + number(&settings[3..7]) % limit;
    let lifetime = 1 + number(&settings[7..11]) % limit;
    let Ok(rules) = IssuerRules::new(
        OIDC_ISSUER,
        OIDC_AUDIENCE,
        &[Algorithm::Rs256, Algorithm::Ps256, Algorithm::Es256],
        oidc_claim_map(),
    )
    .and_then(|r| r.with_time_limits(skew, age, lifetime)) else {
        return false;
    };
    let mut parts = body.splitn(2, |b| *b == 0xff);
    let (Some(header), Some(payload)) = (parts.next(), parts.next()) else {
        return false;
    };
    let signed = format!(
        "{}.{}",
        Base64UrlUnpadded::encode_string(header),
        Base64UrlUnpadded::encode_string(payload)
    );
    let (jwk, signature) = oidc_sign(variant, signed.as_bytes());
    let Ok(keys) = KeySet::parse(format!(r#"{{"keys":[{jwk}]}}"#).as_bytes()) else {
        return false;
    };
    let token = format!("{signed}.{}", Base64UrlUnpadded::encode_string(&signature));
    let Ok(parsed) = UnverifiedToken::parse(token.as_bytes()) else {
        return false;
    };
    parsed
        .verify(&rules, &keys, now)
        .is_ok_and(|v| v.repository() == "repo-1" && v.owner() == Some("owner-1"))
}

fn all_seeds() -> Vec<Seed> {
    let mut out = Vec::new();
    network_seeds(&mut out);
    pki_seeds(&mut out);
    control_seeds(&mut out);
    store_seeds(&mut out);
    ui_seeds(&mut out);
    oidc_seeds(&mut out);
    out
}

// ---- what "decodes" means ------------------------------------------------------------------

/// Whether the seed still has the shape its target reads. Mirrors the first steps of the target.
fn decodes(target: &str, name: &str, bytes: &[u8]) -> bool {
    let Some((kind, rest)) = bytes.split_first() else {
        return false;
    };
    match target {
        "api_enroll" => match name {
            "token-text" => EnrollmentToken::parse(bytes).is_ok(),
            "renew" => {
                RenewRequest::decode(bytes).is_ok_and(|r| VerifiedCsr::from_der(&r.csr).is_ok())
            }
            _ => EnrollRequest::decode(bytes).is_ok_and(|r| {
                EnrollmentToken::parse(r.token.as_bytes()).is_ok()
                    && (r.csr.is_empty() || VerifiedCsr::from_der(&r.csr).is_ok())
            }),
        },
        "api_requests" => match kind {
            0 => GetVariableRequest::decode(rest).is_ok_and(|r| r.context.is_some()),
            1 => ListVariablesRequest::decode(rest).is_ok_and(|r| r.context.is_some()),
            2 => ListVariableNamesRequest::decode(rest).is_ok_and(|r| r.context.is_some()),
            _ => false,
        },
        "pki_der" => {
            if name == "ca-cert.pem" {
                certificates_from_pem(bytes).is_ok_and(|c| !c.is_empty())
            } else if name.starts_with("csr") {
                VerifiedCsr::from_der(bytes).is_ok()
            } else if name.starts_with("client") {
                parse_client_certificate(&CertificateDer::from(bytes.to_vec())).is_ok()
            } else {
                CaCertificate::from_der(bytes).is_ok()
            }
        }
        "control_request" => {
            let mut input = bytes;
            read_request(&mut input).is_ok() && input.is_empty()
        }
        "control_reply" => match kind {
            0 => {
                let mut input = rest;
                read_response(&mut input).is_ok() && input.is_empty()
            }
            1 => decode_identities(rest).is_ok_and(|v| !v.is_empty()),
            2 => decode_rules(rest).is_ok_and(|v| !v.is_empty()),
            3 => decode_envs(rest).is_ok_and(|v| !v.is_empty()),
            4 => decode_users(rest).is_ok_and(|v| !v.is_empty()),
            5 => decode_list(rest).is_ok_and(|l| !l.entries.is_empty()),
            8 => decode_generation(rest).is_ok(),
            9 => decode_reset_body(rest).is_ok_and(|(_, _, names)| !names.is_empty()),
            11 => RekeyPlanRecord::decode(rest).is_ok_and(|p| p.blockers.len() == 50),
            20 => RemovalPlanRecord::decode(rest).is_ok_and(|p| !p.rows.is_empty()),
            _ => false,
        },
        "store_blob" => match kind {
            0 => rest.len() > 77 + 16 && rest[0] == 1,
            1 => rest.len() == 61 && rest[0] == 1,
            3 => RecoveryKey::parse(rest).is_ok(),
            4 => Passphrase::from_bytes(rest).is_ok(),
            5 => {
                rest.starts_with(b"seraf-access-refused 1\n")
                    || rest.starts_with(b"seraf-access-refused 2\n")
            }
            _ => false,
        },
        "restore_input" => {
            let dir = private_dir();
            restore(&mut &bytes[..], &dir.path().join("seraf.db")).is_ok()
        }
        "ui_headers" => match kind {
            0 => String::from_utf8_lossy(rest).contains("seraf_session="),
            1 => std::str::from_utf8(rest).is_ok(),
            2 => rest.contains(&0xff),
            3 => seraf_auth::SessionToken::parse(&String::from_utf8_lossy(rest)).is_some(),
            4 => String::from_utf8_lossy(rest).starts_with("$argon2id$"),
            _ => false,
        },
        "oidc_token" => match kind % 3 {
            1 => {
                let mut parts = rest.splitn(3, |b| *b == 0xff);
                let (Some(h), Some(p), Some(sig)) = (parts.next(), parts.next(), parts.next())
                else {
                    return false;
                };
                let token = format!(
                    "{}.{}.{}",
                    Base64UrlUnpadded::encode_string(h),
                    Base64UrlUnpadded::encode_string(p),
                    Base64UrlUnpadded::encode_string(sig)
                );
                UnverifiedToken::parse(token.as_bytes()).is_ok()
            }
            2 => oidc_signed_passes(kind / 3, rest),
            _ => false,
        },
        "oidc_documents" => match kind % 2 {
            0 => KeySet::parse(rest).is_ok_and(|k| !k.is_empty()),
            _ => parse_discovery(rest, OIDC_ISSUER).is_ok(),
        },
        _ => false,
    }
}

#[test]
fn committed_seeds_still_decode() {
    let root = seeds_dir();
    let mut total = 0_u64;
    for target in TARGETS {
        let dir = root.join(target);
        let mut files: Vec<_> = fs::read_dir(&dir)
            .unwrap_or_else(|_| panic!("fuzz/seeds/{target} is missing: run write_fuzz_seeds"))
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        assert!(!files.is_empty(), "fuzz/seeds/{target} has no seeds");
        for file in files {
            let bytes = fs::read(&file).unwrap();
            total += bytes.len() as u64;
            let name = file.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                decodes(target, &name, &bytes),
                "the seed fuzz/seeds/{target}/{name} no longer decodes: a format changed, run `cargo test -p serafd --test fuzz_seeds -- --ignored write_fuzz_seeds`"
            );
        }
    }
    assert!(total < 1 << 20, "the seeds are over 1 MiB ({total} bytes)");
}

#[test]
#[ignore = "writes fuzz/seeds; run it when a format changes"]
fn write_fuzz_seeds() {
    let root = seeds_dir();
    let seeds = all_seeds();
    for target in TARGETS {
        let dir = root.join(target);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
    }
    for (target, name, bytes) in &seeds {
        assert!(
            decodes(target, name, bytes),
            "generated seed {target}/{name} does not decode"
        );
        fs::write(root.join(target).join(name), bytes).unwrap();
    }
}
