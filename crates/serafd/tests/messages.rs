//! The catalogue of what `serafd` tells people (ADR 0019, "Errors say what to do next").
//!
//! Every message built here must name a next step, and every `serafd` command and flag it
//! names must exist. The messages of the store, the client, the terminal and the CA are
//! checked; so are the answers of `var` (see its unit tests).

use clap::CommandFactory;
use seraf_pki::PkiError;
use seraf_store::{PassphraseError, RecoveryKeyError, RekeyBlocker, StoreError};
use serafd::Cli;
use serafd::backup;
use serafd::ca::CaError;
use serafd::commands;
use serafd::control::cas::{CaListEntry, CaPlanRecord, CaReplaceRecord, texts};
use serafd::control::{ClientError, ProtocolError, ServeError};
use serafd::expiry::texts as expiry_texts;
use serafd::tty::TtyError;

/// Phrases that start a next step when no command is named.
const STEPS: [&str; 29] = [
    "try again",
    "start again",
    "restore",
    "upgrade",
    "type ",
    "choose",
    "check ",
    "stop serafd",
    "use at most",
    "run the command again",
    "run this with",
    "use --stdin",
    "wait a moment",
    "delete it",
    "leave out",
    "start it with",
    "run the command as",
    "pass the right",
    "fix it with",
    "use that one",
    "move it away",
    "check the paths",
    "use the `serafd` command of the same version",
    "run its command again",
    "use 30d",
    "use a UTC time",
    "use days from",
    "use a whole number",
    "use --remind none",
];

#[allow(clippy::too_many_lines)] // one line per message
fn catalogue() -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let store: Vec<StoreError> = vec![
        StoreError::Sealed,
        StoreError::NotInitialized,
        StoreError::AlreadyInitialized,
        StoreError::AlreadyUnsealed,
        StoreError::WrongPassphrase,
        PassphraseError::Empty.into(),
        PassphraseError::InvalidUtf8.into(),
        PassphraseError::ControlCharacter.into(),
        PassphraseError::TooLong.into(),
        PassphraseError::TooShort { min: 16 }.into(),
        StoreError::WrongRecoveryKey,
        StoreError::NoRecoveryKey,
        RecoveryKeyError::Empty.into(),
        RecoveryKeyError::TooLong.into(),
        RecoveryKeyError::InvalidCharacter { group: 3 }.into(),
        RecoveryKeyError::WrongLength { found: 5 }.into(),
        RecoveryKeyError::Checksum.into(),
        RecoveryKeyError::Internal.into(),
        StoreError::KeystoreCorrupt,
        StoreError::Integrity,
        StoreError::UnsupportedFormat(9),
        StoreError::UnknownMasterKey(2),
        StoreError::CannotUnsecure,
        StoreError::SchemaTooNew {
            found: 9,
            supported: 1,
        },
        StoreError::SchemaMismatch,
        StoreError::MigrationBrokeForeignKeys { from: 4, to: 5 },
        StoreError::NotASerafDatabase,
        StoreError::DatabaseLocked,
        StoreError::Random,
        StoreError::KdfMemory,
        StoreError::Io(std::io::Error::other("x")),
        StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified),
        StoreError::RekeyRefused(RekeyBlocker::Value {
            description: "NAME (environment ENV of repository REPO, version 2)".into(),
            remove: Some("serafd var rm --repo REPO --env ENV NAME".into()),
        }),
        StoreError::RekeyRefused(RekeyBlocker::Value {
            description: "\"X\" (scope 9, version 1)".into(),
            remove: None,
        }),
        StoreError::RekeyRefused(RekeyBlocker::Credential {
            username: "USER".into(),
            resettable: true,
        }),
        StoreError::RekeyRefused(RekeyBlocker::Credential {
            username: "USER".into(),
            resettable: false,
        }),
        StoreError::RekeyRefused(RekeyBlocker::CaKey { ca_id: 1 }),
        StoreError::RekeyRefused(RekeyBlocker::CaSet),
        StoreError::RekeyRefused(RekeyBlocker::Webhook),
        StoreError::RekeyRefused(RekeyBlocker::NoSpace {
            needed: 2 << 20,
            available: 1 << 20,
        }),
        StoreError::RekeyRefused(RekeyBlocker::RecoveryKeyReused),
        StoreError::RekeyRefused(RekeyBlocker::MasterKeyIdExhausted),
        StoreError::BackupDirMissing("/backup".into()),
        StoreError::BackupDirUnsafe("/backup".into()),
        StoreError::RestoreTargetNotEmpty("/data/seraf.db".into()),
        StoreError::BackupAccessUnverified,
        StoreError::DataDirUnusable("/data".into()),
        StoreError::BackupInvalid("it is not a Seraf database"),
        StoreError::BackupTooNew {
            found: 99,
            supported: 6,
        },
        StoreError::BackupCheckFailed("integrity check".to_owned()),
    ];
    all.extend(store.iter().map(ToString::to_string));
    let client = [
        ClientError::NotRunning("/run/serafd/control.sock".into()),
        ClientError::ServerUidMismatch,
        ClientError::TimedOut,
        ClientError::NotSent(ProtocolError::BadLength(0)),
        ClientError::Io(std::io::Error::other("x")),
    ];
    all.extend(client.iter().map(ToString::to_string));
    let serve = [
        ServeError::InsecureSocketDir("/run/serafd".into()),
        ServeError::SocketInUse("/run/serafd/control.sock".into()),
        ServeError::SocketPathOccupied("/run/serafd/control.sock".into()),
        ServeError::ServerName(
            "`x y` is not a DNS name or an IP address: fix the --server-name value and start again"
                .into(),
        ),
        ServeError::Store(StoreError::DatabaseLocked),
        ServeError::Io(std::io::Error::other("x")),
    ];
    all.extend(serve.iter().map(ToString::to_string));
    let protocol = [
        ProtocolError::BadMagic,
        ProtocolError::BadVersion(5),
        ProtocolError::BadVersion(6),
        ProtocolError::BadVersion(7),
        ProtocolError::BadOpcode(99),
        ProtocolError::BadCode,
        ProtocolError::BadLength(7),
        ProtocolError::BadFields,
        ProtocolError::BadMessage,
        ProtocolError::BadBody,
        ProtocolError::Truncated,
        ProtocolError::Io(std::io::Error::other("x")),
    ];
    all.extend(protocol.iter().map(ToString::to_string));
    let tty = [
        TtyError::NoTerminal,
        TtyError::TooLong,
        TtyError::Cancelled,
        TtyError::MultiLine,
        TtyError::Io(std::io::Error::other("x")),
    ];
    all.extend(tty.iter().map(ToString::to_string));
    let ca = [
        CaError::Missing,
        CaError::Damaged(PkiError::CaKeyMismatch),
        CaError::Generate(PkiError::CaKeyMismatch),
    ];
    all.extend(ca.iter().map(ToString::to_string));
    // `ca replace` (ADR 0023).
    all.extend(
        [
            texts::SEALED,
            texts::NOT_INITIALIZED,
            texts::ACCESS_FAILED,
            texts::NO_CA,
            texts::PLAN_CHANGED,
            texts::FAILED,
            texts::CANNOT_GENERATE,
            texts::PLAN_TOO_LARGE,
            texts::MALFORMED_PLAN,
        ]
        .map(str::to_owned),
    );
    all.push(texts::too_many_rows(40));
    all.push(commands::ca_replace_unknown_outcome(Some("sha256:0123")));
    // The variable lifecycle commands (ADR 0024).
    all.extend(lifecycle_messages());
    // The webhook (ADR 0024).
    all.extend(webhook_messages());
    // `backup` and `restore` (ADR 0022).
    let io = std::io::Error::other("x");
    let path = std::path::Path::new("/data/.seraf-backup-0123456789abcdef.tmp");
    all.extend([
        backup::STDOUT_IS_TERMINAL.to_owned(),
        backup::DIR_NOT_ABSOLUTE.to_owned(),
        backup::STDIN_IS_TERMINAL.to_owned(),
        backup::unexpected_staging_file(path),
        backup::cannot_read_staging_file(path, &io),
        backup::cannot_write_backup(&io),
        backup::wrong_size(1, 2),
        backup::bad_summary(&ProtocolError::BadBody),
        backup::staging_file_left(path, &io),
    ]);
    all
}

/// Every message of `var set --expires`, `var expire`, `var enable`, `var disable` and
/// `var ls`: the fixed texts and the ones with names and times in them.
fn lifecycle_messages() -> Vec<String> {
    use expiry_texts as t;
    let (at, now) = (1_797_000_000, 1_797_424_496);
    let mut out: Vec<String> = [
        t::BAD_EXPIRES,
        t::BAD_AT,
        t::BAD_IN,
        t::BAD_REMIND,
        t::REMIND_NONE_ALONE,
        t::BAD_WITHIN,
        t::REMINDERS_NEED_EXPIRY,
        t::UNVERIFIED_FILTER,
    ]
    .map(str::to_owned)
    .to_vec();
    for never in ["--expires never", "--never"] {
        out.push(t::expiry_in_past(at, now, never));
        out.push(t::expiry_too_far(never));
    }
    out.extend([
        t::bad_preset(60),
        t::bad_reminder(5),
        t::access_failed("DB_PASSWORD"),
        t::no_such_variable("DB_PASSWORD", "environment myapp/production"),
        t::no_such_repository("myapp"),
        t::no_such_environment("myapp", "production"),
        t::enabled_but_expired("DB_PASSWORD", at),
        t::is_disabled("DB_PASSWORD"),
        t::nothing_to_change("DB_PASSWORD", "global", "enabled"),
    ]);
    // A refused date option, with the value shown and not shown.
    for (flag, text) in [
        ("--expires", t::BAD_EXPIRES),
        ("--at", t::BAD_AT),
        ("--in", t::BAD_IN),
        ("--remind", t::BAD_REMIND),
        ("--within", t::BAD_WITHIN),
    ] {
        out.push(t::rejected(flag, Some("2027-03-18 14:00"), text));
        out.push(t::rejected(flag, None, text));
    }
    out
}

/// Every refusal of `serafd webhook ...` and of a delivery that does not go through.
#[allow(clippy::unwrap_used)]
fn webhook_messages() -> Vec<String> {
    use serafd::control::webhook::texts;
    use serafd::webhook::address::{self, Policy};
    use serafd::webhook::client::Reason;
    use serafd::webhook::commands::texts as cli;
    use serafd::webhook::failure_text;
    let mut out = vec![
        cli::NO_URL_NO_TERMINAL.to_owned(),
        cli::STDIN_IS_TERMINAL.to_owned(),
        cli::TOO_LONG.to_owned(),
        cli::NOT_TEXT.to_owned(),
        cli::ARGV_NOTE.to_owned(),
        texts::SEALED.to_owned(),
        texts::UNINITIALIZED.to_owned(),
        texts::NO_SERVICE.to_owned(),
        texts::too_soon(7),
        seraf_store::WebhookError::NotConfigured.to_string(),
        seraf_store::WebhookError::UrlLength.to_string(),
        seraf_store::WebhookError::InternalNeedsContainer.to_string(),
    ];
    for (url, internal) in [
        ("", false),
        ("ftp://e.org/", false),
        ("http://e.org/", false),
        ("https://u:p@e.org/", false),
        ("https://e.org/#x", false),
        ("https://2130706433/", false),
        ("https://e.org:0/", false),
        ("https://e.org/\\", false),
    ] {
        out.push(address::parse(url, internal).unwrap_err().to_string());
    }
    // Every kind of blocked address, with a name and with a literal host.
    for (ip, internal) in [
        ("10.0.4.7", false),
        ("fd12::1", false),
        ("169.254.169.254", true),
        ("127.0.0.1", true),
        ("::ffff:10.0.0.1", false),
    ] {
        let blocked =
            address::check_all(&[ip.parse().unwrap()], Policy::new(internal)).unwrap_err();
        out.push(blocked.message("hooks.example.com"));
        out.push(blocked.message(ip));
    }
    let public = address::check_all_http(&["93.184.216.34".parse().unwrap()], Policy::new(true))
        .unwrap_err();
    out.push(public.message("hooks.example.com"));
    out.push(public.message("93.184.216.34"));
    let blocked =
        address::check_all(&["10.0.0.1".parse().unwrap()], Policy::new(false)).unwrap_err();
    for reason in [
        Reason::Blocked,
        Reason::DnsFailed,
        Reason::ConnectFailed,
        Reason::Timeout,
        Reason::TlsFailed,
        Reason::BadResponse,
        Reason::HttpStatus,
        Reason::Redirect,
        Reason::UrlInvalid,
        Reason::Internal,
    ] {
        out.push(failure_text(
            reason,
            Some(503),
            Some(blocked),
            "hooks.example.com",
            "https://hooks.example.com",
        ));
    }
    out
}

/// Flags of other programs that a message may name (`docker run --mount`).
const OTHER_PROGRAMS_FLAGS: [&str; 2] = ["--mount", "--ca-pin"];

/// Every flag name of the command tree.
fn flags(cmd: &clap::Command, out: &mut Vec<String>) {
    for arg in cmd.get_arguments() {
        if let Some(long) = arg.get_long() {
            out.push(format!("--{long}"));
        }
    }
    for sub in cmd.get_subcommands() {
        flags(sub, out);
    }
}

/// Checks the `serafd ...` commands in backticks and the flags of one message.
fn named_things_exist(text: &str) {
    let root = Cli::command();
    let mut known = Vec::new();
    flags(&root, &mut known);
    known.extend(OTHER_PROGRAMS_FLAGS.map(str::to_owned));
    for (i, part) in text.split('`').enumerate() {
        if i % 2 == 0 {
            continue;
        }
        if part.starts_with("--") {
            assert!(known.contains(&part.to_owned()), "no flag {part}: {text}");
            continue;
        }
        // Other programs (`docker exec -it`) are named as they are.
        if !part.starts_with("serafd") {
            continue;
        }
        let mut words = part.split_whitespace();
        words.next();
        let mut cmd = &root;
        for word in words {
            if let Some(flag) = word.strip_prefix("--") {
                assert!(
                    known.contains(&format!("--{flag}")),
                    "no flag {word}: {text}"
                );
            } else if let Some(sub) = cmd.find_subcommand(word) {
                cmd = sub;
            } else {
                assert!(
                    word.chars().all(|c| c.is_ascii_uppercase() || c == '.'),
                    "no command `{word}` in `{part}`: {text}"
                );
            }
        }
    }
    for word in text.split_whitespace() {
        let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if word.starts_with("--") && word.len() > 2 {
            assert!(
                known.contains(&word.to_owned()),
                "no flag {word} in: {text}"
            );
        }
    }
}

#[test]
fn every_message_names_a_next_step_and_only_real_commands() {
    for text in catalogue() {
        let names_command = text.contains("`serafd ");
        assert!(
            names_command || STEPS.iter().any(|s| text.contains(s)),
            "no next step in: {text}"
        );
        named_things_exist(&text);
    }
}

#[test]
fn messages_never_end_without_the_step() {
    // A step follows a colon or a semicolon; a message must not end at the problem.
    for text in catalogue() {
        assert!(
            text.contains(": ") || text.contains("; "),
            "no separator before the step in: {text}"
        );
    }
}

/// The next steps a restore prints name commands and flags that exist.
#[test]
fn the_restore_next_steps_name_real_commands() {
    let summary = seraf_store::RestoreSummary {
        schema_version: 4,
        master_key_id: 1,
        recovery_key: None,
        passphrase_set_at: 1_800_000_000,
        generation: Some(7),
        access_changed_at: Some(1_800_000_100),
        newest_audit_at: None,
        counts: seraf_store::StoreCounts::default(),
        bytes: 4096,
        access_review_required: true,
    };
    for review in [true, false] {
        let summary = seraf_store::RestoreSummary {
            access_review_required: review,
            ..summary.clone()
        };
        let lines = backup::restore_lines(&summary, std::path::Path::new("/data/seraf.db"));
        let steps = lines.iter().filter(|l| l.starts_with("  ")).count();
        assert_eq!(steps, 5, "{lines:?}");
        for line in lines {
            // The generation is a number in the text and a placeholder in the checker.
            named_things_exist(&line.replace("--generation 7", "--generation GEN"));
        }
    }
}

fn pin(byte: &str) -> String {
    format!("sha256:{}", byte.repeat(32))
}

/// The plan and the outcome of `ca replace` name commands and flags that exist, hold no
/// key material, and the plan opens with the advice to rekey first after a leak.
#[test]
fn the_ca_replace_plan_and_outcome_name_real_commands() {
    let entry = |id, state| CaListEntry {
        ca_id: id,
        state,
        pin: pin("ab"),
        not_after: 2_100_000_000,
    };
    for (identities, tokens) in [(0_u32, 0_u32), (3, 2), (300, 250)] {
        let plan = CaPlanRecord {
            cas: vec![
                entry(1, seraf_store::CaState::Retired),
                entry(2, seraf_store::CaState::Active),
                entry(3, seraf_store::CaState::Next),
            ],
            next_ca_id: 4,
            identities_count: identities,
            identities: (0..identities.min(200))
                .map(|i| format!("ci-{i}"))
                .collect(),
            unused_tokens: tokens,
            token_identities: (0..tokens.min(200)).map(|i| format!("ci-{i}")).collect(),
            certificates: 12,
            generation: 9,
        };
        let lines = commands::ca_plan_lines(&plan);
        assert!(lines[1].contains("`serafd rekey` first"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("ca 4")), "{lines:?}");
        for line in lines {
            named_things_exist(&line);
            no_key_material(&line);
        }
    }
    for identities in [0_u32, 5] {
        let done = CaReplaceRecord {
            old_ca_ids: vec![1, 2],
            new_ca_id: 3,
            new_pin: pin("cd"),
            new_not_after: 2_100_000_000,
            identities_reset: identities,
            certificates_deleted: 7,
            tokens_deleted: 1,
            generation: 11,
        };
        let lines = commands::ca_outcome_lines(&done);
        // The new pin is printed, and the steps follow it.
        assert!(lines.iter().any(|l| l.contains(&pin("cd"))), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("`serafd token create NAME`"))
                || identities == 0
        );
        assert!(
            lines.iter().any(|l| l.contains("`serafd rekey`")),
            "the order after a leak is named: {lines:?}"
        );
        for line in lines {
            named_things_exist(&line);
            no_key_material(&line);
        }
    }
}

fn no_key_material(text: &str) {
    for marker in ["BEGIN", "PRIVATE KEY", "PKCS8", "PKCS#8"] {
        assert!(!text.contains(marker), "{text}");
    }
}

/// `ca replace` and the CA list are part of the command tree, and the rekey blocker for a
/// broken CA set names the command as available.
#[test]
fn ca_replace_exists_and_the_rekey_blocker_names_it() {
    named_things_exist("run `serafd ca replace`, then `serafd ca show`");
    let text = StoreError::RekeyRefused(RekeyBlocker::CaSet).to_string();
    assert!(text.contains("`serafd ca replace`"), "{text}");
}

/// The lifecycle commands and their flags are part of the command tree, and the texts that name
/// them name only what exists.
#[test]
fn the_lifecycle_commands_and_flags_exist() {
    named_things_exist(
        "run `serafd var expire`, `serafd var enable`, `serafd var disable` or `serafd var ls --expiring --within`",
    );
    named_things_exist(
        "use `serafd var set --expires --disabled --remind`, or `serafd var expire --at --in --never --remind`",
    );
    named_things_exist("see `serafd var ls --disabled` and `serafd var ls --expired`");
}

/// The refusals about the access data name the commands that fix it, in the order the ADR gives.
#[test]
fn the_access_failure_names_verify_before_accept_and_reset() {
    let text = expiry_texts::access_failed("DB_PASSWORD");
    let verify = text.find("`serafd access verify`").unwrap();
    let accept = text.find("`serafd access accept`").unwrap();
    let reset = text.find("`serafd access reset`").unwrap();
    assert!(verify < accept && accept < reset, "{text}");
    named_things_exist(&text);
}

/// A refused value is shown only when it has one of the exact date shapes.
#[test]
fn a_refused_date_option_never_shows_a_secret() {
    for secret in [
        "hunter2",
        "a b c",
        "the-password-1",
        "123456",
        "2027",
        "dZtT",
        "1,2,3,4,5,6",
        "d d d",
        "483920174",
        "x".repeat(60).as_str(),
        "",
    ] {
        assert_eq!(serafd::expiry::showable(secret), None, "{secret}");
    }
    for date in [
        "2027-03-18T14:00Z",
        "2027-01-02T03:04:05Z",
        "90d",
        "30,7,1",
        "never",
        "2027-03-18 14:00+03:00",
    ] {
        assert_eq!(serafd::expiry::showable(date), Some(date));
    }
}
