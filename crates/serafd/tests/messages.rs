//! The catalogue of what `serafd` tells people (ADR 0019, "Errors say what to do next").
//!
//! Every message built here must name a next step, and every `serafd` command and flag it
//! names must exist. The messages of the store, the client, the terminal and the CA are
//! checked; so are the answers of `var` (see its unit tests).

use clap::CommandFactory;
use seraf_pki::PkiError;
use seraf_store::{PassphraseError, RecoveryKeyError, StoreError};
use serafd::Cli;
use serafd::ca::CaError;
use serafd::control::ClientError;
use serafd::tty::TtyError;

/// Phrases that start a next step when no command is named.
const STEPS: [&str; 18] = [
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
];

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
        StoreError::NotASerafDatabase,
        StoreError::DatabaseLocked,
        StoreError::Random,
        StoreError::KdfMemory,
        StoreError::Io(std::io::Error::other("x")),
    ];
    all.extend(store.iter().map(ToString::to_string));
    let client = [
        ClientError::NotRunning("/run/serafd/control.sock".into()),
        ClientError::ServerUidMismatch,
        ClientError::TimedOut,
        ClientError::Io(std::io::Error::other("x")),
    ];
    all.extend(client.iter().map(ToString::to_string));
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
    all
}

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
