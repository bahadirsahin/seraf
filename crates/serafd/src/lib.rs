//! The `serafd` daemon and its control commands.
//!
//! `serafd serve` runs the daemon; with `--ui` (and a build that has the `ui` feature) it also
//! serves the admin UI on its own Unix socket (ADR 0020). `init`, `unseal`, `seal`, `status`,
//! `health`, `passphrase`, `recovery`, `rekey`, `backup`, `ca`, `var`, `identity`, `rule`, `token`, `env`,
//! `access` and `user` are clients of its control socket
//! (see ADRs 0015 and 0016). `restore` reads a backup from standard input and never talks to the
//! daemon (ADR 0022).

pub mod admin;
pub mod api;
pub mod backup;
pub mod ca;
pub mod cli;
pub mod commands;
pub mod control;
pub mod expiry;
pub mod harden;
pub mod interactive;
pub mod issuer_keys;
mod logtext;
#[cfg(test)]
pub(crate) mod mock_issuer;
pub mod notify;
pub mod outbound;
pub mod serve;
pub mod tty;
#[cfg(feature = "ui")]
pub mod ui;
pub mod users;
pub mod var;
pub mod webhook;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

pub use cli::{
    AccessCommand, CaCommand, Cli, Command, EnvCommand, IdentityCommand, PassphraseCommand,
    RecoveryCommand, RuleCommand, TokenCommand, UserCommand, VarCommand, VarNoteCommand,
    WebhookCommand,
};
pub use harden::harden_process;

/// What is printed when the arguments of a `var` command do not parse. Clap
/// would quote the offending argument, and a mistyped value could be one.
const VAR_USAGE_ERROR: &str = "serafd: an argument was not recognised (not shown, as it may be \
a secret); see `serafd var <command> --help`. Values are never taken from the command line; \
if that was a real secret, it is now in your shell history and the process list: rotate it.";

/// What is printed when the arguments of a `webhook` command do not parse. Clap would quote
/// the offending argument, and the URL can carry a token.
const WEBHOOK_USAGE_ERROR: &str = "serafd: an argument was not recognised (not shown, as the URL \
may carry a token); see `serafd webhook <command> --help`. Usage: `serafd webhook set \
[--allow-internal]` (then type the URL), `show`, `enable`, `disable`, `rotate-secret`, `test` or `clear [--yes]`.";

/// The specific usage error for a `--repo` or `--env` value that is not a valid repository name
/// or environment name, and, in a `var` command, for a date or day-count option (`--expires`,
/// `--at`, `--in`, `--remind`, `--within`). Names and dates are not secrets, so they may be
/// shown even where the rest of the command line is not; a date option's value only when it
/// looks like a date. `None` for every other failure.
fn scope_value_message(e: &clap::error::Error, is_var: bool) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::ValueValidation {
        return None;
    }
    let text = |kind| match e.get(kind) {
        Some(ContextValue::String(s)) => Some(s.clone()),
        _ => None,
    };
    let arg = text(ContextKind::InvalidArg)?;
    let value = text(ContextKind::InvalidValue)?;
    // A value is never shown: it may be a secret typed into the wrong place, and a
    // secret can look like `owner/name` (one `/` between two slug-like parts).
    if arg.starts_with("--repo ") {
        Some(if value.contains('/') {
            "serafd: the value of --repo contains `/` (not shown): use the repository name without the owner, the part after `/`, e.g. `--repo web-app` for `acme/web-app` (seraf strips the owner from GITHUB_REPOSITORY)".to_owned()
        } else {
            "serafd: the value of --repo is not a repository name (not shown): use 1 to 128 ASCII letters, digits, `.`, `_` or `-`, starting with a letter or digit, and no `/` (the name without the owner, e.g. `--repo web-app`)".to_owned()
        })
    } else if arg.starts_with("--env ") {
        Some(
            "serafd: the value of --env is not an environment name (not shown): use 1 to 64 ASCII letters, digits, `.`, `_` or `-`, starting with a letter or digit, e.g. `--env production`"
                .to_owned(),
        )
    } else if is_var && arg.starts_with("--format ") {
        // The text of `seraf_core::UnknownFormat`; the value is not shown.
        Some(format!("serafd: {}", seraf_core::UnknownFormat))
    } else if is_var {
        date_value_message(&arg, &value)
    } else {
        None
    }
}

/// The usage error for a `var` option that takes a date or a day count (`--expires`, `--at`,
/// `--in`, `--remind`, `--within`). Those values are shown only when they look like a date or
/// a day count; anything else may be a secret typed into the wrong place.
fn date_value_message(arg: &str, value: &str) -> Option<String> {
    use expiry::texts;
    let (flag, text) = [
        ("--expires", texts::BAD_EXPIRES),
        ("--at", texts::BAD_AT),
        ("--in", texts::BAD_IN),
        ("--remind", texts::BAD_REMIND),
        ("--within", texts::BAD_WITHIN),
    ]
    .into_iter()
    .find(|(flag, _)| {
        arg.strip_prefix(flag)
            .is_some_and(|rest| rest.starts_with(' '))
    })?;
    Some(format!(
        "serafd: {}",
        texts::rejected(
            flag,
            if flag == "--within" {
                None
            } else {
                expiry::showable(value)
            },
            text
        )
    ))
}

/// Parses the command line. On failure or for `--help` and `--version` the
/// output is printed and the exit code to use is returned.
///
/// A failure in a `var` command never prints clap's message, which can quote a
/// secret that was typed as an argument.
///
/// # Errors
/// The exit code, after printing, when the process should exit instead of running.
pub fn parse_args<I, T>(args: I) -> Result<Cli, ExitCode>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let is_var = args.get(1).is_some_and(|a| a == "var");
    let is_webhook = args.get(1).is_some_and(|a| a == "webhook");
    cli::try_parse_from(args).map_err(|e| {
        use clap::error::ErrorKind;
        if let Some(message) = scope_value_message(&e, is_var) {
            eprintln!("{message}");
            ExitCode::from(var::EXIT_USAGE)
        } else if is_var && !matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion)
        {
            eprintln!("{VAR_USAGE_ERROR}");
            ExitCode::from(var::EXIT_USAGE)
        } else if is_webhook
            && !matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion)
        {
            eprintln!("{WEBHOOK_USAGE_ERROR}");
            ExitCode::from(var::EXIT_USAGE)
        } else {
            let _ = e.print();
            ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(2))
        }
    })
}

/// One line on stderr. A failed write is ignored: `eprintln!` panics when stderr is closed, and
/// the messages that start or end `serve` must not turn into a panic.
fn stderr_line(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// `serve`, and the exit code for how it ended.
fn run_serve(args: &cli::ServeArgs) -> u8 {
    if args.ui && !serve::UI_COMPILED_IN {
        stderr_line(format_args!("serafd: {}", serve::UI_NOT_COMPILED_IN));
        return var::EXIT_USAGE;
    }
    match serve::serve(args) {
        Ok(()) => commands::EXIT_OK,
        Err(e) => {
            stderr_line(format_args!(
                "serafd: {}",
                logtext::one_line(&e.to_string())
            ));
            tracing::error!("{e}");
            commands::EXIT_ERROR
        }
    }
}

/// Runs the command line and returns the process exit code.
pub fn run(cli: &Cli) -> ExitCode {
    if let Err(e) = harden_process() {
        stderr_line(format_args!(
            "serafd: cannot harden the process: {e}: run serafd with the container settings in docs/operations.md, then try again"
        ));
        return ExitCode::from(commands::EXIT_ERROR);
    }
    let code = match &cli.command {
        Command::Serve(args) => run_serve(args),
        Command::Init(a) => commands::run_client(commands::Kind::Init, &a.socket),
        Command::Unseal(a) => {
            let kind = if a.recovery {
                commands::Kind::UnsealRecovery
            } else {
                commands::Kind::Unseal
            };
            commands::run_client(kind, &a.socket)
        }
        Command::Seal(a) => commands::run_client(commands::Kind::Seal, &a.socket),
        Command::Status(a) => commands::run_client(commands::Kind::Status, &a.socket),
        Command::Health(a) => commands::run_client(commands::Kind::Health, &a.socket),
        Command::Passphrase { command } => match command {
            PassphraseCommand::Change(a) => {
                commands::run_client(commands::Kind::PassphraseChange, &a.socket)
            }
            PassphraseCommand::Reset(a) => {
                commands::run_client(commands::Kind::PassphraseReset, &a.socket)
            }
        },
        Command::Recovery { command } => match command {
            RecoveryCommand::Rotate(a) => {
                commands::run_client(commands::Kind::RecoveryRotate, &a.socket)
            }
            RecoveryCommand::Status(a) => {
                commands::run_client(commands::Kind::RecoveryStatus, &a.socket)
            }
        },
        Command::Rekey(a) => commands::run_client(commands::Kind::Rekey, &a.socket),
        Command::Backup(a) => backup::run_backup(a),
        Command::Restore(a) => backup::run_restore(a),
        Command::Ca { command } => match command {
            CaCommand::Init(a) => commands::run_client(commands::Kind::CaInit, &a.socket),
            CaCommand::Show(a) => commands::run_client(commands::Kind::CaShow, &a.socket),
            CaCommand::Replace(a) => commands::run_client(commands::Kind::CaReplace, &a.socket),
            CaCommand::Rotate(a) => commands::ca_rotate(&a.socket, a.yes),
            CaCommand::Activate(a) => commands::ca_activate(&a.socket, a.yes),
        },
        Command::Var { command } => match command {
            VarCommand::Set(a) => var::run_set(a),
            VarCommand::Ls(a) => var::run_ls(a),
            VarCommand::Rm(a) => var::run_rm(a),
            VarCommand::Note { command } => match command {
                VarNoteCommand::Show(a) => var::run_note_show(a),
                VarNoteCommand::Set(a) => var::run_note_set(a),
                VarNoteCommand::Clear(a) => var::run_note_clear(a),
            },
            VarCommand::Expire(a) => var::run_expire(a),
            VarCommand::Enable(a) => var::run_switch(a, true),
            VarCommand::Disable(a) => var::run_switch(a, false),
        },
        Command::Identity { command } => match command {
            IdentityCommand::Add(a) => admin::identity_add(a),
            IdentityCommand::Ls(a) => admin::identity_ls(a),
            IdentityCommand::Revoke(a) => admin::identity_revoke(a),
            IdentityCommand::Rm(a) => admin::identity_rm(a),
        },
        Command::Rule { command } => match command {
            RuleCommand::Add(a) => admin::rule_add(a),
            RuleCommand::Ls(a) => admin::rule_ls(a),
            RuleCommand::Rm(a) => admin::rule_rm(a),
        },
        Command::Token { command } => match command {
            TokenCommand::Create(a) => admin::token_create(a),
        },
        Command::Env { command } => match command {
            EnvCommand::Protect(a) => admin::env_protect(a, true),
            EnvCommand::Unprotect(a) => admin::env_protect(a, false),
            EnvCommand::Ls(a) => admin::env_ls(a),
        },
        Command::Access { command } => match command {
            AccessCommand::Verify(a) => admin::access_verify(a),
            AccessCommand::Accept(a) => admin::access_accept(a),
            AccessCommand::Reset(a) => admin::access_reset(a),
            AccessCommand::RemoveRows(a) => admin::access_remove_rows(a),
        },
        Command::User { command } => users::run(command),
        Command::Webhook { command } => webhook::commands::dispatch(command),
    };
    ExitCode::from(code)
}
