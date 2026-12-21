//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use seraf_auth::{Role, Username};
use seraf_core::{EnvironmentName, IdentityName, RepositorySlug, ValueFormat};
use seraf_store::{OidcRowId, Pattern, Rule};

use crate::control::Selector;
use crate::expiry::{self, ExpiryArg};

/// Default database path (the image's `/data` volume).
pub const DEFAULT_DB_PATH: &str = "/data/seraf.db";
/// Default control socket path (a tmpfs in the image).
pub const DEFAULT_SOCKET_PATH: &str = "/run/serafd/control.sock";
/// Where `serve --ui` listens by default: a directory the host creates and mounts.
pub const DEFAULT_UI_SOCKET_PATH: &str = "/run/serafd-ui/ui.sock";

/// Seraf server daemon.
///
/// `init`, `unseal`, `seal`, `status`, `health`, `passphrase`, `recovery`, `ca` and `var`
/// talk to a running `serafd serve` over its control socket. Run them with
/// `docker exec -it` as the image's own user (`docker exec -i` for `var set --stdin`).
/// No option ever takes a secret.
#[derive(Debug, Parser)]
#[command(name = "serafd", version, about)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The command line definition, with the short `-h` removed from `var` and its
/// subcommands, so that a mistyped value such as `-hunter2` is an unrecognised
/// argument (reported without being shown) and not a request for help.
#[must_use]
pub fn command() -> clap::Command {
    fn long_help_only(cmd: clap::Command) -> clap::Command {
        let names: Vec<String> = cmd
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect();
        let mut cmd = cmd.disable_help_flag(true).arg(
            clap::Arg::new("help")
                .long("help")
                .action(clap::ArgAction::Help)
                .help("Print help"),
        );
        for name in names {
            cmd = cmd.mut_subcommand(name, long_help_only);
        }
        cmd
    }
    <Cli as clap::CommandFactory>::command()
        .mut_subcommand("var", long_help_only)
        .mut_subcommand("webhook", long_help_only)
}

/// Parses the arguments with [`command`].
///
/// # Errors
/// What clap reports for arguments that do not parse.
pub fn try_parse_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut matches = command().try_get_matches_from(args)?;
    <Cli as clap::FromArgMatches>::from_arg_matches_mut(&mut matches)
}

/// The subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server (the image's default command).
    Serve(ServeArgs),
    /// Create the keystore and the recovery key, and unseal; asks for a new passphrase twice.
    Init(SocketArgs),
    /// Unseal the store; asks for the passphrase (or, with --recovery, the recovery key).
    Unseal(UnsealArgs),
    /// Seal the store: forget the master key.
    Seal(SocketArgs),
    /// Print the seal state; exits 0 only when unsealed, 4 otherwise.
    Status(SocketArgs),
    /// Exit 0 if the daemon answers, whatever its seal state (container health check).
    Health(SocketArgs),
    /// Change or reset the unseal passphrase.
    Passphrase {
        /// What to do.
        #[command(subcommand)]
        command: PassphraseCommand,
    },
    /// Replace the recovery key or show its id.
    Recovery {
        /// What to do.
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Replace the master key and re-encrypt everything under it; shows a plan first, then asks for
    /// the current passphrase, a new one and a new recovery key. Needs a terminal.
    Rekey(SocketArgs),
    /// Make a consistent copy of the database while serafd runs, in any seal state but
    /// uninitialized: written to standard output (redirect it to a file), or with --dir into a
    /// directory. The copy opens with the passphrase valid now, or the recovery key.
    Backup(BackupArgs),
    /// Restore a backup read from standard input into an empty data directory; never talks to
    /// a running daemon. Run it before `serve`, on a new volume.
    Restore(RestoreArgs),
    /// Create or show the internal CA; needs an unsealed store.
    Ca {
        /// What to do.
        #[command(subcommand)]
        command: CaCommand,
    },
    /// Set, list, delete, expire, enable or disable variables; needs an unsealed store.
    Var {
        /// What to do.
        #[command(subcommand)]
        command: VarCommand,
    },
    /// Add, list, revoke or delete identities (runners and people); needs an unsealed store.
    Identity {
        /// What to do.
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Add, list or remove access rules; needs an unsealed store.
    Rule {
        /// What to do.
        #[command(subcommand)]
        command: RuleCommand,
    },
    /// Create enrollment tokens; needs an unsealed store and a CA.
    Token {
        /// What to do.
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Protect, unprotect or list environments; needs an unsealed store.
    Env {
        /// What to do.
        #[command(subcommand)]
        command: EnvCommand,
    },
    /// Check the access data, or recover from a failed check; needs an unsealed store.
    Access {
        /// What to do.
        #[command(subcommand)]
        command: AccessCommand,
    },
    /// Manage the operator accounts of the admin UI; needs an unsealed store and a build with the `ui` feature.
    User {
        /// What to do.
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Set, show, switch on or off, test or remove the expiry webhook; needs an unsealed store.
    Webhook {
        /// What to do.
        #[command(subcommand)]
        command: WebhookCommand,
    },
}

/// The `webhook` subcommands (ADR 0024). They talk to the running daemon.
#[derive(Debug, Subcommand)]
pub enum WebhookCommand {
    /// Show the settings and the last delivery; never the secret or the URL's path.
    Show(SocketArgs),
    /// Set the URL. The first time it also creates the signing secret, which is shown once on
    /// standard output. Recommended: `serafd webhook set -` reads the URL from standard input
    /// (or leave the URL out to type it without echo), so that a token in it does not land in
    /// your shell history or the process list.
    Set(WebhookSetArgs),
    /// Switch deliveries on.
    Enable(SocketArgs),
    /// Switch deliveries off; notices that fall due meanwhile are not queued.
    Disable(SocketArgs),
    /// Replace the signing secret at once; the new one is shown once on standard output.
    RotateSecret(WebhookRotateArgs),
    /// Send a test message now (at most once every 10 seconds).
    Test(SocketArgs),
    /// Remove the webhook and its secret.
    Clear(WebhookClearArgs),
}

/// Options of `webhook set`.
#[derive(Args)]
pub struct WebhookSetArgs {
    /// Allow private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, `fc00::/7`) and plain
    /// http://. Loopback, link-local, metadata and other special addresses stay refused.
    #[arg(long)]
    pub allow_internal: bool,
    /// Print the new secret alone on standard output, for a script.
    #[arg(long)]
    pub quiet: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The receiver's URL: https://, at most 2048 bytes. A token in its path or query is
    /// kept encrypted and never shown again. Recommended: give `-` to read the URL from
    /// standard input, or leave it out to type it without echo; a URL on the command line
    /// lands in your shell history and in the process list (`ps`).
    #[arg(value_name = "URL")]
    pub url: Option<String>,
}

impl std::fmt::Debug for WebhookSetArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL can hold a token.
        f.debug_struct("WebhookSetArgs")
            .field("allow_internal", &self.allow_internal)
            .field("url", &self.url.as_ref().map(|_| "[REDACTED]"))
            .finish_non_exhaustive()
    }
}

/// Options of `webhook rotate-secret`.
#[derive(Debug, Args)]
pub struct WebhookRotateArgs {
    /// Print the new secret alone on standard output, for a script.
    #[arg(long)]
    pub quiet: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// Options of `webhook clear`.
#[derive(Debug, Args)]
pub struct WebhookClearArgs {
    /// Do not ask for confirmation.
    #[arg(long)]
    pub yes: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// The `user` subcommands. They talk to the running daemon only: it holds the database
/// and the UI's sessions.
#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Create an account with a temporary password, which is shown once.
    Add(UserAddArgs),
    /// Issue a new temporary password; the password, authenticator and recovery codes are deleted and the sessions end.
    Reset(UserResetArgs),
    /// Disable an account: it cannot sign in and its sessions end.
    Disable(UserNameArgs),
    /// Enable a disabled account.
    Enable(UserNameArgs),
    /// Remove an account and end its sessions.
    #[command(visible_alias = "rm")]
    Remove(UserNameArgs),
    /// Change an account's role; its sessions end.
    SetRole(UserSetRoleArgs),
    /// List the accounts with role, state, last sign-in and temporary-password expiry.
    #[command(visible_alias = "ls")]
    List(SocketArgs),
}

/// Options of `user add`.
#[derive(Debug, Args)]
pub struct UserAddArgs {
    /// The account's role: admin or user.
    #[arg(long, value_name = "ROLE", value_parser = parse_role)]
    pub role: Role,
    /// How long the temporary password works: Ns, Nm or Nh, from 5m to 24h.
    #[arg(long, value_name = "DURATION", value_parser = parse_expires, default_value = "24h")]
    pub expires: u32,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The account's name: a lowercase letter, then lowercase letters, digits, '.', '_' or '-', up to 32 characters.
    #[arg(value_name = "NAME", value_parser = parse_username)]
    pub name: Username,
}

/// Options of `user reset`.
#[derive(Debug, Args)]
pub struct UserResetArgs {
    /// How long the temporary password works: Ns, Nm or Nh, from 5m to 24h.
    #[arg(long, value_name = "DURATION", value_parser = parse_expires, default_value = "24h")]
    pub expires: u32,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The account's name.
    #[arg(value_name = "NAME", value_parser = parse_username)]
    pub name: Username,
}

/// An account name and the socket.
#[derive(Debug, Args)]
pub struct UserNameArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The account's name.
    #[arg(value_name = "NAME", value_parser = parse_username)]
    pub name: Username,
}

/// Options of `user set-role`.
#[derive(Debug, Args)]
pub struct UserSetRoleArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The account's name.
    #[arg(value_name = "NAME", value_parser = parse_username)]
    pub name: Username,
    /// The new role: admin or user.
    #[arg(value_name = "ROLE", value_parser = parse_role)]
    pub role: Role,
}

/// The `identity` subcommands.
#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// Create an identity: a runner, or with --personal a person's laptop.
    Add(IdentityAddArgs),
    /// List identities with kind, status, enrollment time, certificate expiry and last use.
    #[command(visible_alias = "list")]
    Ls(SocketArgs),
    /// Revoke an identity: its certificates and unused token stop working; its rules stay.
    Revoke(IdentityNameArgs),
    /// Delete an identity with its rules, certificates and token.
    #[command(visible_alias = "delete")]
    Rm(IdentityNameArgs),
}

/// Options of `identity add`.
#[derive(Debug, Args)]
pub struct IdentityAddArgs {
    /// A personal identity (a person's laptop, 30 days) instead of a runner.
    #[arg(long)]
    pub personal: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The identity's name: 1 to 64 characters from a-z, A-Z, 0-9, '.', '_' and '-'.
    #[arg(value_name = "NAME", value_parser = parse_identity_name)]
    pub name: IdentityName,
}

/// An identity name and the socket.
#[derive(Debug, Args)]
pub struct IdentityNameArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The identity's name.
    #[arg(value_name = "NAME", value_parser = parse_identity_name)]
    pub name: IdentityName,
}

/// The `rule` subcommands.
#[derive(Debug, Subcommand)]
pub enum RuleCommand {
    /// Add a rule to an identity; adding it again is a no-op, and --allow-protected can be changed.
    Add(RuleArgs),
    /// List the rules of one identity, or of all.
    #[command(visible_alias = "list")]
    Ls(RuleLsArgs),
    /// Remove a rule from an identity (--allow-protected is not part of a rule's identity).
    Rm(RuleArgs),
}

/// Options of `rule ls`.
#[derive(Debug, Args)]
pub struct RuleLsArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// Only this identity's rules.
    #[arg(value_name = "NAME", value_parser = parse_identity_name)]
    pub name: Option<IdentityName>,
}

/// The identity and the rule of `rule add` and `rule rm`.
#[derive(Debug, Args)]
pub struct RuleArgs {
    /// What the rule covers.
    #[command(flatten)]
    pub scope: RuleScopeArgs,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The identity the rule belongs to.
    #[arg(value_name = "NAME", value_parser = parse_identity_name)]
    pub name: IdentityName,
}

/// What a rule covers: exactly one of `--global`, `--repo` and `--any-repo`;
/// `--env` or `--any-env` with a repository; `--allow-protected` with an environment.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("rule_scope").args(["global", "repo", "any_repo"]).required(true))]
#[command(group = ArgGroup::new("rule_repository").args(["repo", "any_repo"]))]
#[command(group = ArgGroup::new("rule_environment").args(["env", "any_env"]))]
#[allow(clippy::struct_excessive_bools)] // one flag per way to scope a rule
pub struct RuleScopeArgs {
    /// The global variables.
    #[arg(long)]
    pub global: bool,
    /// This repository (case-sensitive).
    ///
    /// Repository name without the owner (`web-app`, not `acme/web-app`): letters, digits, `.`, `_`, `-`, up to 128 bytes; case-sensitive.
    #[arg(long, value_name = "SLUG")]
    pub repo: Option<RepositorySlug>,
    /// Every repository.
    #[arg(long)]
    pub any_repo: bool,
    /// This environment of the repository (case-sensitive).
    ///
    /// Environment name: letters, digits, `.`, `_`, `-`, up to 64 bytes; case-sensitive.
    #[arg(long, value_name = "NAME", requires = "rule_repository")]
    pub env: Option<EnvironmentName>,
    /// Every environment of the repository.
    #[arg(long, requires = "rule_repository")]
    pub any_env: bool,
    /// Reach protected environments even with a wildcard; a personal identity needs it for any.
    #[arg(long, requires = "rule_environment")]
    pub allow_protected: bool,
}

impl RuleScopeArgs {
    /// The rule these flags name. The clap groups guarantee that there is one.
    #[must_use]
    pub fn rule(&self) -> Rule {
        let repository = || match &self.repo {
            Some(r) => Pattern::Exact(r.clone()),
            None => Pattern::Any,
        };
        if self.global {
            Rule::Global
        } else if let Some(env) = &self.env {
            Rule::Environment {
                repository: repository(),
                environment: Pattern::Exact(env.clone()),
                allow_protected: self.allow_protected,
            }
        } else if self.any_env {
            Rule::Environment {
                repository: repository(),
                environment: Pattern::Any,
                allow_protected: self.allow_protected,
            }
        } else {
            Rule::Repository(repository())
        }
    }
}

/// The `token` subcommands.
#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Create a one-time enrollment token; it is shown once. A new token replaces an unused one.
    Create(TokenCreateArgs),
}

/// Options of `token create`.
#[derive(Debug, Args)]
pub struct TokenCreateArgs {
    /// How long the token works: Ns, Nm or Nh, from 1m to 24h.
    #[arg(long, value_name = "DURATION", value_parser = parse_ttl, default_value = "15m")]
    pub ttl: u32,
    /// Print the token alone, for a script.
    #[arg(long)]
    pub quiet: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The identity to enroll.
    #[arg(value_name = "NAME", value_parser = parse_identity_name)]
    pub name: IdentityName,
}

/// The `env` subcommands.
#[derive(Debug, Subcommand)]
pub enum EnvCommand {
    /// Protect an environment: wildcard rules and personal identities need --allow-protected.
    Protect(EnvArgs),
    /// Remove the protection from an environment.
    Unprotect(EnvArgs),
    /// List the protected environments.
    #[command(visible_alias = "list")]
    Ls(SocketArgs),
}

/// A repository and an environment, by name; neither needs to exist yet.
#[derive(Debug, Args)]
pub struct EnvArgs {
    /// The repository (case-sensitive).
    ///
    /// Repository name without the owner (`web-app`, not `acme/web-app`): letters, digits, `.`, `_`, `-`, up to 128 bytes; case-sensitive.
    #[arg(long, value_name = "SLUG")]
    pub repo: RepositorySlug,
    /// The environment (case-sensitive).
    ///
    /// Environment name: letters, digits, `.`, `_`, `-`, up to 64 bytes; case-sensitive.
    #[arg(long, value_name = "NAME")]
    pub env: EnvironmentName,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// The `access` subcommands.
#[derive(Debug, Subcommand)]
pub enum AccessCommand {
    /// Check the access data now and show what failed; exits 1 if the check failed.
    Verify(AccessVerifyArgs),
    /// Accept the access data you reviewed, after a failed check.
    Accept(AccessAcceptArgs),
    /// Delete all identities, rules, protections, certificates and tokens; variables are kept.
    Reset(AccessResetArgs),
    /// Remove job-token rows (issuers, repository mappings, trust policies) after a failed
    /// check: shows the rows, then asks `[y/N]`. Name the ids that `access verify` prints, or
    /// pass --all-in-doubt.
    RemoveRows(AccessRemoveRowsArgs),
}

/// Options of `access verify`.
#[derive(Debug, Args)]
pub struct AccessVerifyArgs {
    /// Show every row, also when there are more than 200.
    #[arg(long)]
    pub all: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// Options of `access remove-rows`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("rows").args(["ids", "all_in_doubt"]).required(true))]
pub struct AccessRemoveRowsArgs {
    /// The ids of the rows to remove, as `serafd access verify` prints them.
    #[arg(value_name = "ID", value_parser = parse_row_id)]
    pub ids: Vec<OidcRowId>,
    /// Remove every job-token row, when nothing proves that any of them is current.
    #[arg(long)]
    pub all_in_doubt: bool,
    /// Do not ask for confirmation. The rows are still shown.
    #[arg(long)]
    pub yes: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

fn parse_row_id(text: &str) -> Result<OidcRowId, String> {
    text.parse().map_err(|_| {
        "not an id of a job-token row: copy it from `serafd access verify`, for example \
         oidc_trust:0123456789abcdef"
            .to_owned()
    })
}

/// Options of `access accept`.
#[derive(Debug, Args)]
pub struct AccessAcceptArgs {
    /// The generation `access verify` showed.
    #[arg(long, value_name = "N")]
    pub generation: u64,
    /// The fingerprint `access verify` showed (32 hex characters).
    #[arg(long, value_name = "HEX", value_parser = parse_fingerprint)]
    pub fingerprint: String,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// Options of `access reset`.
#[derive(Debug, Args)]
pub struct AccessResetArgs {
    /// Do not ask for confirmation.
    #[arg(long)]
    pub yes: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

fn parse_identity_name(text: &str) -> Result<IdentityName, String> {
    IdentityName::new(text).map_err(|_| {
        "not a valid identity name: use 1 to 64 characters from a-z, A-Z, 0-9, '.', '_' and '-', \
         starting with a letter or digit"
            .to_owned()
    })
}

fn parse_username(text: &str) -> Result<Username, String> {
    Username::parse(text).map_err(|_| {
        "not a valid user name: use a lowercase letter, then lowercase letters, digits, '.', '_' \
         or '-', 32 characters at most"
            .to_owned()
    })
}

fn parse_role(text: &str) -> Result<Role, String> {
    text.parse().map_err(|_| {
        if matches!(text, "editor" | "viewer") {
            // ADR 0025: the two roles no longer exist; say where they went.
            "`editor` and `viewer` were merged into the role `user`, which is read-only: use \
             `user`, or `admin` for someone who must change variables"
                .to_owned()
        } else {
            "not a role: use `admin` or `user` (`admin` changes variables, manages runners and \
             reads the audit log; `user` is read-only)"
                .to_owned()
        }
    })
}

/// `Ns`, `Nm` or `Nh`, from 1 minute to 24 hours, as seconds.
fn parse_ttl(text: &str) -> Result<u32, String> {
    parse_duration(text, 60, 86_400)
        .ok_or_else(|| "--ttl must be between 1m and 24h: for example --ttl 30m".to_owned())
}

/// `Ns`, `Nm` or `Nh`, from 5 minutes to 24 hours, as seconds.
fn parse_expires(text: &str) -> Result<u32, String> {
    parse_duration(text, 300, 86_400).ok_or_else(|| crate::control::EXPIRES_MESSAGE.to_owned())
}

/// `Ns`, `Nm` or `Nh` as seconds, if within `min..=max`.
fn parse_duration(text: &str, min: u64, max: u64) -> Option<u32> {
    let factor = match text.chars().last()? {
        's' => 1_u64,
        'm' => 60,
        'h' => 3600,
        _ => return None,
    };
    let digits = &text[..text.len() - 1];
    if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = digits.parse::<u64>().ok()? * factor;
    if !(min..=max).contains(&secs) {
        return None;
    }
    u32::try_from(secs).ok()
}

/// The fingerprint as `access verify` prints it: 32 hex characters.
fn parse_fingerprint(text: &str) -> Result<String, String> {
    if text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(
            "the fingerprint must be 32 hex characters as shown by `serafd access verify`: \
             copy it from there"
                .to_owned(),
        )
    }
}

/// The `ca` subcommands.
#[derive(Debug, Subcommand)]
pub enum CaCommand {
    /// Create the CA of a store from before M2; does nothing if there already is one.
    Init(SocketArgs),
    /// Print the CA's pin (SHA-256 of its public key) and expiry, and list every CA with its state.
    Show(SocketArgs),
    /// Replace every CA after a leak (ADR 0023): shows a plan, then asks you to type yes. Every
    /// runner must enroll again. Needs a terminal. After a leak run `serafd rekey` first.
    Replace(SocketArgs),
    /// Create the next CA for a planned rollover (ADR 0023): shows a plan, then asks `[y/N]`.
    /// Runners pick it up at their next renewal. Start at least 60 days before the CA expires.
    Rotate(RolloverArgs),
    /// Make the next CA the active one once it is ready (ADR 0023): shows a plan, then asks
    /// `[y/N]`. The enrollment pin changes. Refused until every runner trusts the next CA.
    Activate(RolloverArgs),
}

/// Options of `ca rotate` and `ca activate`.
#[derive(Debug, Args)]
pub struct RolloverArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// Do not ask: show the plan and go ahead (for a daily timer). Without it a terminal is
    /// needed.
    #[arg(long)]
    pub yes: bool,
}

/// The `var` subcommands.
#[derive(Debug, Subcommand)]
pub enum VarCommand {
    /// Set a variable. The value is asked for twice on the terminal, or read from stdin with --stdin.
    Set(VarSetArgs),
    /// List variables (names and metadata, never values).
    #[command(visible_alias = "list")]
    Ls(VarLsArgs),
    /// Delete a variable with all its versions and its note.
    #[command(visible_alias = "delete")]
    Rm(VarRmArgs),
    /// Show, set or clear the note of a variable. Runners never get it.
    Note {
        /// What to do with the note.
        #[command(subcommand)]
        command: VarNoteCommand,
    },
    /// Change when a variable expires, and its reminders, without a new value (ADR 0024).
    Expire(VarExpireArgs),
    /// Switch a variable on again: runners get it as before, unless it has expired.
    Enable(VarSwitchArgs),
    /// Switch a variable off without deleting it: runners get "not found" until it is enabled.
    Disable(VarSwitchArgs),
}

/// The `var note` subcommands (ADR 0028).
#[derive(Debug, Subcommand)]
pub enum VarNoteCommand {
    /// Print the note on standard output.
    Show(VarNoteArgs),
    /// Set the note from standard input: up to 500 characters, several lines allowed. It
    /// replaces the current note. Not for secrets: every signed-in user of the admin UI can
    /// read it.
    Set(VarNoteSetArgs),
    /// Remove the note.
    Clear(VarNoteArgs),
}

/// Options of `var note show` and `var note clear`.
#[derive(Debug, Args)]
pub struct VarNoteArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
}

/// Options of `var note set`.
#[derive(Debug, Args)]
pub struct VarNoteSetArgs {
    /// The variable and the socket.
    #[command(flatten)]
    pub variable: VarNoteArgs,
    /// Never a note: anything here is refused without being shown.
    #[arg(hide = true, num_args = 0..)]
    pub extra: Vec<OsString>,
}

/// Where a variable lives: exactly one of `--global` and `--repo`, and `--env` with `--repo`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("scope").args(["global", "repo"]).required(true))]
pub struct ScopeArgs {
    /// A global variable, visible to every repository and environment.
    #[arg(long)]
    pub global: bool,
    /// A variable of this repository (case-sensitive).
    ///
    /// Repository name without the owner (`web-app`, not `acme/web-app`): letters, digits, `.`, `_`, `-`, up to 128 bytes; case-sensitive.
    #[arg(long, value_name = "SLUG")]
    pub repo: Option<RepositorySlug>,
    /// A variable of this environment of the repository (case-sensitive).
    ///
    /// Environment name: letters, digits, `.`, `_`, `-`, up to 64 bytes; case-sensitive.
    #[arg(
        long,
        value_name = "NAME",
        requires = "repo",
        conflicts_with = "global"
    )]
    pub env: Option<EnvironmentName>,
}

/// The same flags with all of them optional (for `ls`).
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("scope").args(["global", "repo"]))]
pub struct OptionalScopeArgs {
    /// Only global variables.
    #[arg(long)]
    pub global: bool,
    /// Only this repository's variables, and those of all its environments.
    ///
    /// Repository name without the owner (`web-app`, not `acme/web-app`): letters, digits, `.`, `_`, `-`, up to 128 bytes; case-sensitive.
    #[arg(long, value_name = "SLUG")]
    pub repo: Option<RepositorySlug>,
    /// Only the variables of this environment of the repository.
    ///
    /// Environment name: letters, digits, `.`, `_`, `-`, up to 64 bytes; case-sensitive.
    #[arg(
        long,
        value_name = "NAME",
        requires = "repo",
        conflicts_with = "global"
    )]
    pub env: Option<EnvironmentName>,
}

fn selector(
    global: bool,
    repo: Option<&RepositorySlug>,
    env: Option<&EnvironmentName>,
) -> Option<Selector> {
    match (global, repo, env) {
        (true, ..) => Some(Selector::Global),
        (false, Some(r), Some(e)) => Some(Selector::Environment(r.clone(), e.clone())),
        (false, Some(r), None) => Some(Selector::Repository(r.clone())),
        (false, None, _) => None,
    }
}

impl ScopeArgs {
    /// The target these flags name. The clap group guarantees there is one.
    #[must_use]
    pub fn selector(&self) -> Selector {
        selector(self.global, self.repo.as_ref(), self.env.as_ref()).unwrap_or(Selector::Global)
    }
}

impl OptionalScopeArgs {
    /// The selection these flags name; everything if there are none.
    #[must_use]
    pub fn selector(&self) -> Selector {
        selector(self.global, self.repo.as_ref(), self.env.as_ref()).unwrap_or(Selector::All)
    }
}

/// Options of `var set`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // independent command-line flags
pub struct VarSetArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Make the variable secured (a plain one is upgraded for good). New variables are secured by default.
    #[arg(long, conflicts_with = "plain")]
    pub secured: bool,
    /// Make a new variable plain; an existing variable keeps its flag, and a secured one cannot be made plain.
    #[arg(long)]
    pub plain: bool,
    /// Read the value from standard input instead of the terminal. Text and Multiline are stored
    /// as entered, except that for Multiline Windows line endings (CRLF) are changed to LF and a
    /// byte order mark at the start is removed; a note on standard error says so. To keep the
    /// bytes exactly, use --format file (at most 48 KiB). A File is stored as base64.
    #[arg(long)]
    pub stdin: bool,
    /// How the value is entered and delivered: text (no line break), multiline (SSH keys, PEM,
    /// kubeconfig) or file (a binary file of at most 48 KiB, such as a .p12 or .jks).
    /// Multiline and file need --stdin. Left out, input with a line break is multiline and
    /// anything else is text.
    #[arg(long, value_name = "FORMAT", value_parser = clap::value_parser!(ValueFormat))]
    pub format: Option<ValueFormat>,
    /// The original name of a file value, such as release.jks (only the part after the last / or
    /// \ is kept). Only with --format file; runners show it and use its extension.
    #[arg(long, value_name = "NAME")]
    pub file_name: Option<String>,
    /// Create the repository and environment if they do not exist.
    #[arg(long, requires = "repo", conflicts_with = "global")]
    pub create: bool,
    /// Accept an empty value.
    #[arg(long)]
    pub allow_empty: bool,
    /// When the variable expires: 30d, 90d or 365d from now, never, or a UTC time such as
    /// 2027-03-18T14:00Z. Left out, an existing variable keeps its expiry and a new one has none.
    #[arg(long, value_name = "WHEN", value_parser = expiry::parse_expires)]
    pub expires: Option<ExpiryArg>,
    /// Create the variable switched off, or switch an existing one off. To switch one on, use `var enable`.
    #[arg(long)]
    pub disabled: bool,
    /// Reminders before the expiry, in days: any of 30, 14, 7, 3 and 1, separated by commas or
    /// repeated, or `none`. The default for a first expiry is 30, 7 and 1.
    #[arg(long, value_name = "DAYS", value_delimiter = ',', value_parser = expiry::parse_remind_day)]
    pub remind: Vec<u32>,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
    /// Never a value: anything here is refused without being shown.
    #[arg(hide = true, num_args = 0..)]
    pub extra: Vec<OsString>,
}

/// Options of `var ls`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("filter").args(["expiring", "disabled", "expired"]))]
#[allow(clippy::struct_excessive_bools)] // independent command-line flags
pub struct VarLsArgs {
    /// What to list; everything by default.
    #[command(flatten)]
    pub scope: OptionalScopeArgs,
    /// Only enabled variables that expire within `--within` days (30 by default).
    #[arg(long)]
    pub expiring: bool,
    /// With `--expiring`: the number of days, 1 to 3650.
    #[arg(long, value_name = "DAYS", requires = "expiring", value_parser = expiry::parse_within)]
    pub within: Option<u32>,
    /// Only variables that are switched off.
    #[arg(long)]
    pub disabled: bool,
    /// Only variables whose expiry has passed.
    #[arg(long)]
    pub expired: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// The days `--expiring` looks ahead when `--within` is not given.
pub const DEFAULT_WITHIN_DAYS: u32 = 30;

/// Options of `var expire`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("when").args(["at", "within_preset", "never"]).required(true))]
pub struct VarExpireArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Expire at this UTC time, such as 2027-03-18T14:00Z.
    #[arg(long, value_name = "TIME", value_parser = expiry::parse_at)]
    pub at: Option<i64>,
    /// Expire 30d, 90d or 365d from now.
    #[arg(long = "in", id = "within_preset", value_name = "DAYS", value_parser = expiry::parse_preset)]
    pub within_preset: Option<u32>,
    /// Remove the expiry.
    #[arg(long)]
    pub never: bool,
    /// Reminders before the expiry, in days: any of 30, 14, 7, 3 and 1, separated by commas or
    /// repeated, or `none`. Left out, the chosen reminders stay (30, 7 and 1 for a first expiry).
    #[arg(long, value_name = "DAYS", value_delimiter = ',', value_parser = expiry::parse_remind_day)]
    pub remind: Vec<u32>,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
}

impl VarExpireArgs {
    /// What the flags ask for. The clap group guarantees that one of the three is set.
    #[must_use]
    pub fn expiry(&self) -> ExpiryArg {
        match (self.at, self.within_preset) {
            (Some(at), _) => ExpiryArg::At(at),
            (None, Some(days)) => ExpiryArg::Days(days),
            (None, None) => ExpiryArg::Never,
        }
    }
}

/// Options of `var enable` and `var disable`.
#[derive(Debug, Args)]
pub struct VarSwitchArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
}

/// Options of `var rm`.
#[derive(Debug, Args)]
pub struct VarRmArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Do not ask for confirmation.
    #[arg(long)]
    pub yes: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
}

/// The `passphrase` subcommands.
#[derive(Debug, Subcommand)]
pub enum PassphraseCommand {
    /// Set a new passphrase; asks for the current one first.
    Change(SocketArgs),
    /// Set a new passphrase with the recovery key (for a forgotten passphrase); works sealed or unsealed.
    Reset(SocketArgs),
}

/// The `recovery` subcommands.
#[derive(Debug, Subcommand)]
pub enum RecoveryCommand {
    /// Create or replace the recovery key; needs an unsealed store and the passphrase.
    Rotate(SocketArgs),
    /// Print the recovery key's id, `none`, `uninitialized` or `damaged`; exits 0 only if a key is present.
    Status(SocketArgs),
}

/// Options of `serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// The `SQLite` database file.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB_PATH)]
    pub db: PathBuf,
    /// The control socket.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// How much to log (to stderr).
    #[arg(long, value_enum, default_value_t = LogLevel::Info)]
    pub log_level: LogLevel,
    /// The address of the runner API (gRPC over mTLS); it listens only while unsealed.
    #[arg(long, value_name = "ADDR", default_value = crate::api::DEFAULT_LISTEN)]
    pub listen: std::net::SocketAddr,
    /// A DNS name or IP address runners use to reach the server; repeatable. The first
    /// one is shown by `token create`.
    #[arg(long = "server-name", value_name = "NAME", value_parser = parse_server_name)]
    pub server_name: Vec<String>,
    /// Most enrollments a minute that the server answers, over all machines (1 to 600)
    #[arg(
        long = "enroll-limit",
        value_name = "N",
        default_value_t = crate::api::ratelimit::ENROLLS_PER_MINUTE,
        value_parser = clap::value_parser!(u32).range(1..=600)
    )]
    pub enroll_limit: u32,
    /// Most enrollments a minute from one source address: an IPv4 address or an IPv6 /56
    /// (1 to 60). Raise it if many machines enroll from behind one address
    #[arg(
        long = "enroll-limit-per-source",
        value_name = "N",
        default_value_t = crate::api::ratelimit::ENROLLS_PER_SOURCE_PER_MINUTE,
        value_parser = clap::value_parser!(u32).range(1..=60)
    )]
    pub enroll_limit_per_source: u32,
    /// Serve the admin UI (ADR 0020) on its own Unix socket. Needs a build with the `ui`
    /// feature (the release image has it) and a socket directory the host created.
    #[arg(long)]
    pub ui: bool,
    /// The UI socket. Its directory must exist, be owned by serafd's user, be setgid, and
    /// have no group write and nothing for others (mode 2710).
    #[arg(
        long = "ui-socket",
        value_name = "PATH",
        default_value = DEFAULT_UI_SOCKET_PATH,
        requires = "ui"
    )]
    pub ui_socket: PathBuf,
    /// Only serve peers with this uid, on top of the socket's permissions; repeatable.
    /// Without it, anyone who can open the socket is served.
    #[arg(long = "ui-allow-uid", value_name = "UID", requires = "ui")]
    pub ui_allow_uid: Vec<u32>,
}

/// Checks a `--server-name`: a DNS name or an IP address.
fn parse_server_name(raw: &str) -> Result<String, String> {
    rustls_pki_types::ServerName::try_from(raw)
        .map(|_| raw.to_owned())
        .map_err(|_| {
            format!("`{raw}` is not a DNS name or an IP address: pass the name runners connect to, for example ci.example.org")
        })
}

/// Options of `backup`.
#[derive(Debug, Args)]
pub struct BackupArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// Write `seraf-<UTC>-g<generation>.db` into this directory instead of standard output.
    /// An absolute path inside the container, to a directory that exists, belongs to serafd's
    /// user and has no group or other access; serafd never creates it.
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
}

/// Options of `restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The database file to create. It must not exist, or be empty or uninitialized.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB_PATH)]
    pub db: PathBuf,
}

/// Options shared by the client commands.
#[derive(Debug, Args)]
pub struct SocketArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// Options of `unseal`.
#[derive(Debug, Args)]
pub struct UnsealArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// Unseal with the recovery key and set a new passphrase (the key is asked for, never passed here).
    #[arg(long)]
    pub recovery: bool,
}

/// Log verbosity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Normal operation.
    Info,
    /// Debugging detail (never secrets).
    Debug,
}

impl From<LogLevel> for tracing::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn version_first_line_is_exactly_name_and_version() {
        let text = Cli::command().render_version();
        assert_eq!(
            text.lines().next(),
            Some(concat!("serafd ", env!("CARGO_PKG_VERSION")))
        );
    }

    #[test]
    fn defaults_match_the_image_layout() {
        let cli = Cli::try_parse_from(["serafd", "serve"]).unwrap();
        let Command::Serve(args) = cli.command else {
            panic!("not serve")
        };
        assert_eq!(args.db, PathBuf::from("/data/seraf.db"));
        assert_eq!(args.socket, PathBuf::from("/run/serafd/control.sock"));
        assert_eq!(args.log_level, LogLevel::Info);
        assert_eq!(args.listen, "0.0.0.0:8443".parse().unwrap());
        assert!(args.server_name.is_empty());
    }

    fn enroll_limits_of(extra: &[&str]) -> Result<(u32, u32), clap::Error> {
        let mut full = vec!["serafd", "serve"];
        full.extend_from_slice(extra);
        match Cli::try_parse_from(full)?.command {
            Command::Serve(args) => Ok((args.enroll_limit, args.enroll_limit_per_source)),
            _ => panic!("not serve"),
        }
    }

    #[test]
    fn the_enroll_limits_default_to_ten_and_three() {
        assert_eq!(enroll_limits_of(&[]).unwrap(), (10, 3));
    }

    #[test]
    fn the_enroll_limits_take_values_inside_their_bounds_only() {
        for (value, ok) in [("0", false), ("1", true), ("600", true), ("601", false)] {
            let got = enroll_limits_of(&["--enroll-limit", value]);
            assert_eq!(got.is_ok(), ok, "--enroll-limit {value}");
            if let Ok((total, per_source)) = got {
                assert_eq!((total, per_source), (value.parse().unwrap(), 3));
            }
        }
        for (value, ok) in [("0", false), ("1", true), ("60", true), ("61", false)] {
            let got = enroll_limits_of(&["--enroll-limit-per-source", value]);
            assert_eq!(got.is_ok(), ok, "--enroll-limit-per-source {value}");
            if let Ok((total, per_source)) = got {
                assert_eq!((total, per_source), (10, value.parse().unwrap()));
            }
        }
        // The message names the range.
        let text = enroll_limits_of(&["--enroll-limit", "601"])
            .unwrap_err()
            .to_string();
        assert!(text.contains("1..=600"), "{text}");
        let text = enroll_limits_of(&["--enroll-limit-per-source=61"])
            .unwrap_err()
            .to_string();
        assert!(text.contains("1..=60"), "{text}");
        // Not numbers, and negative ones, are refused too; a per-source limit above the total
        // is allowed.
        for bad in ["abc", "-1", "", "1.5"] {
            assert!(enroll_limits_of(&["--enroll-limit", bad]).is_err(), "{bad}");
        }
        let both = ["--enroll-limit", "2", "--enroll-limit-per-source", "9"];
        assert_eq!(enroll_limits_of(&both).unwrap(), (2, 9));
    }

    #[test]
    fn the_help_of_the_enroll_limits_says_the_range_and_shows_the_default() {
        let help = Cli::command()
            .find_subcommand_mut("serve")
            .unwrap()
            .render_long_help()
            .to_string();
        let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for text in [
            "Most enrollments a minute that the server answers, over all machines (1 to 600) [default: 10]",
            "Most enrollments a minute from one source address: an IPv4 address or an IPv6 /56 (1 to 60). Raise it if many machines enroll from behind one address [default: 3]",
        ] {
            assert!(flat.contains(text), "{flat}");
        }
    }

    #[test]
    fn serve_takes_a_listen_address_and_repeated_server_names() {
        let cli = Cli::try_parse_from([
            "serafd",
            "serve",
            "--listen",
            "127.0.0.1:9000",
            "--server-name",
            "ci.example.org",
            "--server-name",
            "10.0.0.7",
        ])
        .unwrap();
        let Command::Serve(args) = cli.command else {
            panic!("not serve")
        };
        assert_eq!(args.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(args.server_name, ["ci.example.org", "10.0.0.7"]);
        for bad in [
            "--server-name=not a name",
            "--server-name=",
            "--listen=nope",
        ] {
            assert!(Cli::try_parse_from(["serafd", "serve", bad]).is_err());
        }
    }

    #[test]
    fn a_subcommand_is_required_and_junk_is_a_usage_error() {
        assert!(Cli::try_parse_from(["serafd"]).is_err());
        assert!(Cli::try_parse_from(["serafd", "bogus"]).is_err());
        assert!(Cli::try_parse_from(["serafd", "unseal", "--passphrase", "x"]).is_err());
    }

    #[test]
    fn the_new_subcommands_parse() {
        let parse = |args: &[&str]| {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            Cli::try_parse_from(full).unwrap().command
        };
        assert!(matches!(
            parse(&["unseal"]),
            Command::Unseal(UnsealArgs {
                recovery: false,
                ..
            })
        ));
        assert!(matches!(
            parse(&["unseal", "--recovery"]),
            Command::Unseal(UnsealArgs { recovery: true, .. })
        ));
        assert!(matches!(
            parse(&["passphrase", "change"]),
            Command::Passphrase {
                command: PassphraseCommand::Change(_)
            }
        ));
        assert!(matches!(
            parse(&["passphrase", "reset", "--socket", "/x"]),
            Command::Passphrase { command: PassphraseCommand::Reset(a) } if a.socket.as_os_str() == "/x"
        ));
        assert!(matches!(
            parse(&["recovery", "rotate"]),
            Command::Recovery {
                command: RecoveryCommand::Rotate(_)
            }
        ));
        assert!(matches!(
            parse(&["recovery", "status"]),
            Command::Recovery {
                command: RecoveryCommand::Status(_)
            }
        ));
    }

    #[test]
    fn rekey_takes_only_the_socket() {
        let command = try_parse_from(["serafd", "rekey", "--socket", "/x"])
            .unwrap()
            .command;
        assert!(matches!(command, Command::Rekey(a) if a.socket.as_os_str() == "/x"));
        for args in [
            &["rekey", "--yes"][..],
            &["rekey", "--passphrase", "X"],
            &["rekey", "--key", "X"],
        ] {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            assert!(try_parse_from(full).is_err(), "{args:?}");
        }
    }

    // ADR 0023: like `rekey`, `ca replace` needs a terminal and has no `--yes`, no
    // passphrase and no key option.
    #[test]
    fn ca_replace_takes_only_the_socket() {
        let command = try_parse_from(["serafd", "ca", "replace", "--socket", "/x"])
            .unwrap()
            .command;
        assert!(matches!(
            command,
            Command::Ca { command: CaCommand::Replace(a) } if a.socket.as_os_str() == "/x"
        ));
        for args in [
            &["ca", "replace", "--yes"][..],
            &["ca", "replace", "--passphrase", "X"],
            &["ca", "replace", "--force"],
        ] {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            assert!(try_parse_from(full).is_err(), "{args:?}");
        }
    }

    #[test]
    fn ca_rotate_and_activate_take_the_socket_and_yes() {
        for word in ["rotate", "activate"] {
            let command = try_parse_from(["serafd", "ca", word, "--socket", "/x", "--yes"])
                .unwrap()
                .command;
            assert!(matches!(
                command,
                Command::Ca { command: CaCommand::Rotate(a) | CaCommand::Activate(a) }
                    if a.socket.as_os_str() == "/x" && a.yes
            ));
            let command = try_parse_from(["serafd", "ca", word]).unwrap().command;
            assert!(matches!(
                command,
                Command::Ca { command: CaCommand::Rotate(a) | CaCommand::Activate(a) }
                    if !a.yes && a.socket.as_os_str() == DEFAULT_SOCKET_PATH
            ));
            for args in [
                &["--force"][..],
                &["--passphrase", "X"],
                &["--yes", "--yes"],
            ] {
                let mut full = vec!["serafd", "ca", word];
                full.extend_from_slice(args);
                assert!(try_parse_from(full).is_err(), "{word} {args:?}");
            }
        }
    }

    #[test]
    fn backup_and_restore_take_only_their_own_options() {
        let command = try_parse_from(["serafd", "backup", "--socket", "/x", "--dir", "/backup"])
            .unwrap()
            .command;
        assert!(matches!(
            command,
            Command::Backup(a) if a.socket.as_os_str() == "/x"
                && a.dir.as_deref() == Some(std::path::Path::new("/backup"))
        ));
        let command = try_parse_from(["serafd", "backup"]).unwrap().command;
        assert!(matches!(command, Command::Backup(a) if a.dir.is_none()));
        let command = try_parse_from(["serafd", "restore", "--db", "/data/x.db"])
            .unwrap()
            .command;
        assert!(matches!(command, Command::Restore(a) if a.db.as_os_str() == "/data/x.db"));
        let command = try_parse_from(["serafd", "restore"]).unwrap().command;
        assert!(matches!(command, Command::Restore(a) if a.db.as_os_str() == DEFAULT_DB_PATH));
        for args in [
            &["backup", "--passphrase", "X"][..],
            &["backup", "--db", "/x"],
            &["restore", "--socket", "/x"],
            &["restore", "--dir", "/x"],
            &["restore", "file.db"],
        ] {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            assert!(try_parse_from(full).is_err(), "{args:?}");
        }
    }

    fn var_args(args: &[&str]) -> Result<Cli, clap::Error> {
        let mut full = vec!["serafd", "var"];
        full.extend_from_slice(args);
        try_parse_from(full)
    }

    #[test]
    fn var_commands_parse() {
        let Command::Var { command } = var_args(&[
            "set",
            "--repo",
            "myapp",
            "--env",
            "production",
            "--plain",
            "--stdin",
            "--create",
            "--allow-empty",
            "DB_PASSWORD",
        ])
        .unwrap()
        .command
        else {
            panic!("not var")
        };
        let VarCommand::Set(a) = command else {
            panic!("not set")
        };
        assert_eq!(
            a.scope.selector(),
            Selector::Environment("myapp".parse().unwrap(), "production".parse().unwrap())
        );
        assert!(a.plain && a.stdin && a.create && a.allow_empty && !a.secured);
        assert_eq!(a.name, OsString::from("DB_PASSWORD"));
        assert!(a.extra.is_empty());

        let global = |args: &[&str]| match var_args(args).unwrap().command {
            Command::Var { command } => command,
            _ => panic!("not var"),
        };
        assert!(matches!(
            global(&["set", "--global", "--secured", "X"]),
            VarCommand::Set(a) if a.scope.selector() == Selector::Global && a.secured
        ));
        assert!(matches!(
            global(&["ls"]),
            VarCommand::Ls(a) if a.scope.selector() == Selector::All
        ));
        assert!(matches!(
            global(&["list", "--repo", "r"]),
            VarCommand::Ls(a) if matches!(a.scope.selector(), Selector::Repository(_))
        ));
        assert!(matches!(
            global(&["ls", "--global"]),
            VarCommand::Ls(a) if a.scope.selector() == Selector::Global
        ));
        assert!(matches!(
            global(&["delete", "--global", "--yes", "X"]),
            VarCommand::Rm(a) if a.yes
        ));
        assert!(matches!(
            global(&["rm", "--repo", "r", "--env", "e", "X"]),
            VarCommand::Rm(a) if matches!(a.scope.selector(), Selector::Environment(..))
        ));
    }

    #[test]
    fn the_note_commands_take_a_scope_and_a_name() {
        let note = |args: &[&str]| {
            let mut all = vec!["note"];
            all.extend_from_slice(args);
            match var_command(&all) {
                VarCommand::Note { command } => command,
                _ => panic!("not note"),
            }
        };
        assert!(matches!(
            note(&["show", "--global", "K"]),
            VarNoteCommand::Show(a) if a.scope.selector() == Selector::Global
        ));
        assert!(matches!(
            note(&["clear", "--repo", "r", "--env", "e", "K", "--socket", "/x"]),
            VarNoteCommand::Clear(a) if matches!(a.scope.selector(), Selector::Environment(..))
                && a.socket.as_os_str() == "/x"
        ));
        assert!(matches!(
            note(&["set", "--repo", "r", "K"]),
            VarNoteCommand::Set(a) if a.extra.is_empty() && a.variable.name == "K"
        ));
        // Words after the name are kept, for a refusal that does not repeat them.
        assert!(matches!(
            note(&["set", "--repo", "r", "K", "some", "words"]),
            VarNoteCommand::Set(a) if a.extra.len() == 2
        ));
    }

    #[test]
    fn the_note_commands_have_the_approved_help() {
        let var = Cli::command().find_subcommand("var").unwrap().clone();
        // Clap drops the final full stop of a one-line summary.
        let help = |cmd: &clap::Command| format!("{}.", cmd.get_about().unwrap());
        let rm = var.find_subcommand("rm").unwrap();
        assert_eq!(
            help(rm),
            "Delete a variable with all its versions and its note."
        );
        let note = var.find_subcommand("note").unwrap();
        assert_eq!(
            help(note),
            "Show, set or clear the note of a variable. Runners never get it."
        );
        assert_eq!(
            help(note.find_subcommand("show").unwrap()),
            "Print the note on standard output."
        );
        assert_eq!(
            help(note.find_subcommand("set").unwrap()),
            "Set the note from standard input: up to 500 characters, several lines allowed. It replaces the current note. Not for secrets: every signed-in user of the admin UI can read it."
        );
        assert_eq!(
            help(note.find_subcommand("clear").unwrap()),
            "Remove the note."
        );
    }

    #[test]
    fn var_usage_errors_exit_2() {
        for args in [
            &["set", "NAME"][..],
            &["set", "--env", "e", "NAME"],
            &["set", "--repo", "r", "--global", "NAME"],
            &["set", "--global", "--secured", "--plain", "NAME"],
            &["set", "--global", "--create", "NAME"],
            &["set", "--global"],
            &["set", "--global", "--value", "X", "NAME"],
            &["set", "--repo", "bad slug", "NAME"],
            &["set", "--repo", "r", "--env", "-x", "NAME"],
            &["rm", "NAME"],
            &["rm", "--env", "e", "NAME"],
            &["rm", "--global"],
            &["note"],
            &["note", "show", "NAME"],
            &["note", "show", "--global"],
            &["note", "set", "--env", "e", "NAME"],
            &["note", "clear", "--repo", "r", "--global", "NAME"],
            &["note", "bogus", "--global", "NAME"],
            &["ls", "--env", "e"],
            &["ls", "--global", "--repo", "r"],
            &["bogus"],
            &[],
        ] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    fn var_command(args: &[&str]) -> VarCommand {
        match var_args(args).unwrap().command {
            Command::Var { command } => command,
            other => panic!("not var: {other:?}"),
        }
    }

    // ADR 0024: the lifecycle flags of `var set`.
    #[test]
    fn var_set_takes_the_lifecycle_flags() {
        let VarCommand::Set(a) = var_command(&[
            "set",
            "--global",
            "--expires",
            "90d",
            "--disabled",
            "--remind",
            "30,7",
            "--remind",
            "1",
            "K",
        ]) else {
            panic!("not set")
        };
        assert_eq!(a.expires, Some(ExpiryArg::Days(90)));
        assert!(a.disabled);
        assert_eq!(a.remind, [30, 7, 1]);
        // Without them, nothing changes.
        let VarCommand::Set(a) = var_command(&["set", "--global", "K"]) else {
            panic!("not set")
        };
        assert_eq!(
            (a.expires, a.disabled, a.remind.as_slice()),
            (None, false, &[][..])
        );
        for (text, want) in [
            ("30d", ExpiryArg::Days(30)),
            ("365d", ExpiryArg::Days(365)),
            ("never", ExpiryArg::Never),
            ("2027-03-18T14:00Z", ExpiryArg::At(1_805_378_400)),
        ] {
            let VarCommand::Set(a) = var_command(&["set", "--global", "--expires", text, "K"])
            else {
                panic!("not set")
            };
            assert_eq!(a.expires, Some(want), "{text}");
        }
        let VarCommand::Set(a) = var_command(&["set", "--global", "--remind", "none", "K"]) else {
            panic!("not set")
        };
        assert_eq!(a.remind, [0]);
    }

    #[test]
    fn var_set_refuses_bad_lifecycle_values() {
        for args in [
            &["set", "--global", "--expires", "60d", "K"][..],
            &["set", "--global", "--expires", "2027-03-18 14:00", "K"],
            &["set", "--global", "--expires", "", "K"],
            &["set", "--global", "--remind", "5", "K"],
            &["set", "--global", "--remind", "30,,7", "K"],
            &["set", "--global", "--remind", "31", "K"],
            &["set", "--global", "--expires"],
        ] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn var_expire_needs_exactly_one_way_to_say_when() {
        let VarCommand::Expire(a) = var_command(&[
            "expire", "--repo", "r", "--env", "e", "--in", "90d", "--remind", "14,3", "K",
        ]) else {
            panic!("not expire")
        };
        assert_eq!(a.expiry(), ExpiryArg::Days(90));
        assert_eq!(a.remind, [14, 3]);
        assert!(matches!(a.scope.selector(), Selector::Environment(..)));
        let VarCommand::Expire(a) =
            var_command(&["expire", "--global", "--at", "2027-03-18T14:00Z", "K"])
        else {
            panic!("not expire")
        };
        assert_eq!(a.expiry(), ExpiryArg::At(1_805_378_400));
        assert!(a.remind.is_empty());
        let VarCommand::Expire(a) = var_command(&["expire", "--repo", "r", "--never", "K"]) else {
            panic!("not expire")
        };
        assert_eq!(a.expiry(), ExpiryArg::Never);
        for args in [
            &["expire", "--global", "K"][..],
            &["expire", "--global", "--never", "--in", "30d", "K"],
            &[
                "expire",
                "--global",
                "--at",
                "2027-03-18T14:00Z",
                "--in",
                "30d",
                "K",
            ],
            &["expire", "--global", "--in", "60d", "K"],
            &["expire", "--global", "--in", "30", "K"],
            &["expire", "--global", "--at", "tomorrow", "K"],
            &["expire", "--in", "30d", "K"],
            &["expire", "--global", "--in", "30d"],
            &["expire", "--global", "--in", "30d", "K", "extra"],
            &["expire", "--global", "--in", "30d", "--value", "x", "K"],
        ] {
            assert_eq!(var_args(args).unwrap_err().exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn var_enable_and_disable_take_a_scope_and_a_name_only() {
        assert!(matches!(
            var_command(&["enable", "--repo", "r", "K"]),
            VarCommand::Enable(a) if matches!(a.scope.selector(), Selector::Repository(_))
        ));
        assert!(matches!(
            var_command(&["disable", "--repo", "r", "--env", "e", "--socket", "/x", "K"]),
            VarCommand::Disable(a) if a.socket.as_os_str() == "/x"
        ));
        for args in [
            &["enable", "K"][..],
            &["disable", "--global"],
            &["enable", "--global", "--yes", "K"],
            &["disable", "--global", "K", "extra"],
            &["enable", "--env", "e", "K"],
        ] {
            assert_eq!(var_args(args).unwrap_err().exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn var_ls_takes_one_filter() {
        let VarCommand::Ls(a) = var_command(&["ls", "--expiring"]) else {
            panic!("not ls")
        };
        assert!(a.expiring && a.within.is_none() && !a.disabled && !a.expired);
        let VarCommand::Ls(a) = var_command(&["ls", "--repo", "r", "--expiring", "--within", "7"])
        else {
            panic!("not ls")
        };
        assert_eq!((a.expiring, a.within), (true, Some(7)));
        assert!(matches!(var_command(&["ls", "--disabled"]), VarCommand::Ls(a) if a.disabled));
        assert!(matches!(var_command(&["list", "--expired"]), VarCommand::Ls(a) if a.expired));
        for args in [
            &["ls", "--expiring", "--disabled"][..],
            &["ls", "--expired", "--disabled"],
            &["ls", "--expiring", "--expired"],
            &["ls", "--within", "7"],
            &["ls", "--expiring", "--within", "0"],
            &["ls", "--expiring", "--within", "3651"],
            &["ls", "--expiring", "--within", "soon"],
            &["ls", "--expiring", "--within"],
        ] {
            assert_eq!(var_args(args).unwrap_err().exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn a_mistyped_value_is_not_taken_for_a_lifecycle_flag_either() {
        // The stray value after the name is still collected and never shown, and a flag
        // whose value is missing swallows nothing.
        let VarCommand::Set(a) =
            var_command(&["set", "--global", "--expires", "30d", "K", "hunter2"])
        else {
            panic!("not set")
        };
        assert_eq!(a.extra.len(), 1);
        assert!(var_args(&["set", "--global", "K", "--expires"]).is_err());
    }

    #[test]
    fn stray_arguments_of_set_are_collected_and_never_shown() {
        let Command::Var {
            command: VarCommand::Set(a),
        } = var_args(&["set", "--global", "NAME", "hunter2", "more"])
            .unwrap()
            .command
        else {
            panic!("not set")
        };
        assert_eq!(a.extra.len(), 2);
        let help = Cli::command()
            .find_subcommand_mut("var")
            .unwrap()
            .find_subcommand_mut("set")
            .unwrap()
            .render_help()
            .to_string();
        assert!(!help.contains("hunter2"));
    }

    #[test]
    fn short_h_is_not_help_inside_var() {
        for args in [
            &["set", "--global", "NAME", "-hunter2"][..],
            &["set", "-hunter2"],
            &["rm", "--global", "-hunter2", "NAME"],
            &["ls", "-hunter2"],
            &["-hunter2"],
        ] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_ne!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        }
        // The long form still works, for var and its subcommands.
        for args in [&["--help"][..], &["set", "--help"], &["rm", "--help"]] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        }
        // Other commands keep `-h`.
        let err = try_parse_from(["serafd", "seal", "-h"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    }

    #[test]
    fn no_option_takes_a_secret() {
        for args in [
            &["unseal", "--recovery", "KEY"][..],
            &["unseal", "--recovery-key", "KEY"],
            &["recovery", "rotate", "--key", "X"],
            &["recovery", "rotate", "--passphrase", "X"],
            &["passphrase", "change", "--new", "X"],
            &["passphrase", "reset", "--recovery-key", "X"],
            &["init", "--passphrase", "X"],
            &["recovery"],
            &["passphrase"],
            &["recovery", "bogus"],
        ] {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            let err = Cli::try_parse_from(full).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    // Test 35: the access commands and their flag groups.

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        let mut full = vec!["serafd"];
        full.extend_from_slice(args);
        Cli::try_parse_from(full)
    }

    fn rule_of(args: &[&str]) -> Rule {
        let mut full = vec!["rule", "add", "ci-1"];
        full.extend_from_slice(args);
        match parse(&full).unwrap().command {
            Command::Rule {
                command: RuleCommand::Add(a),
            } => a.scope.rule(),
            other => panic!("not rule add: {other:?}"),
        }
    }

    #[test]
    fn identity_commands_parse() {
        let Command::Identity {
            command: IdentityCommand::Add(a),
        } = parse(&["identity", "add", "--personal", "ayse"])
            .unwrap()
            .command
        else {
            panic!("not identity add")
        };
        assert!(a.personal);
        assert_eq!(a.name.as_str(), "ayse");
        let Command::Identity {
            command: IdentityCommand::Add(a),
        } = parse(&["identity", "add", "ci-1", "--socket", "/x/s"])
            .unwrap()
            .command
        else {
            panic!("not identity add")
        };
        assert!(!a.personal);
        assert_eq!(a.socket, PathBuf::from("/x/s"));
        for sub in ["ls", "revoke", "rm"] {
            let mut args = vec!["identity", sub];
            if sub != "ls" {
                args.push("ci-1");
            }
            assert!(parse(&args).is_ok(), "{sub}");
        }
    }

    #[test]
    fn rule_flags_build_the_rule_they_name() {
        assert_eq!(rule_of(&["--global"]), Rule::Global);
        assert_eq!(rule_of(&["--any-repo"]), Rule::Repository(Pattern::Any));
        assert_eq!(
            rule_of(&["--repo", "web"]),
            Rule::Repository(Pattern::Exact(RepositorySlug::new("web").unwrap()))
        );
        assert_eq!(
            rule_of(&["--repo", "web", "--env", "prod", "--allow-protected"]),
            Rule::Environment {
                repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
                environment: Pattern::Exact(EnvironmentName::new("prod").unwrap()),
                allow_protected: true,
            }
        );
        assert_eq!(
            rule_of(&["--any-repo", "--any-env"]),
            Rule::Environment {
                repository: Pattern::Any,
                environment: Pattern::Any,
                allow_protected: false,
            }
        );
        assert_eq!(
            rule_of(&["--repo", "web", "--any-env", "--allow-protected"]),
            Rule::Environment {
                repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
                environment: Pattern::Any,
                allow_protected: true,
            }
        );
        // `rule rm` takes the same flags.
        assert!(parse(&["rule", "rm", "ci-1", "--repo", "web"]).is_ok());
        assert!(parse(&["rule", "ls"]).is_ok());
        assert!(parse(&["rule", "ls", "ci-1"]).is_ok());
    }

    #[test]
    fn token_ttl_accepts_seconds_minutes_and_hours_within_the_bounds() {
        let ttl = |args: &[&str]| -> Result<(u32, bool), clap::Error> {
            let mut full = vec!["token", "create", "ci-1"];
            full.extend_from_slice(args);
            match parse(&full)?.command {
                Command::Token {
                    command: TokenCommand::Create(a),
                } => Ok((a.ttl, a.quiet)),
                other => panic!("not token create: {other:?}"),
            }
        };
        assert_eq!(ttl(&[]).unwrap(), (900, false));
        assert_eq!(ttl(&["--ttl", "30m", "--quiet"]).unwrap(), (1800, true));
        assert_eq!(ttl(&["--ttl", "60s"]).unwrap().0, 60);
        assert_eq!(ttl(&["--ttl", "24h"]).unwrap().0, 86_400);
        assert_eq!(ttl(&["--ttl", "1m"]).unwrap().0, 60);
        for bad in [
            "59s", "0", "0m", "25h", "1441m", "1d", "m", "", "-5m", "1.5h", "30",
        ] {
            let err = ttl(&["--ttl", bad]).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{bad}");
        }
    }

    #[test]
    fn env_and_access_commands_parse() {
        for sub in ["protect", "unprotect"] {
            assert!(parse(&["env", sub, "--repo", "web", "--env", "prod"]).is_ok());
        }
        assert!(parse(&["env", "ls"]).is_ok());
        assert!(parse(&["access", "verify"]).is_ok());
        let Command::Access {
            command: AccessCommand::Accept(a),
        } = parse(&[
            "access",
            "accept",
            "--generation",
            "7",
            "--fingerprint",
            "00112233445566778899AABBCCDDEEFF",
        ])
        .unwrap()
        .command
        else {
            panic!("not access accept")
        };
        assert_eq!(a.generation, 7);
        // The fingerprint is compared in lowercase.
        assert_eq!(a.fingerprint, "00112233445566778899aabbccddeeff");
        let Command::Access {
            command: AccessCommand::Reset(a),
        } = parse(&["access", "reset", "--yes"]).unwrap().command
        else {
            panic!("not access reset")
        };
        assert!(a.yes);
        assert!(!matches!(
            parse(&["access", "reset"]).unwrap().command,
            Command::Access { command: AccessCommand::Reset(a) } if a.yes
        ));
    }

    const ROW_ID: &str = "oidc_trust:0123456789abcdef";

    #[test]
    fn access_remove_rows_takes_ids_or_all_in_doubt() {
        let Command::Access {
            command: AccessCommand::RemoveRows(a),
        } = parse(&[
            "access",
            "remove-rows",
            ROW_ID,
            "oidc_issuers:00112233445566ff",
            "--yes",
            "--socket",
            "/tmp/c.sock",
        ])
        .unwrap()
        .command
        else {
            panic!("not access remove-rows")
        };
        assert_eq!(a.ids.len(), 2);
        assert_eq!(a.ids[0].to_string(), ROW_ID);
        assert!(a.yes && !a.all_in_doubt);
        assert_eq!(a.socket, PathBuf::from("/tmp/c.sock"));
        let Command::Access {
            command: AccessCommand::RemoveRows(a),
        } = parse(&["access", "remove-rows", "--all-in-doubt"])
            .unwrap()
            .command
        else {
            panic!("not access remove-rows")
        };
        assert!(a.ids.is_empty() && a.all_in_doubt && !a.yes);
        assert_eq!(a.socket, PathBuf::from(DEFAULT_SOCKET_PATH));
    }

    #[test]
    fn access_usage_errors_exit_2() {
        for args in [
            // Identities.
            &["identity"][..],
            &["identity", "add"],
            &["identity", "add", "bad name"],
            &["identity", "add", "-x"],
            &["identity", "revoke"],
            &["identity", "rm"],
            // A rule needs exactly one scope.
            &["rule", "add", "ci-1"],
            &["rule", "add", "ci-1", "--global", "--repo", "web"],
            &["rule", "add", "ci-1", "--global", "--any-repo"],
            &["rule", "add", "ci-1", "--repo", "web", "--any-repo"],
            &["rule", "add", "ci-1", "--global", "--env", "prod"],
            &["rule", "add", "ci-1", "--global", "--any-env"],
            &["rule", "add", "ci-1", "--global", "--allow-protected"],
            &["rule", "add", "ci-1", "--repo", "web", "--allow-protected"],
            &[
                "rule",
                "add",
                "ci-1",
                "--repo",
                "web",
                "--env",
                "prod",
                "--any-env",
            ],
            &["rule", "add", "--global"],
            &["rule", "rm", "ci-1"],
            &["rule", "ls", "a", "b"],
            // Tokens.
            &["token", "create"],
            &["token", "create", "ci-1", "--ttl"],
            &["token", "create", "ci-1", "--value", "x"],
            // Environments.
            &["env", "protect"],
            &["env", "protect", "--repo", "web"],
            &["env", "protect", "--env", "prod"],
            &["env", "protect", "--repo", "bad slug", "--env", "prod"],
            // Access.
            &["access"],
            &["access", "accept"],
            &["access", "accept", "--generation", "1"],
            &["access", "accept", "--fingerprint", "ab"],
            &[
                "access",
                "accept",
                "--generation",
                "x",
                "--fingerprint",
                "ab",
            ],
            &[
                "access",
                "accept",
                "--generation",
                "1",
                "--fingerprint",
                "xyz",
            ],
            &["access", "accept", "--generation", "1", "--fingerprint", ""],
            &["access", "verify", "--yes"],
            &["access", "reset", "--generation", "1"],
            // Rows to remove: ids or --all-in-doubt, one of them and not both, and real ids.
            &["access", "remove-rows"],
            &["access", "remove-rows", "--yes"],
            &["access", "remove-rows", "--all-in-doubt", ROW_ID],
            &["access", "remove-rows", "bad"],
            &["access", "remove-rows", "oidc_trust:0123456789ABCDEF"],
            &["access", "remove-rows", "oidc_trust:0123"],
            &["access", "remove-rows", "ca:0123456789abcdef"],
            &["access", "remove-rows", ROW_ID, "bad"],
            &["access", "remove-rows", ROW_ID, "--socket"],
            &[
                "access",
                "remove-rows",
                "--all-in-doubt",
                "--generation",
                "1",
            ],
        ] {
            let err = parse(args).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    fn user(args: &[&str]) -> UserCommand {
        let mut full = vec!["user"];
        full.extend_from_slice(args);
        match parse(&full).unwrap().command {
            Command::User { command } => command,
            other => panic!("not a user command: {other:?}"),
        }
    }

    #[test]
    fn user_commands_parse_with_their_aliases() {
        let UserCommand::Add(a) = user(&["add", "alice", "--role", "admin"]) else {
            panic!("not add")
        };
        assert_eq!(
            (a.name.as_str(), a.role, a.expires),
            ("alice", Role::Admin, 86_400)
        );
        let UserCommand::Add(a) = user(&["add", "bob", "--role", "user", "--expires", "5m"]) else {
            panic!("not add")
        };
        assert_eq!((a.role, a.expires), (Role::User, 300));
        let UserCommand::Reset(a) = user(&["reset", "bob", "--expires", "24h"]) else {
            panic!("not reset")
        };
        assert_eq!(a.expires, 86_400);
        let UserCommand::SetRole(a) = user(&["set-role", "bob", "user"]) else {
            panic!("not set-role")
        };
        assert_eq!(a.role, Role::User);
        assert!(matches!(user(&["disable", "bob"]), UserCommand::Disable(_)));
        assert!(matches!(user(&["enable", "bob"]), UserCommand::Enable(_)));
        for word in ["remove", "rm"] {
            assert!(
                matches!(user(&[word, "bob"]), UserCommand::Remove(_)),
                "{word}"
            );
        }
        for word in ["list", "ls"] {
            assert!(matches!(user(&[word]), UserCommand::List(_)), "{word}");
        }
    }

    #[test]
    fn user_usage_errors_exit_2() {
        for args in [
            &["user"][..],
            &["user", "add", "alice"],
            &["user", "add", "alice", "--role", "owner"],
            &["user", "add", "alice", "--role", "Admin"],
            &["user", "add", "Alice", "--role", "admin"],
            &["user", "add", "1alice", "--role", "admin"],
            &["user", "add", "al ice", "--role", "admin"],
            &["user", "add", &"a".repeat(33), "--role", "admin"],
            &["user", "add", "alice", "--role", "admin", "--expires", "4m"],
            &[
                "user",
                "add",
                "alice",
                "--role",
                "admin",
                "--expires",
                "25h",
            ],
            &["user", "add", "alice", "--role", "admin", "--expires", "1d"],
            &["user", "add", "alice", "--role", "admin", "--expires", "0"],
            &["user", "reset", "alice", "--expires", "299s"],
            &["user", "reset"],
            &["user", "set-role", "alice"],
            &["user", "set-role", "alice", "root"],
            &["user", "disable"],
            &["user", "remove"],
            &["user", "list", "extra"],
        ] {
            let err = parse(args).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }
}
