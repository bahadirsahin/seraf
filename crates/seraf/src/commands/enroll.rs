//! `seraf enroll`: make a key on this machine, prove the token, and write the credentials
//! (ADR 0019 B5, ADR 0018).
//!
//! The order matters:
//!
//! 1. Everything that needs no network and cannot be undone is checked first: the
//!    arguments, the token's checksum, the directory and the lock. The token is single
//!    use, so a problem found after it was spent would cost an operator a new one.
//! 2. The server is checked against the pin during the TLS handshake. A server that does
//!    not match gets nothing: no request is sent.
//! 3. The answer is checked (see [`crate::answer`]) before any file is touched.
//! 4. The files are written in an order that leaves a crash harmless: `ca.pem`,
//!    `client.toml`, and `credentials.pem` last, because without it the machine is just
//!    not enrolled.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use nix::unistd::geteuid;
use seraf_core::{EnvironmentName, RepositorySlug};
use seraf_pki::{CaPin, ClientKey, ClientKeyAlgorithm, PkiError};
use seraf_proto::v1::EnrollRequest;

use super::Ctx;
use crate::answer;
use crate::cli::{EnrollArgs, KeyType};
use crate::client::{self, ClientError, Session, Target};
use crate::config::{CA_PEM, CLIENT_TOML, CREDENTIALS_PEM, ServerAddr};
use crate::context::Source;
use crate::env::Env;
use crate::exit::Failure;
use crate::files::{self, Dir, Entry, Lock, Owner};
use crate::input::read_token;
use crate::messages::{self, CallInfo, clean};
use crate::tls::{PinHandle, pinned_config};

/// Where `--server` is blamed in messages that name a place to fix.
const SERVER_OPTION: &str = "the --server option";

/// Enrolls this machine.
///
/// # Errors
///
/// Every refusal and failure of the steps above, with its exit code.
pub async fn run(ctx: &mut Ctx<'_>, args: &EnrollArgs) -> Result<(), Failure> {
    // 1. Arguments, token, directory, lock.
    let root = geteuid().is_root();
    let owner = match (&args.owner, root) {
        (None, true) => return Err(messages::root_needs_owner()),
        (None, false) => None,
        (Some(name), _) => Some(Owner::lookup(name)?),
    };
    let server = ServerAddr::parse(&args.server)
        .map_err(|why| messages::bad_server_address(&args.server, &why))?;
    let pin: CaPin = args
        .ca_pin
        .parse()
        .map_err(|_: PkiError| messages::bad_pin(&args.ca_pin))?;
    let client_toml = client_toml(&server, args)?;
    let dir = enroll_dir(ctx.cli.config_dir.as_deref(), ctx.env, root)?;
    let token = read_token(&ctx.options.input, args.token_stdin)?;

    let dir = Dir::prepare(&dir, owner)?;
    let _lock = Lock::acquire("enroll", &dir, owner)?;
    dir.clean_stale();

    // 2. The key, the pinned connection, the request.
    let key = ClientKey::generate_with(match args.key_type {
        KeyType::P384 => ClientKeyAlgorithm::P384,
        KeyType::P256 => ClientKeyAlgorithm::P256,
    })
    .map_err(key_failure)?;
    let csr = key.csr_der().map_err(key_failure)?;
    let (tls, pins) = pinned_config(pin).map_err(|_| key_failure(PkiError::Generate))?;
    let target = Target {
        server,
        config_path: PathBuf::from(SERVER_OPTION),
        ca_path: PathBuf::from(CA_PEM),
    };
    let (connected, _) = client::retry(&ctx.options.retry, || async {
        client::connect_once(&target, tls.clone())
            .await
            .map_err(|e| refine(e, &pins, &target, &args.ca_pin))
    })
    .await;
    let channel = connected.map_err(|e| e.failure)?;
    let session = Session::new(channel, CallInfo::default(), target.server.display());

    // The token text is copied into the request, which wipes it when it is dropped.
    let request = EnrollRequest {
        token: token.to_text().expose_secret().to_owned(),
        csr,
    };
    drop(token);
    let response = session.enroll(request).await?;

    // 3. Check the answer.
    let issued = response
        .certificate
        .as_ref()
        .ok_or_else(|| messages::answer_refused("enroll", messages::AnswerFault::Unreadable))?;
    let pinned = pins.pinned_ca();
    let accepted = match pinned.as_ref() {
        Some(ca) => answer::check(
            "enroll",
            issued,
            &key,
            answer::Anchor::Pinned(ca),
            ctx.options.now(),
        )?,
        None => {
            return Err(messages::answer_refused(
                "enroll",
                messages::AnswerFault::PinnedCaMissing,
            ));
        }
    };

    // 4. Write.
    let credentials = answer::credentials_text(&key, &accepted.certificate_pem);
    let entries = [
        Entry {
            name: CA_PEM,
            bytes: accepted.ca_pem.as_bytes(),
        },
        Entry {
            name: CLIENT_TOML,
            bytes: client_toml.as_bytes(),
        },
        Entry {
            name: CREDENTIALS_PEM,
            bytes: credentials.as_bytes(),
        },
    ];
    files::commit(
        &dir,
        &entries,
        owner,
        "the token was used: ask an operator for a new one",
        ctx.options.fail_write_at,
    )?;

    let name = response
        .identity
        .as_ref()
        .map_or_else(|| "this machine".to_owned(), |i| clean(&i.name, 80));
    ctx.out
        .write_all(done_line(&name, &accepted, dir.path()).as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}

fn done_line(name: &str, accepted: &answer::Accepted, dir: &Path) -> String {
    format!(
        "enrolled as {name} (id {}): the certificate is valid until {}; the files are in {}\n",
        accepted.identity.id,
        messages::date(
            i64::try_from(accepted.identity.validity.not_after.as_secs()).unwrap_or(i64::MAX)
        ),
        dir.display()
    )
}

fn key_failure(error: PkiError) -> Failure {
    Failure::new(
        crate::exit::ERROR,
        format!(
            "cannot make a key: {error}: check that the operating system random source is available, then try again"
        ),
    )
}

/// The directory to enroll into: `--config-dir`, `SERAF_CONFIG_DIR`, `/etc/seraf` for
/// root, else `$XDG_CONFIG_HOME/seraf` or `~/.config/seraf`.
fn enroll_dir(flag: Option<&Path>, env: &Env, root: bool) -> Result<PathBuf, Failure> {
    if let Some(dir) = flag {
        return Ok(dir.to_owned());
    }
    if let Some(dir) = env.non_empty("SERAF_CONFIG_DIR") {
        return Ok(PathBuf::from(dir));
    }
    if root {
        return Ok(PathBuf::from("/etc/seraf"));
    }
    env.non_empty("XDG_CONFIG_HOME")
        .map(|x| Path::new(x).join("seraf"))
        .or_else(|| {
            env.non_empty("HOME")
                .map(|h| Path::new(h).join(".config").join("seraf"))
        })
        .ok_or_else(messages::no_config_dir)
}

/// The text of `client.toml`. Every value was checked, so none needs escaping.
fn client_toml(server: &ServerAddr, args: &EnrollArgs) -> Result<String, Failure> {
    let mut text = format!("server = \"{}\"\n", server.display());
    if let Some(repo) = &args.default_repo {
        let slug = RepositorySlug::new(repo.clone()).map_err(|why| {
            messages::invalid_context("repository", repo, Source::Flag("--default-repo"), &why)
        })?;
        let _ = writeln!(text, "repository = \"{slug}\"");
    }
    if let Some(env) = &args.default_env {
        let name = EnvironmentName::new(env.clone()).map_err(|why| {
            messages::invalid_context("environment", env, Source::Flag("--default-env"), &why)
        })?;
        let _ = writeln!(text, "environment = \"{name}\"");
    }
    Ok(text)
}

/// Replaces a connection failure with the pin's verdict when the pin check refused the
/// server. Such a failure is never retried.
fn refine(error: ClientError, pins: &PinHandle, target: &Target, pin: &str) -> ClientError {
    let Some(refusal) = pins.refusal() else {
        return error;
    };
    let addr = target.server.display();
    let failure = match refusal {
        PkiError::PinMismatch => messages::pin_mismatch(pin),
        PkiError::WrongServerName => {
            messages::wrong_server_name(&target.server.host, &[], &target.config_path)
        }
        PkiError::Expired | PkiError::NotYetValid | PkiError::CaExpired => {
            messages::server_certificate_not_valid_now(&addr)
        }
        _ => messages::tls_failed(
            &addr,
            "its certificate does not verify against the pinned CA",
        ),
    };
    ClientError {
        failure,
        retryable: false,
    }
}
