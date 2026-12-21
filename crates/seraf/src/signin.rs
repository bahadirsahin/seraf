//! Which credential `seraf` signs in with (M6 step 8): the certificate of an enrolled
//! machine, or the token of a CI job.
//!
//! * [`method`]: `--auth`, then `SERAF_AUTH`, else `auto`.
//! * [`choose`]: what `auto` means here, from the one thing that decides it: whether
//!   `credentials.pem` exists. A file that exists and is damaged, expired or not ours is
//!   still "the certificate", with its own error: `seraf` never changes to the token
//!   because something is wrong with the certificate.
//! * [`parse_pin`] and [`parse_server`]: the two settings of a job, each parsed in one place.
//! * [`job_context`]: the repository and environment a job names, and what that sends.
//!
//! Nothing here touches the network.

use std::path::Path;

use clap::ValueEnum;
use seraf_core::{EnvironmentName, RepositorySlug};
use seraf_pki::CaPin;
use seraf_proto::v1::Context as WireContext;

use crate::config::{CREDENTIALS_PEM, ServerAddr};
use crate::context::{Flags, RequestContext, Source};
use crate::env::Env;
use crate::exit::Failure;
use crate::messages;
use crate::token::{AUDIENCE, ID_TOKEN, ID_TOKEN_FILE};

/// How `seraf` signs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Method {
    /// The certificate if this machine is enrolled, otherwise the job token.
    Auto,
    /// The certificate, always.
    Certificate,
    /// The job token, always.
    JobToken,
}

/// The method: the flag if given, else `SERAF_AUTH`, else `auto`. An empty `SERAF_AUTH`
/// counts as not set. With the flag given, `SERAF_AUTH` is not looked at.
///
/// # Errors
///
/// N1 (exit 64) for a `SERAF_AUTH` that is not exactly `auto`, `certificate` or `job-token`.
pub fn method(flag: Option<Method>, env: &Env) -> Result<Method, Failure> {
    if let Some(method) = flag {
        return Ok(method);
    }
    match env.non_empty("SERAF_AUTH") {
        None | Some("auto") => Ok(Method::Auto),
        Some("certificate") => Ok(Method::Certificate),
        Some("job-token") => Ok(Method::JobToken),
        Some(_) => Err(messages::auth_invalid()),
    }
}

/// What a command signs in with, from the method and the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The certificate: today's code and texts.
    Certificate,
    /// The certificate, chosen by `auto` because nothing was found at all: the error is
    /// today's "not enrolled", in GitHub Actions the long one.
    NotEnrolled,
    /// The job token. `explicit` if `job-token` was asked for, `false` if `auto` found a
    /// variable.
    JobToken {
        /// Whether `job-token` was asked for.
        explicit: bool,
    },
}

/// Applies the table: `credentials.pem` in `dir` decides, without reading it.
///
/// * the file exists (also as a dangling link), or cannot be looked at for any other reason
///   than "not found": the certificate, and its error is what the person sees;
/// * not found, and one of `SERAF_AUDIENCE`, `SERAF_ID_TOKEN` or `SERAF_ID_TOKEN_FILE` is
///   set: the job token (an empty variable counts as not set, except `SERAF_ID_TOKEN`,
///   which says that the step set it to nothing);
/// * not found and none set: not enrolled.
#[must_use]
pub fn choose(method: Method, dir: &Path, env: &Env) -> Choice {
    match method {
        Method::Certificate => Choice::Certificate,
        Method::JobToken => Choice::JobToken { explicit: true },
        Method::Auto => match std::fs::symlink_metadata(dir.join(CREDENTIALS_PEM)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if env.non_empty(AUDIENCE).is_some()
                    || env.non_empty(ID_TOKEN_FILE).is_some()
                    || env.secret(ID_TOKEN).is_some()
                {
                    Choice::JobToken { explicit: false }
                } else {
                    Choice::NotEnrolled
                }
            }
            _ => Choice::Certificate,
        },
    }
}

/// `SERAF_CA_PIN`: the one place where the pin is parsed. Today exactly one pin is valid; to
/// accept several later, split `text` here and nothing else changes. White space at both
/// ends is dropped, because a CI variable often has a newline.
///
/// # Errors
///
/// "`SERAF_CA_PIN` is not valid", exit 64.
pub fn parse_pin(text: &str) -> Result<CaPin, Failure> {
    text.trim_matches(|c: char| c.is_ascii_whitespace())
        .parse()
        .map_err(|_| messages::job_pin_invalid())
}

/// `SERAF_SERVER`: `HOST` or `HOST:PORT`, as `client.toml` has it.
///
/// # Errors
///
/// N2, exit 64.
pub fn parse_server(text: &str) -> Result<ServerAddr, Failure> {
    ServerAddr::parse(text).map_err(|_| messages::job_server_invalid())
}

/// What a job's error texts say about the context it asked for.
pub const JOB_CONTEXT_WORDS: &str = "this job's repository and environment";

/// What the person named, for comparing with the token's own repository and environment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Named {
    /// `--repo` or `SERAF_REPO`.
    pub repository: Option<String>,
    /// `--env`, `SERAF_ENV` or `--no-env`: `Some(None)` is "no environment".
    pub environment: Option<Option<String>>,
}

/// The context of a job's requests. The token says which repository and environment the job
/// has; what the person names is only a check, and the server refuses a request that names
/// something else. Each field stands alone:
///
/// | said by | repository | environment | `environment_from_token` |
/// |---|---|---|---|
/// | nothing | "" | "" | true |
/// | `--repo X`, else `SERAF_REPO` | X | as below | as below |
/// | `--env E`, else `SERAF_ENV` | as above | E | false |
/// | `--no-env` (beats `SERAF_ENV`) | as above | "" | false |
///
/// `client.toml` and the CI platform's variables are not used.
///
/// # Errors
///
/// A usage error (exit 64) for a name that is not valid, naming where it came from.
pub fn job_context(flags: &Flags, env: &Env) -> Result<(RequestContext, Named), Failure> {
    let repository = flags
        .repo
        .clone()
        .map(|v| (v, Source::Flag("--repo")))
        .or_else(|| {
            env.non_empty("SERAF_REPO")
                .map(|v| (v.to_owned(), Source::EnvVar("SERAF_REPO")))
        });
    let repository = repository
        .map(|(text, source)| {
            RepositorySlug::new(text.clone())
                .map(|slug| slug.to_string())
                .map_err(|e| messages::invalid_context("repository", &text, source, &e))
        })
        .transpose()?;

    // `None`: not said (take it from the token); `Some(None)`: said to be none.
    let environment: Option<(Option<String>, Source)> = if flags.no_env {
        Some((None, Source::Flag("--no-env")))
    } else if let Some(v) = &flags.env {
        Some((Some(v.clone()), Source::Flag("--env")))
    } else {
        env.non_empty("SERAF_ENV")
            .map(|v| (Some(v.to_owned()), Source::EnvVar("SERAF_ENV")))
    };
    let environment = environment
        .map(|(text, source)| {
            text.map(|text| {
                EnvironmentName::new(text.clone())
                    .map(|name| name.to_string())
                    .map_err(|e| messages::invalid_context("environment", &text, source, &e))
            })
            .transpose()
        })
        .transpose()?;

    let wire = WireContext {
        repository: repository.clone().unwrap_or_default(),
        environment: environment.clone().flatten().unwrap_or_default(),
        environment_from_token: environment.is_none(),
    };
    let named = Named {
        repository,
        environment,
    };
    Ok((
        RequestContext {
            wire,
            words: JOB_CONTEXT_WORDS.to_owned(),
        },
        named,
    ))
}
