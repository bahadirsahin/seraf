//! Getting ready to talk to the server: configuration, credentials, trust and context.
//!
//! The checks that need no network come first, so that a missing enrollment (C1), loose
//! permissions (C4, C5) and an expired certificate (C2) are reported before any
//! connection is made.
//!
//! A command signs in as a [`Machine`] with the certificate of this machine, or as a [`Job`]
//! with the token of a CI job; [`Access`] is one of the two. The two share nothing that could
//! put a certificate and a token on one connection: a [`Machine`] has a key and no token
//! source, a [`Job`] has a token source and no key.

use std::path::PathBuf;

use rustls_pki_types::UnixTime;
use seraf_pki::{CaCertificate, CertIdentity};

use seraf_proto::v1::GetStatusResponse;

use crate::Options;
use crate::cli::Cli;
use crate::client::{Link, RetryPolicy, Session, Target};
use crate::config::{CA_PEM, ClientConfig, resolve_dir};
use crate::context::{self, RequestContext, Resolved};
use crate::credentials::{self, load_ca_bundle};
use crate::env::Env;
use crate::exit::Failure;
use crate::messages::{self, CallInfo, SignedIn};
use crate::signin::{self, Choice, Method, Named};
use crate::tls::Trust;
use crate::token::{TokenFrom, TokenSource};

/// Everything a command needs before it connects, as a machine with a certificate.
pub struct Machine {
    /// The configuration directory.
    pub dir: PathBuf,
    /// `client.toml`.
    pub config: ClientConfig,
    /// What the certificate says.
    pub identity: CertIdentity,
    /// The CA certificates of `ca.pem`.
    pub ca: Vec<CaCertificate>,
    /// The repository and environment, with sources.
    pub resolved: Resolved,
    /// C3, if the certificate is due for renewal: to print on standard error.
    pub warning: Option<String>,
    link: Link,
}

impl Machine {
    /// Reads the directory and checks it, at time `now`.
    ///
    /// # Errors
    ///
    /// C1, C2, C4, C5, C6 and the file errors; usage errors for an invalid context.
    pub fn load(cli: &Cli, env: &Env, now: UnixTime, detect: bool) -> Result<Self, Failure> {
        let dir = resolve_dir(cli.config_dir.as_deref(), env);
        crate::trust::check_dir(&dir)?;
        let config = ClientConfig::load(&dir)?;
        let credentials = credentials::load(&dir, now)?;
        let warning = credentials
            .renewal_due(now)
            .then(|| messages::renewal_due(credentials.not_after()));
        let identity = credentials.identity;
        let bundle = load_ca_bundle(&dir)?;
        let (chain, key) = credentials.into_tls();
        let target = Target {
            server: config.server.clone(),
            config_path: config.path.clone(),
            ca_path: dir.join(CA_PEM),
        };
        let link = Link::machine(target, bundle.roots, chain, key).map_err(|_| {
            messages::credentials_damaged(&dir.join(crate::config::CREDENTIALS_PEM))
        })?;
        let resolved = context::resolve(&cli.context_flags(), env, &config.defaults(), detect)?;
        Ok(Self {
            dir,
            config,
            identity,
            ca: bundle.certificates,
            resolved,
            warning,
            link,
        })
    }

    /// The context a request needs.
    ///
    /// # Errors
    ///
    /// C7 when no repository was found.
    pub fn context(&self) -> Result<RequestContext, Failure> {
        self.resolved
            .require(&self.config.path)
            .map(|context| RequestContext::from(&context))
    }

    /// What messages quote about this machine.
    #[must_use]
    pub fn call_info(&self) -> CallInfo {
        CallInfo {
            identity: Some(self.identity.id.to_string()),
            cert_not_after: Some(
                i64::try_from(self.identity.validity.not_after.as_secs()).unwrap_or(i64::MAX),
            ),
            ..CallInfo::default()
        }
    }

    /// Connects, with retries for failures to connect.
    ///
    /// # Errors
    ///
    /// The failure of the last attempt (C8 to C13, C27, C30, C31, C82).
    pub async fn connect(&self, policy: &RetryPolicy) -> Result<Session, Failure> {
        self.link.connect(policy, self.call_info()).await
    }
}

/// Everything a command needs before it connects, as a CI job with a token.
pub struct Job {
    target: Target,
    trust: Trust,
    source: TokenSource,
    from: TokenFrom,
    context: RequestContext,
    named: Named,
}

/// What a job reads its server and trust from.
const SERVER_VARIABLE: &str = "the variable SERAF_SERVER";

impl Job {
    /// Checks everything that needs no network, in this order: the server and its pin, the
    /// names of the repository and environment, the source of the token. No file with a
    /// private key is looked at, and no network is touched.
    ///
    /// `explicit` is whether `job-token` was asked for. Only then may the server and trust
    /// come from this machine's `client.toml` and `ca.pem`, when `SERAF_SERVER` and
    /// `SERAF_CA_PIN` are both unset.
    ///
    /// # Errors
    ///
    /// The usage errors and refusals of the job-token texts of [`crate::messages`].
    pub fn load(cli: &Cli, env: &Env, explicit: bool) -> Result<Self, Failure> {
        let (target, trust) = server_and_trust(cli, env, explicit)?;
        let (context, named) = signin::job_context(&cli.context_flags(), env)?;
        let source = TokenSource::choose(env)?;
        let from = source.from();
        Ok(Self {
            target,
            trust,
            source,
            from,
            context,
            named,
        })
    }

    /// The context a request needs: what was named, and the rest from the token.
    #[must_use]
    pub fn context(&self) -> RequestContext {
        self.context.clone()
    }

    /// Gets the token (the one network step before the server, in GitHub Actions), then
    /// connects. This consumes the job: the token exists in one place only, the header of the
    /// connection that is made, and what the commands still need comes back as [`Joined`].
    ///
    /// # Errors
    ///
    /// "cannot get a token from GitHub", and the errors of connecting.
    pub async fn connect(self, options: &Options) -> Result<(Session, Joined), Failure> {
        let Self {
            target,
            trust,
            source,
            from,
            named,
            ..
        } = self;
        let token = source.obtain(options).await?;
        let joined = Joined {
            target,
            from,
            named,
        };
        let link = Link::job(joined.target.clone(), trust, &token)
            .map_err(|_| messages::job_link_not_built(&joined.target.server.display()))?;
        let session = link.connect(&options.retry, joined.call_info()).await?;
        #[cfg(test)]
        let session = match options.issuer_retry {
            Some(timings) => session.with_issuer_retry(timings),
            None => session,
        };
        Ok((session, joined))
    }
}

/// What a job still needs after it has connected: where it went, where the token came from,
/// and what was named. The token and the trust are gone.
#[derive(Debug)]
pub struct Joined {
    target: Target,
    from: TokenFrom,
    named: Named,
}

impl Joined {
    /// What messages quote about this call.
    #[must_use]
    pub fn call_info(&self) -> CallInfo {
        CallInfo {
            signed_in: SignedIn::Job(self.from),
            ..CallInfo::default()
        }
    }

    /// Where the token comes from.
    #[must_use]
    pub fn token_from(&self) -> TokenFrom {
        self.from
    }

    /// `host:port` of the server.
    #[must_use]
    pub fn server(&self) -> String {
        self.target.server.display()
    }

    /// `GetStatus` has no context to check, so `status` compares what was named with what
    /// the server says the token holds, and a difference is the answer for a mismatch.
    ///
    /// # Errors
    ///
    /// The text for a token that is for another repository or environment, exit 3.
    pub fn check_named(&self, response: &GetStatusResponse) -> Result<(), Failure> {
        let Some(token) = &response.job_token else {
            return Ok(());
        };
        let repository_differs = self
            .named
            .repository
            .as_ref()
            .is_some_and(|r| *r != token.repository);
        let environment_differs = self
            .named
            .environment
            .as_ref()
            .is_some_and(|e| e.as_deref().unwrap_or_default() != token.environment);
        if repository_differs || environment_differs {
            Err(messages::for_reason(
                seraf_proto::Reason::ContextMismatch,
                &self.call_info(),
                "",
            ))
        } else {
            Ok(())
        }
    }
}

/// What is left of an [`Access`] after it has connected.
pub enum Linked {
    /// The machine, with its certificate and files.
    Machine(Box<Machine>),
    /// The job, without its token.
    Job(Joined),
}

/// The server and the trust of a job (section 1 of the design).
///
/// Both variables: those, and the configuration directory is not touched. One of them: an
/// error, never a mix with the files, because a token goes only to a server that the same
/// source vouches for. Neither, and `job-token` asked for: `client.toml` and every CA
/// certificate of `ca.pem`, so that a CA rollover keeps working. Anything else: the missing
/// variable is named.
pub(crate) fn server_and_trust(
    cli: &Cli,
    env: &Env,
    explicit: bool,
) -> Result<(Target, Trust), Failure> {
    match (env.non_empty("SERAF_SERVER"), env.non_empty("SERAF_CA_PIN")) {
        (Some(server), Some(pin)) => {
            let server = signin::parse_server(server)?;
            let pin = signin::parse_pin(pin)?;
            let target = Target {
                server,
                config_path: PathBuf::from(SERVER_VARIABLE),
                ca_path: PathBuf::from("SERAF_CA_PIN"),
            };
            Ok((target, Trust::Pin(pin)))
        }
        (Some(_), None) => Err(messages::job_setting_missing("SERAF_CA_PIN")),
        (None, Some(_)) => Err(messages::job_setting_missing("SERAF_SERVER")),
        (None, None) if !explicit => Err(messages::job_setting_missing("SERAF_SERVER")),
        (None, None) => {
            let dir = resolve_dir(cli.config_dir.as_deref(), env);
            let not_set = |failure: Failure| {
                // A missing directory or file is "not set"; any other refusal keeps its text.
                if failure == messages::not_enrolled(&dir) {
                    messages::job_setting_missing("SERAF_SERVER")
                } else {
                    failure
                }
            };
            crate::trust::check_dir(&dir).map_err(not_set)?;
            let config = ClientConfig::load(&dir).map_err(not_set)?;
            let bundle = load_ca_bundle(&dir).map_err(not_set)?;
            let target = Target {
                server: config.server,
                config_path: config.path,
                ca_path: dir.join(CA_PEM),
            };
            Ok((target, Trust::Bundle(bundle.roots)))
        }
    }
}

/// How a command is signed in.
pub enum Access {
    /// With the certificate of this machine.
    Machine(Box<Machine>),
    /// With the token of a CI job.
    Job(Box<Job>),
}

impl Access {
    /// Chooses the credential and checks all it can without the network. `auth` is the
    /// `--auth` flag.
    ///
    /// # Errors
    ///
    /// N1, and the errors of [`Machine::load`] and [`Job::load`]. In GitHub Actions a machine
    /// that is not enrolled gets the long "not enrolled" text.
    pub fn load(
        cli: &Cli,
        auth: Option<Method>,
        env: &Env,
        now: UnixTime,
        detect: bool,
    ) -> Result<Self, Failure> {
        let method = signin::method(auth, env)?;
        let dir = resolve_dir(cli.config_dir.as_deref(), env);
        match signin::choose(method, &dir, env) {
            Choice::Certificate => Ok(Self::Machine(Box::new(Machine::load(
                cli, env, now, detect,
            )?))),
            Choice::NotEnrolled => Machine::load(cli, env, now, detect)
                .map(|m| Self::Machine(Box::new(m)))
                .map_err(|failure| {
                    if env.get("GITHUB_ACTIONS") == Some("true")
                        && failure == messages::not_enrolled(&dir)
                    {
                        messages::not_enrolled_for_jobs(&dir)
                    } else {
                        failure
                    }
                }),
            Choice::JobToken { explicit } => {
                Ok(Self::Job(Box::new(Job::load(cli, env, explicit)?)))
            }
        }
    }

    /// The context a request needs.
    ///
    /// # Errors
    ///
    /// C7 when a machine found no repository.
    pub fn context(&self) -> Result<RequestContext, Failure> {
        match self {
            Self::Machine(m) => m.context(),
            Self::Job(j) => Ok(j.context()),
        }
    }

    /// Connects, with retries for failures to connect. A job first gets its token.
    ///
    /// # Errors
    ///
    /// The errors of getting the token and of connecting.
    pub async fn connect(self, options: &Options) -> Result<(Session, Linked), Failure> {
        match self {
            Self::Machine(m) => {
                let session = m.connect(&options.retry).await?;
                Ok((session, Linked::Machine(m)))
            }
            Self::Job(j) => {
                let (session, joined) = j.connect(options).await?;
                Ok((session, Linked::Job(joined)))
            }
        }
    }

    /// The warning to print before anything else, if there is one (C3).
    #[must_use]
    pub fn warning(&self) -> Option<&str> {
        match self {
            Self::Machine(m) => m.warning.as_deref(),
            Self::Job(_) => None,
        }
    }
}
