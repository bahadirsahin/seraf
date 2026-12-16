//! Getting ready to talk to the server: configuration, credentials, trust and context.
//!
//! The checks that need no network come first, so that a missing enrollment (C1), loose
//! permissions (C4, C5) and an expired certificate (C2) are reported before any
//! connection is made.

use std::path::PathBuf;
use std::sync::Arc;

use rustls_pki_types::UnixTime;
use seraf_core::Context;
use seraf_pki::{CaCertificate, CertIdentity};

use crate::cli::Cli;
use crate::client::{self, RetryPolicy, Session, Target};
use crate::config::{CA_PEM, ClientConfig, resolve_dir};
use crate::context::{self, Resolved};
use crate::credentials::{self, load_ca_bundle};
use crate::env::Env;
use crate::exit::Failure;
use crate::messages::{self, CallInfo};

/// Everything a command needs before it connects.
pub struct Prepared {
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
    target: Target,
    tls: Arc<rustls::ClientConfig>,
}

impl Prepared {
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
        let tls = crate::tls::client_config(bundle.roots, Some((chain, key))).map_err(|_| {
            messages::credentials_damaged(&dir.join(crate::config::CREDENTIALS_PEM))
        })?;
        let resolved = context::resolve(&cli.context_flags(), env, &config.defaults(), detect)?;
        let target = Target {
            server: config.server.clone(),
            config_path: config.path.clone(),
            ca_path: dir.join(CA_PEM),
        };
        Ok(Self {
            dir,
            config,
            identity,
            ca: bundle.certificates,
            resolved,
            warning,
            target,
            tls,
        })
    }

    /// The context a request needs.
    ///
    /// # Errors
    ///
    /// C7 when no repository was found.
    pub fn context(&self) -> Result<Context, Failure> {
        self.resolved.require(&self.config.path)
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
    /// The failure of the last attempt (C8 to C13, C27, C30, C31).
    pub async fn connect(&self, policy: &RetryPolicy) -> Result<Session, Failure> {
        let channel = client::connect(&self.target, &self.tls, policy).await?;
        Ok(Session::new(
            channel,
            self.call_info(),
            self.target.server.display(),
        ))
    }
}
