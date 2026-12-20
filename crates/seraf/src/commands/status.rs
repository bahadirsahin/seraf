//! `seraf status`: the server, both versions and the identity; the certificate's key
//! type, expiry and renewal date; the CA pins and the rules; and the context with where
//! each part came from.
//!
//! It asks the server (`GetStatus`) but needs no repository: a missing one is shown as
//! "not set" instead of failing.
//!
//! Signed in with a job token, the certificate and the CA pins are replaced by the line
//! "signed in:" (the issuer and until when the token is valid), and the repository and
//! environment by one line "context:", both from what the server says the token holds.

use std::fmt::Write as _;

use seraf_pki::ClientKeyAlgorithm;
use seraf_proto::v1::{CertificateState, GetStatusResponse, IdentityKind};
use seraf_proto::{API_PACKAGE, API_REVISION};

use super::{Ctx, prepare};
use crate::cli::StatusArgs;
use crate::context::Resolved;
use crate::exit::Failure;
use crate::messages::{self, clean};
use crate::session::Linked;

/// What the answer and the local files say, ready to print.
#[derive(Debug)]
pub struct StatusView<'a> {
    /// `host:port`.
    pub server: String,
    /// The server's release version, from its response headers.
    pub server_version: Option<String>,
    /// The server's answer.
    pub response: &'a GetStatusResponse,
    /// The key algorithm of the local certificate.
    pub key: ClientKeyAlgorithm,
    /// When the local certificate was issued, Unix seconds.
    pub not_before: i64,
    /// When it expires, Unix seconds.
    pub not_after: i64,
    /// The pins of the CAs in `ca.pem`.
    pub pins: Vec<String>,
    /// The context.
    pub context: &'a Resolved,
}

/// What the answer says about a job's token, ready to print.
#[derive(Debug)]
pub struct JobStatusView<'a> {
    /// `host:port`.
    pub server: String,
    /// The server's release version, from its response headers.
    pub server_version: Option<String>,
    /// The server's answer.
    pub response: &'a GetStatusResponse,
}

/// Asks the server and prints the report.
///
/// # Errors
///
/// Every error of connecting and asking, and a failed write. A job that named a repository or
/// environment other than the token's gets the report first and then the text for a mismatch.
pub async fn run(ctx: &mut Ctx<'_>, args: &StatusArgs) -> Result<(), Failure> {
    let access = prepare(ctx, args.auth.auth)?;
    let (session, linked) = access.connect(ctx.options).await?;
    let (response, server_version) = session.status().await?;
    let text = match &linked {
        Linked::Machine(prepared) => {
            let validity = prepared.identity.validity;
            let secs = |t: seraf_pki::UnixTime| i64::try_from(t.as_secs()).unwrap_or(i64::MAX);
            render(&StatusView {
                server: prepared.config.server.display(),
                server_version,
                response: &response,
                key: prepared.identity.algorithm,
                not_before: secs(validity.not_before),
                not_after: secs(validity.not_after),
                pins: prepared.ca.iter().map(|c| c.pin().to_string()).collect(),
                context: &prepared.resolved,
            })
        }
        Linked::Job(job) => render_job(&JobStatusView {
            server: job.server(),
            server_version,
            response: &response,
        }),
    };
    ctx.out
        .write_all(text.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))?;
    match &linked {
        Linked::Machine(_) => Ok(()),
        // `GetStatus` has no context to check, so it is checked here.
        Linked::Job(job) => job.check_named(&response),
    }
}

fn key_name(key: ClientKeyAlgorithm) -> &'static str {
    match key {
        ClientKeyAlgorithm::P384 => "P-384",
        ClientKeyAlgorithm::P256 => "P-256",
    }
}

fn state_name(state: i32) -> &'static str {
    match CertificateState::try_from(state) {
        Ok(CertificateState::Current) => "current",
        Ok(CertificateState::Previous) => "previous (replaced by a renewal)",
        _ => "unknown",
    }
}

fn kind_name(kind: i32) -> &'static str {
    match IdentityKind::try_from(kind) {
        Ok(IdentityKind::Runner) => "runner",
        Ok(IdentityKind::Personal) => "personal",
        Ok(IdentityKind::Job) => "job",
        _ => "unknown",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The lines every report starts with: the server, the versions and the identity.
fn head(out: &mut String, server: &str, server_version: Option<&str>, r: &GetStatusResponse) {
    let mut line = |label: &str, text: String| {
        let _ = writeln!(out, "{label:<13}{text}");
    };
    line("server:", server.to_owned());
    line(
        "versions:",
        format!(
            "seraf {} (API {API_PACKAGE}, revision {API_REVISION}); serafd {} (revision {})",
            env!("CARGO_PKG_VERSION"),
            server_version.map_or_else(|| clean(&r.server_version, 40), |v| clean(v, 40)),
            r.api_revision,
        ),
    );
    match &r.identity {
        Some(i) => line(
            "identity:",
            format!(
                "{} ({}, id {})",
                clean(&i.name, 80),
                kind_name(i.kind),
                clean(&i.id, 40)
            ),
        ),
        None => line("identity:", "unknown".to_owned()),
    }
}

/// The lines of the rules.
fn rules(out: &mut String, r: &GetStatusResponse) {
    let mut line = |label: &str, text: String| {
        let _ = writeln!(out, "{label:<13}{text}");
    };
    if r.rules.is_empty() {
        line("rules:", "none".to_owned());
    }
    for (n, rule) in r.rules.iter().enumerate() {
        line(if n == 0 { "rules:" } else { "" }, clean(rule, 200));
    }
}

/// The report of a job as text.
#[must_use]
pub fn render_job(view: &JobStatusView<'_>) -> String {
    let r = view.response;
    let mut out = String::new();
    head(&mut out, &view.server, view.server_version.as_deref(), r);
    let (signed_in, context) = match &r.job_token {
        Some(t) => (
            format!(
                "with this job's token (issuer {}, valid until {})",
                clean(&t.issuer, 40),
                messages::date(t.valid_until)
            ),
            if t.environment.is_empty() {
                format!(
                    "{}, no environment (from the token)",
                    clean(&t.repository, 80)
                )
            } else {
                format!(
                    "{}, environment {} (from the token)",
                    clean(&t.repository, 80),
                    clean(&t.environment, 80)
                )
            },
        ),
        None => ("unknown".to_owned(), "unknown".to_owned()),
    };
    let _ = writeln!(out, "{:<13}{signed_in}", "signed in:");
    let _ = writeln!(out, "{:<13}{context}", "context:");
    rules(&mut out, r);
    out
}

/// The report as text.
#[must_use]
pub fn render(view: &StatusView<'_>) -> String {
    let r = view.response;
    let mut out = String::new();
    head(&mut out, &view.server, view.server_version.as_deref(), r);
    let mut line = |label: &str, text: String| {
        let _ = writeln!(out, "{label:<13}{text}");
    };
    // Renewal is due when under a third of the lifetime is left.
    let lifetime = (view.not_after - view.not_before).max(0);
    let renew_from = view.not_after - lifetime / 3;
    line(
        "certificate:",
        format!(
            "{}, serial {}, {}, expires {}, renewal due from {}",
            key_name(view.key),
            hex(&r.certificate_serial),
            state_name(r.certificate_state),
            messages::date(view.not_after),
            messages::date(renew_from),
        ),
    );
    if view.pins.is_empty() {
        line("CA pins:", "none".to_owned());
    }
    for (n, pin) in view.pins.iter().enumerate() {
        line(if n == 0 { "CA pins:" } else { "" }, pin.clone());
    }
    if r.rules.is_empty() {
        line("rules:", "none".to_owned());
    }
    for (n, rule) in r.rules.iter().enumerate() {
        line(if n == 0 { "rules:" } else { "" }, clean(rule, 200));
    }
    let repository = match &view.context.repository.value {
        Some(v) => format!("{v} (from {})", view.context.repository.source),
        None => format!("not set ({})", view.context.repository.source),
    };
    let environment = match &view.context.environment.value {
        Some(v) => format!("{v} (from {})", view.context.environment.source),
        None => format!("none ({})", view.context.environment.source),
    };
    line("repository:", repository);
    line("environment:", environment);
    out
}

#[cfg(test)]
mod tests {
    use seraf_core::{EnvironmentName, RepositorySlug};
    use seraf_proto::v1::Identity;

    use super::*;
    use crate::context::{Field, Source};

    fn response() -> GetStatusResponse {
        GetStatusResponse {
            identity: Some(Identity {
                id: "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".into(),
                kind: IdentityKind::Runner as i32,
                name: "runner-1".into(),
                enrolled_at: 0,
                expires_at: None,
            }),
            rules: vec!["web/*".into(), "global".into()],
            certificate_serial: vec![0xab, 0x01],
            certificate_state: CertificateState::Current as i32,
            certificate_not_after: 0,
            server_version: "9.9.9".into(),
            api_revision: 1,
            job_token: None,
        }
    }

    fn context(repo: Option<&str>, env: Option<&str>) -> Resolved {
        Resolved {
            repository: Field {
                value: repo.map(|r| RepositorySlug::new(r).unwrap()),
                source: if repo.is_some() {
                    Source::EnvVar("SERAF_REPO")
                } else {
                    Source::Unset
                },
            },
            environment: Field {
                value: env.map(|e| EnvironmentName::new(e).unwrap()),
                source: if env.is_some() {
                    Source::Flag("--env")
                } else {
                    Source::Flag("--no-env")
                },
            },
        }
    }

    // Test 64.
    #[test]
    fn the_report() {
        let response = response();
        let ctx = context(Some("web"), None);
        let text = render(&StatusView {
            server: "ci.example.org:8443".into(),
            server_version: Some("0.4.0".into()),
            response: &response,
            key: ClientKeyAlgorithm::P384,
            // A 30-day certificate: renewal from day 20.
            not_before: 1_800_000_000,
            not_after: 1_800_000_000 + 30 * 86_400,
            pins: vec!["sha256:aa".into(), "sha256:bb".into()],
            context: &ctx,
        });
        let expected = format!(
            "\
server:      ci.example.org:8443
versions:    seraf {} (API seraf.v1, revision 1); serafd 0.4.0 (revision 1)
identity:    runner-1 (runner, id 0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d)
certificate: P-384, serial ab01, current, expires 2027-02-14 08:00 UTC, renewal due from 2027-02-04 08:00 UTC
CA pins:     sha256:aa
             sha256:bb
rules:       web/*
             global
repository:  web (from variable SERAF_REPO)
environment: none (flag --no-env)
",
            env!("CARGO_PKG_VERSION")
        );
        assert!(
            text == expected,
            "the status report does not match its fixture"
        );
    }

    #[test]
    fn unset_parts_are_said_so() {
        let mut response = response();
        response.rules.clear();
        response.identity = None;
        response.certificate_state = CertificateState::Previous as i32;
        let ctx = context(None, Some("production"));
        let text = render(&StatusView {
            server: "[::1]:8443".into(),
            server_version: None,
            response: &response,
            key: ClientKeyAlgorithm::P256,
            not_before: 0,
            not_after: 300,
            pins: Vec::new(),
            context: &ctx,
        });
        assert!(text.contains("identity:    unknown"));
        assert!(text.contains("serafd 9.9.9"));
        assert!(text.contains("P-256"));
        assert!(text.contains("previous (replaced by a renewal)"));
        assert!(text.contains("CA pins:     none"));
        assert!(text.contains("rules:       none"));
        assert!(text.contains("repository:  not set (not set)"));
        assert!(text.contains("environment: production (from flag --env)"));
    }
}
