//! Finding the repository and environment (ADR 0017, ADR 0019 B5).
//!
//! Order, from the weakest to the strongest:
//!
//! 1. `client.toml` gives a whole context: repository and environment together.
//! 2. A detected platform preset replaces both. A preset that finds no environment means
//!    no environment, not the one in `client.toml`.
//! 3. `SERAF_REPO` and `SERAF_ENV` each replace one field.
//! 4. The flags `--repo`, `--env` and `--no-env` replace one field each.
//!
//! Every field records where it came from, for `seraf status`. A detected value is a
//! claim made by the job, not proof: it only chooses among what the server's rules
//! already allow (ADR 0017).
//!
//! Values are validated only when they win, so a flag can replace a value from the
//! environment that would not have been valid.

use std::fmt;

use seraf_core::{Context, EnvironmentName, RepositorySlug};
use seraf_proto::v1::Context as WireContext;

use crate::env::Env;
use crate::exit::Failure;
use crate::messages;

/// Where a value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A command-line flag.
    Flag(&'static str),
    /// A `SERAF_*` variable.
    EnvVar(&'static str),
    /// A platform preset reading `var`.
    Preset {
        /// The platform.
        platform: &'static str,
        /// The variable the platform sets.
        var: &'static str,
    },
    /// The preset matched but its variable was not set or empty.
    PresetNone(&'static str),
    /// `client.toml`.
    ClientToml,
    /// Nothing gave a value.
    Unset,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Flag(flag) => write!(f, "flag {flag}"),
            Source::EnvVar(var) => write!(f, "variable {var}"),
            Source::Preset { platform, var } => write!(f, "{platform} ({var})"),
            Source::PresetNone(platform) => write!(f, "{platform} (sets none)"),
            Source::ClientToml => f.write_str("client.toml"),
            Source::Unset => f.write_str("not set"),
        }
    }
}

/// One field of the context with its source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field<T> {
    /// The value, if any.
    pub value: Option<T>,
    /// Where it came from.
    pub source: Source,
}

/// The context `seraf` found, with sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The repository.
    pub repository: Field<RepositorySlug>,
    /// The environment.
    pub environment: Field<EnvironmentName>,
}

impl Resolved {
    /// The context a request needs, or C7 if no repository was found.
    ///
    /// # Errors
    ///
    /// C7, with exit code 64.
    pub fn require(&self, config_path: &std::path::Path) -> Result<Context, Failure> {
        let repository = self
            .repository
            .value
            .clone()
            .ok_or_else(|| messages::no_repository(config_path))?;
        Ok(Context {
            repository,
            environment: self.environment.value.clone(),
        })
    }
}

/// The context of one request: the message that goes on the wire, and the words that
/// error texts quote. They are kept apart so that a credential that names no repository
/// can still say what it asked for, without the texts having to rebuild it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestContext {
    /// The proto message.
    pub wire: WireContext,
    /// The context as the texts say it, e.g. "repository `web-app` (no environment)".
    pub words: String,
}

impl From<&Context> for RequestContext {
    fn from(context: &Context) -> Self {
        Self {
            wire: WireContext {
                repository: context.repository.to_string(),
                environment: context
                    .environment
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                environment_from_token: false,
            },
            words: context.to_string(),
        }
    }
}

/// What the command line said.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// `--repo`.
    pub repo: Option<String>,
    /// `--env`.
    pub env: Option<String>,
    /// `--no-env`: the environment is none.
    pub no_env: bool,
}

/// What `client.toml` holds, as the context's first layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Defaults {
    /// The default repository.
    pub repository: Option<RepositorySlug>,
    /// The default environment.
    pub environment: Option<EnvironmentName>,
}

/// A CI platform whose built-in variables give a context (ADR 0017).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// Bitbucket Pipelines.
    BitbucketPipelines,
    /// GitHub Actions.
    GitHubActions,
}

impl Preset {
    const fn name(self) -> &'static str {
        match self {
            Preset::BitbucketPipelines => "Bitbucket Pipelines",
            Preset::GitHubActions => "GitHub Actions",
        }
    }

    const fn repository_var(self) -> &'static str {
        match self {
            Preset::BitbucketPipelines => "BITBUCKET_REPO_SLUG",
            Preset::GitHubActions => "GITHUB_REPOSITORY",
        }
    }

    const fn environment_var(self) -> Option<&'static str> {
        match self {
            Preset::BitbucketPipelines => Some("BITBUCKET_DEPLOYMENT_ENVIRONMENT"),
            // GitHub Actions sets no default variable with the job's environment name.
            Preset::GitHubActions => None,
        }
    }

    fn matches(self, env: &Env) -> bool {
        match self {
            Preset::BitbucketPipelines => env.non_empty("BITBUCKET_BUILD_NUMBER").is_some(),
            Preset::GitHubActions => env.get("GITHUB_ACTIONS") == Some("true"),
        }
    }

    /// The repository slug text from the platform's variable. For GitHub Actions that is
    /// the part of `owner/name` after the last `/`.
    fn repository_text(self, raw: &str) -> String {
        match self {
            Preset::BitbucketPipelines => raw.to_owned(),
            Preset::GitHubActions => raw.rsplit('/').next().unwrap_or(raw).to_owned(),
        }
    }
}

/// The preset the environment selects: the one whose marker is set. If both match, or
/// neither does, none.
#[must_use]
pub fn detect_preset(env: &Env) -> Option<Preset> {
    let bitbucket = Preset::BitbucketPipelines.matches(env);
    let github = Preset::GitHubActions.matches(env);
    match (bitbucket, github) {
        (true, false) => Some(Preset::BitbucketPipelines),
        (false, true) => Some(Preset::GitHubActions),
        _ => None,
    }
}

/// A raw value with its source, before validation.
type Raw = (Option<String>, Source);

/// Finds the context.
///
/// With `detect` false, platform presets are not used (`--no-detect` is not offered, but
/// tests and the library can turn detection off).
///
/// # Errors
///
/// A usage failure (exit 64) when the winning repository or environment is not a valid
/// name, naming where it came from.
pub fn resolve(
    flags: &Flags,
    env: &Env,
    defaults: &Defaults,
    detect: bool,
) -> Result<Resolved, Failure> {
    let mut repository: Raw = (
        defaults.repository.as_ref().map(ToString::to_string),
        if defaults.repository.is_some() {
            Source::ClientToml
        } else {
            Source::Unset
        },
    );
    let mut environment: Raw = (
        defaults.environment.as_ref().map(ToString::to_string),
        if defaults.environment.is_some() {
            Source::ClientToml
        } else {
            Source::Unset
        },
    );

    if let Some(preset) = detect.then(|| detect_preset(env)).flatten() {
        repository = from_preset(preset, preset.repository_var(), env, |raw| {
            preset.repository_text(raw)
        });
        environment = match preset.environment_var() {
            Some(var) => from_preset(preset, var, env, str::to_owned),
            None => (None, Source::PresetNone(preset.name())),
        };
    }

    if let Some(v) = env.non_empty("SERAF_REPO") {
        repository = (Some(v.to_owned()), Source::EnvVar("SERAF_REPO"));
    }
    if let Some(v) = env.non_empty("SERAF_ENV") {
        environment = (Some(v.to_owned()), Source::EnvVar("SERAF_ENV"));
    }

    if let Some(v) = &flags.repo {
        repository = (Some(v.clone()), Source::Flag("--repo"));
    }
    if let Some(v) = &flags.env {
        environment = (Some(v.clone()), Source::Flag("--env"));
    }
    if flags.no_env {
        environment = (None, Source::Flag("--no-env"));
    }

    Ok(Resolved {
        repository: validate(repository, "repository", RepositorySlug::new)?,
        environment: validate(environment, "environment", EnvironmentName::new)?,
    })
}

fn from_preset(preset: Preset, var: &'static str, env: &Env, map: impl Fn(&str) -> String) -> Raw {
    match env.non_empty(var) {
        Some(raw) => (
            Some(map(raw)),
            Source::Preset {
                platform: preset.name(),
                var,
            },
        ),
        None => (None, Source::PresetNone(preset.name())),
    }
}

fn validate<T>(
    (raw, source): Raw,
    what: &str,
    parse: impl Fn(String) -> Result<T, seraf_core::IdentifierError>,
) -> Result<Field<T>, Failure> {
    let value = match raw {
        None => None,
        Some(text) => Some(
            parse(text.clone()).map_err(|e| messages::invalid_context(what, &text, source, &e))?,
        ),
    };
    Ok(Field { value, source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit;

    fn repo(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn env_name(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn toml_defaults() -> Defaults {
        Defaults {
            repository: Some(repo("from-toml")),
            environment: Some(env_name("toml-env")),
        }
    }

    const BITBUCKET: [(&str, &str); 3] = [
        ("BITBUCKET_BUILD_NUMBER", "42"),
        ("BITBUCKET_REPO_SLUG", "web-app"),
        ("BITBUCKET_DEPLOYMENT_ENVIRONMENT", "production"),
    ];
    const GITHUB: [(&str, &str); 2] = [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_REPOSITORY", "someone/web-app"),
    ];

    fn resolved(flags: &Flags, pairs: &[(&str, &str)], defaults: &Defaults) -> Resolved {
        resolve(
            flags,
            &Env::from_pairs(pairs.iter().copied()),
            defaults,
            true,
        )
        .unwrap()
    }

    fn view(r: &Resolved) -> (Option<String>, Source, Option<String>, Source) {
        (
            r.repository.value.as_ref().map(ToString::to_string),
            r.repository.source,
            r.environment.value.as_ref().map(ToString::to_string),
            r.environment.source,
        )
    }

    // Test 60.
    #[test]
    fn client_toml_alone() {
        let r = resolved(&Flags::default(), &[], &toml_defaults());
        assert!(
            view(&r)
                == (
                    Some("from-toml".into()),
                    Source::ClientToml,
                    Some("toml-env".into()),
                    Source::ClientToml
                )
        );
    }

    #[test]
    fn nothing_gives_nothing() {
        let r = resolved(&Flags::default(), &[], &Defaults::default());
        assert!(view(&r) == (None, Source::Unset, None, Source::Unset));
        let err = r
            .require(std::path::Path::new("/c/client.toml"))
            .unwrap_err();
        assert!(err.code == exit::USAGE);
    }

    #[test]
    fn bitbucket_preset_replaces_client_toml_as_a_whole() {
        let r = resolved(&Flags::default(), &BITBUCKET, &toml_defaults());
        assert!(
            view(&r)
                == (
                    Some("web-app".into()),
                    Source::Preset {
                        platform: "Bitbucket Pipelines",
                        var: "BITBUCKET_REPO_SLUG"
                    },
                    Some("production".into()),
                    Source::Preset {
                        platform: "Bitbucket Pipelines",
                        var: "BITBUCKET_DEPLOYMENT_ENVIRONMENT"
                    },
                )
        );
    }

    #[test]
    fn a_preset_without_an_environment_means_no_environment() {
        // Bitbucket without a deployment environment.
        let pairs = [
            ("BITBUCKET_BUILD_NUMBER", "1"),
            ("BITBUCKET_REPO_SLUG", "web-app"),
        ];
        let r = resolved(&Flags::default(), &pairs, &toml_defaults());
        assert!(r.environment.value.is_none());
        assert!(r.environment.source == Source::PresetNone("Bitbucket Pipelines"));
        // GitHub Actions never gives one.
        let r = resolved(&Flags::default(), &GITHUB, &toml_defaults());
        assert!(r.environment.value.is_none());
        assert!(r.environment.source == Source::PresetNone("GitHub Actions"));
    }

    #[test]
    fn github_uses_the_part_after_the_slash() {
        let r = resolved(&Flags::default(), &GITHUB, &toml_defaults());
        assert!(r.repository.value == Some(repo("web-app")));
        assert!(
            r.repository.source
                == Source::Preset {
                    platform: "GitHub Actions",
                    var: "GITHUB_REPOSITORY"
                }
        );
        // The last slash counts.
        let pairs = [("GITHUB_ACTIONS", "true"), ("GITHUB_REPOSITORY", "a/b/c")];
        assert!(
            resolved(&Flags::default(), &pairs, &Defaults::default())
                .repository
                .value
                == Some(repo("c"))
        );
        // No slash: the whole value.
        let pairs = [("GITHUB_ACTIONS", "true"), ("GITHUB_REPOSITORY", "solo")];
        assert!(
            resolved(&Flags::default(), &pairs, &Defaults::default())
                .repository
                .value
                == Some(repo("solo"))
        );
    }

    #[test]
    fn both_presets_or_neither_means_no_preset() {
        let both: Vec<(&str, &str)> = BITBUCKET.iter().chain(GITHUB.iter()).copied().collect();
        assert!(detect_preset(&Env::from_pairs(both.iter().copied())).is_none());
        let r = resolved(&Flags::default(), &both, &toml_defaults());
        assert!(r.repository.source == Source::ClientToml);
        assert!(r.repository.value == Some(repo("from-toml")));

        assert!(detect_preset(&Env::default()).is_none());
        // `GITHUB_ACTIONS` must be exactly `true`.
        let pairs = [("GITHUB_ACTIONS", "false"), ("GITHUB_REPOSITORY", "a/b")];
        assert!(detect_preset(&Env::from_pairs(pairs.iter().copied())).is_none());
        // An empty marker is no marker.
        let pairs = [("BITBUCKET_BUILD_NUMBER", "")];
        assert!(detect_preset(&Env::from_pairs(pairs.iter().copied())).is_none());
    }

    #[test]
    fn seraf_variables_override_single_fields() {
        let mut pairs = BITBUCKET.to_vec();
        pairs.push(("SERAF_REPO", "other-app"));
        let r = resolved(&Flags::default(), &pairs, &toml_defaults());
        assert!(r.repository.value == Some(repo("other-app")));
        assert!(r.repository.source == Source::EnvVar("SERAF_REPO"));
        // The environment still comes from the preset.
        assert!(r.environment.value == Some(env_name("production")));

        let pairs = [("SERAF_ENV", "staging")];
        let r = resolved(&Flags::default(), &pairs, &toml_defaults());
        assert!(r.repository.source == Source::ClientToml);
        assert!(r.environment.value == Some(env_name("staging")));
        assert!(r.environment.source == Source::EnvVar("SERAF_ENV"));
    }

    #[test]
    fn flags_override_everything() {
        let mut pairs = BITBUCKET.to_vec();
        pairs.push(("SERAF_REPO", "other-app"));
        pairs.push(("SERAF_ENV", "staging"));
        let flags = Flags {
            repo: Some("flag-app".into()),
            env: Some("flag-env".into()),
            no_env: false,
        };
        let r = resolved(&flags, &pairs, &toml_defaults());
        assert!(
            view(&r)
                == (
                    Some("flag-app".into()),
                    Source::Flag("--repo"),
                    Some("flag-env".into()),
                    Source::Flag("--env")
                )
        );
    }

    #[test]
    fn no_env_removes_the_environment() {
        let mut pairs = BITBUCKET.to_vec();
        pairs.push(("SERAF_ENV", "staging"));
        let flags = Flags {
            no_env: true,
            ..Flags::default()
        };
        let r = resolved(&flags, &pairs, &toml_defaults());
        assert!(r.environment.value.is_none());
        assert!(r.environment.source == Source::Flag("--no-env"));
        // The repository is untouched.
        assert!(r.repository.value == Some(repo("web-app")));
        let context = r.require(std::path::Path::new("/c/client.toml")).unwrap();
        assert!(context.environment.is_none());
    }

    #[test]
    fn empty_variables_count_as_unset() {
        let pairs = [("SERAF_REPO", ""), ("SERAF_ENV", "")];
        let r = resolved(&Flags::default(), &pairs, &toml_defaults());
        assert!(r.repository.source == Source::ClientToml);
        assert!(r.environment.source == Source::ClientToml);
    }

    #[test]
    fn a_dot_github_slug_fails_validation() {
        let pairs = [
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_REPOSITORY", "someone/.github"),
        ];
        let err = resolve(
            &Flags::default(),
            &Env::from_pairs(pairs.iter().copied()),
            &Defaults::default(),
            true,
        )
        .unwrap_err();
        assert!(err.code == exit::USAGE);
        assert!(err.message.contains("GITHUB_REPOSITORY"));
        assert!(err.message.contains("--repo"));

        // A flag replaces it, so the bad value is never judged.
        let flags = Flags {
            repo: Some("fine".into()),
            ..Flags::default()
        };
        let r = resolve(
            &flags,
            &Env::from_pairs(pairs.iter().copied()),
            &Defaults::default(),
            true,
        )
        .unwrap();
        assert!(r.repository.value == Some(repo("fine")));
    }

    #[test]
    fn invalid_flag_values_are_usage_errors() {
        for flags in [
            Flags {
                repo: Some("bad name".into()),
                ..Flags::default()
            },
            Flags {
                env: Some("-x".into()),
                ..Flags::default()
            },
        ] {
            let err = resolve(&flags, &Env::default(), &Defaults::default(), true).unwrap_err();
            assert!(err.code == exit::USAGE);
        }
    }

    #[test]
    fn detection_can_be_off() {
        let r = resolve(
            &Flags::default(),
            &Env::from_pairs(BITBUCKET.iter().copied()),
            &toml_defaults(),
            false,
        )
        .unwrap();
        assert!(r.repository.source == Source::ClientToml);
    }

    #[test]
    fn sources_read_well() {
        assert!(Source::Flag("--repo").to_string() == "flag --repo");
        assert!(Source::EnvVar("SERAF_ENV").to_string() == "variable SERAF_ENV");
        assert!(Source::ClientToml.to_string() == "client.toml");
        assert!(Source::Unset.to_string() == "not set");
    }
}
