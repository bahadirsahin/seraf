//! A snapshot of the environment variables `seraf` reads.
//!
//! Taking a snapshot keeps the rest of the crate pure: context detection and the
//! configuration directory are functions of an [`Env`], so tests never touch the
//! process environment.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

/// The variables `seraf` reads. Nothing else is copied out of the process environment.
pub const READ: [&str; 18] = [
    "SERAF_CONFIG_DIR",
    "SERAF_REPO",
    "SERAF_ENV",
    "XDG_CONFIG_HOME",
    "HOME",
    "BITBUCKET_BUILD_NUMBER",
    "BITBUCKET_REPO_SLUG",
    "BITBUCKET_DEPLOYMENT_ENVIRONMENT",
    "GITHUB_ACTIONS",
    "GITHUB_REPOSITORY",
    // Where `seraf run` puts the files of File values (ADR 0026).
    "XDG_RUNTIME_DIR",
    "TMPDIR",
    // Signing in with a job token (M6 step 8). None of these is a secret.
    "SERAF_AUTH",
    "SERAF_SERVER",
    "SERAF_CA_PIN",
    "SERAF_AUDIENCE",
    "SERAF_ID_TOKEN_FILE",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
];

/// The two variables that hold a secret: the job's token and GitHub's request token. They are
/// never copied into an [`Env`]; [`Env::secret`] reads the process when asked.
pub const SECRET: [&str; 2] = ["SERAF_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"];

/// Variables whose value is converted lossily when it is not UTF-8, so that a damaged value
/// is refused as a wrong value instead of being taken as not set (`SERAF_AUTH` must not
/// become `auto`).
const LOSSY: [&str; 6] = [
    "SERAF_AUTH",
    "SERAF_SERVER",
    "SERAF_CA_PIN",
    "SERAF_AUDIENCE",
    "SERAF_ID_TOKEN_FILE",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
];

/// The environment variables of a run, only those `seraf` reads.
///
/// `Debug` shows the names that are set and never the values.
#[derive(Clone, Default)]
pub struct Env {
    vars: BTreeMap<String, String>,
    /// Whether [`SECRET`] names are read from the process (the real thing) or from `vars`
    /// (a fixed map, for tests).
    process: bool,
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.vars.keys()).finish()
    }
}

impl Env {
    /// The variables of [`READ`] from the current process. Values that are not valid
    /// UTF-8 are skipped, except for the variables of the job token, which are converted
    /// lossily. The [`SECRET`] variables are not copied: [`Env::secret`] reads them.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            vars: READ
                .iter()
                .filter_map(|k| {
                    let raw = std::env::var_os(k)?;
                    let text = match raw.into_string() {
                        Ok(text) => text,
                        Err(raw) if LOSSY.contains(k) => raw.to_string_lossy().into_owned(),
                        Err(_) => return None,
                    };
                    Some(((*k).to_owned(), text))
                })
                .collect(),
            process: true,
        }
    }

    /// An environment of exactly these pairs. The [`SECRET`] names, if given, are read back
    /// by [`Env::secret`] from here and not from the process.
    #[must_use]
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self {
            vars: pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            process: false,
        }
    }

    /// The value of `key`, if it is set (an empty value counts as set).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// The value of one of the [`SECRET`] variables, if it is set (an empty value counts as
    /// set). It is read from the process now and wiped when dropped, and never kept here.
    /// A value that is not valid UTF-8 is converted lossily, so that it is refused as a
    /// token and not taken as not set.
    #[must_use]
    pub fn secret(&self, name: &str) -> Option<Zeroizing<String>> {
        debug_assert!(SECRET.contains(&name), "not a secret variable");
        if self.process {
            let raw = std::env::var_os(name)?;
            Some(Zeroizing::new(
                raw.into_string()
                    .unwrap_or_else(|raw| raw.to_string_lossy().into_owned()),
            ))
        } else {
            self.vars.get(name).cloned().map(Zeroizing::new)
        }
    }

    /// The value of `key`, if it is set and not empty.
    #[must_use]
    pub fn non_empty(&self, key: &str) -> Option<&str> {
        self.get(key).filter(|v| !v.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_names_and_no_values() {
        let env = Env::from_pairs([("SERAF_REPO", "fixture-secret-text"), ("HOME", "/h")]);
        let text = format!("{env:?}");
        assert!(text.contains("SERAF_REPO") && text.contains("HOME"));
        assert!(!text.contains("fixture-secret-text") && !text.contains("/h\""));
    }

    #[test]
    fn only_the_variables_seraf_reads_are_kept() {
        let env = Env::from_process();
        assert!(env.vars.keys().all(|k| READ.contains(&k.as_str())));
        assert!(
            !env.vars.keys().any(|k| SECRET.contains(&k.as_str())),
            "a secret variable is never copied"
        );
    }
}
