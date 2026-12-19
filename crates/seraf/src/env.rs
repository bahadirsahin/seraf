//! A snapshot of the environment variables `seraf` reads.
//!
//! Taking a snapshot keeps the rest of the crate pure: context detection and the
//! configuration directory are functions of an [`Env`], so tests never touch the
//! process environment.

use std::collections::BTreeMap;

/// The variables `seraf` reads. Nothing else is copied out of the process environment.
pub const READ: [&str; 12] = [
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
];

/// The environment variables of a run, only those `seraf` reads.
///
/// `Debug` shows the names that are set and never the values.
#[derive(Clone, Default)]
pub struct Env(BTreeMap<String, String>);

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Env {
    /// The variables of [`READ`] from the current process. Values that are not valid
    /// UTF-8 are skipped.
    #[must_use]
    pub fn from_process() -> Self {
        Self(
            READ.iter()
                .filter_map(|k| Some(((*k).to_owned(), std::env::var_os(k)?.into_string().ok()?)))
                .collect(),
        )
    }

    /// An environment of exactly these pairs.
    #[must_use]
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self(
            pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        )
    }

    /// The value of `key`, if it is set (an empty value counts as set).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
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
        assert!(env.0.keys().all(|k| READ.contains(&k.as_str())));
    }
}
