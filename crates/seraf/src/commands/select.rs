//! What `run` and `export` share: which variables to fetch, what they may be called in
//! the environment, and the values in zeroizing buffers.
//!
//! `--only` names go to the server, so that only they are fetched; a name the server does
//! not show is an error (C20). `--prefix` is put before every name. Names that change how
//! the loader, shells and common language runtimes start are refused (C19) (ADR 0019).
//! That list cannot be complete: anyone who can write a variable that a job reads can
//! influence that job, so write access to variables must be granted accordingly.

use std::collections::BTreeSet;

use seraf_core::VariableName;
use seraf_proto::MAX_NAMES;
use tonic::Code;
use zeroize::Zeroizing;

use crate::client::Session;
use crate::context::RequestContext;
use crate::exit::Failure;
use crate::messages;
use crate::value::ValueKind;

/// Names that change how the loader, shells and common language runtimes start, or that
/// name a program that tools run for the user. Exact names. The list cannot be complete.
const REFUSED_NAMES: [&str; 45] = [
    // The loader and shells.
    "PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PROMPT_COMMAND",
    // Shell prompts.
    "PS0",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PROMPT",
    "PROMPT2",
    "PROMPT3",
    "PROMPT4",
    "RPROMPT",
    "RPROMPT2",
    // Language runtimes.
    "NODE_OPTIONS",
    "PERL5OPT",
    "PERL5LIB",
    "PERL5DB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONWARNINGS",
    "PYTHONHOME",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    // Git and ssh.
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    // Editors, pagers and helpers.
    "EDITOR",
    "VISUAL",
    "PAGER",
    "GIT_PAGER",
    "LESSOPEN",
    "LESSCLOSE",
];

/// More exact names, in a second list only to keep each one short.
const REFUSED_MORE: [&str; 4] = ["BROWSER", "GCONV_PATH", "HOSTALIASES", "ZDOTDIR"];

/// Names starting with these are refused too: the dynamic loader's, `git`'s configuration
/// through the environment (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, ...) and `seraf`'s own.
const REFUSED_PREFIXES: [&str; 4] = ["LD_", "DYLD_", "SERAF_", "GIT_CONFIG"];

/// Whether `name` may not be set in an environment or a shell (C19).
#[must_use]
pub fn is_refused(name: &str) -> bool {
    REFUSED_NAMES.contains(&name)
        || REFUSED_MORE.contains(&name)
        || REFUSED_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Which variables, and how they are named.
#[derive(Debug)]
pub struct Selection {
    /// The names asked for, sorted and without duplicates; empty means every variable the
    /// context shows.
    only: Vec<String>,
    /// Put before every name; may be empty.
    prefix: String,
}

impl Selection {
    /// Checks `--only` and `--prefix`.
    ///
    /// Everything that can be checked without the server is checked here, before any
    /// connection: bad names and prefixes, too many names, and a name that would be
    /// refused once the prefix is on it.
    ///
    /// # Errors
    ///
    /// C35 for a bad name, C52 for a bad prefix, C53 for too many names, C19 for a
    /// refused name.
    pub fn parse(only: &[String], prefix: Option<&str>) -> Result<Self, Failure> {
        let prefix = prefix.unwrap_or_default();
        let valid = prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !prefix.starts_with(|c: char| c.is_ascii_digit());
        if !valid {
            return Err(messages::bad_prefix(prefix));
        }
        let mut names = BTreeSet::new();
        for name in only {
            let parsed = VariableName::new(name.as_str())
                .map_err(|e| messages::invalid_variable_name(name, &e))?;
            names.insert(parsed.as_str().to_owned());
        }
        if names.len() > MAX_NAMES {
            return Err(messages::too_many_only(names.len(), MAX_NAMES));
        }
        let selection = Self {
            only: names.into_iter().collect(),
            prefix: prefix.to_owned(),
        };
        // Known names are checked now; the others when they arrive.
        for name in &selection.only {
            selection.check_allowed(name)?;
        }
        Ok(selection)
    }

    /// The name in the environment (or the shell) for the variable `name`.
    #[must_use]
    pub fn env_name(&self, name: &str) -> String {
        format!("{}{name}", self.prefix)
    }

    /// Refuses `name` if its name in the environment is one that is not allowed.
    ///
    /// # Errors
    ///
    /// C19.
    pub fn check_allowed(&self, name: &str) -> Result<(), Failure> {
        let env_name = self.env_name(name);
        if is_refused(&env_name) {
            return Err(messages::refused_name(&env_name));
        }
        Ok(())
    }

    /// Whether `--only` named the variables, as opposed to every variable of the context.
    #[must_use]
    pub fn names_given(&self) -> bool {
        !self.only.is_empty()
    }

    /// The names `--only` gave, sorted, without the prefix.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.only
    }

    fn wants(&self, name: &str) -> bool {
        self.only.is_empty() || self.only.iter().any(|n| n == name)
    }
}

/// A variable that was fetched: its name in the environment and its value.
///
/// There is no `Debug`: the value must never reach a log or an assertion message.
pub struct Fetched {
    /// The name with the prefix.
    pub name: String,
    /// The value, zeroized when dropped.
    pub value: Zeroizing<String>,
    /// Whether the variable is secured.
    pub secured: bool,
    /// The format the server reported. For a File, `value` is the stored base64 text.
    pub format: ValueKind,
    /// The name as the server knows it, without the prefix.
    pub source: String,
    /// The file name of a File value, as the server sent it. Never a path: `run` uses only its
    /// checked extension.
    pub file_name: Option<String>,
}

/// Fetches the selected variables, sorted by name.
///
/// With `include_secured` false the server leaves secured variables out. A name from
/// `--only` that is missing is C20, except that a name left out only because it is
/// secured is not missing: it is left out like the others (`export` without
/// `--include-secured`).
///
/// # Errors
///
/// Every error of asking, and C20.
pub async fn fetch(
    session: &Session,
    context: &RequestContext,
    selection: &Selection,
    include_secured: bool,
) -> Result<Vec<Fetched>, Failure> {
    let answer = session
        .list_variables(context, &selection.only, include_secured)
        .await?;
    let mut found = Vec::with_capacity(answer.len());
    for mut variable in answer {
        // One zeroizing owner for the value; the message is dropped (and wiped) here.
        let value = Zeroizing::new(std::mem::take(&mut variable.value));
        let name = std::mem::take(&mut variable.name);
        // Only what was asked for, whatever the server sends; and no secured value that
        // was not asked for.
        if !selection.wants(&name) || (variable.secured && !include_secured) {
            continue;
        }
        if VariableName::new(name.as_str()).is_err() {
            return Err(messages::unknown_reason(
                Code::Internal,
                "the answer holds a name that is not valid",
            ));
        }
        let format = ValueKind::from_wire(variable.format);
        let file_name = variable.file_name.take();
        found.push((name, value, variable.secured, format, file_name));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.dedup_by(|a, b| a.0 == b.0);

    let mut missing: Vec<String> = selection
        .only
        .iter()
        .filter(|n| !found.iter().any(|(name, ..)| name == *n))
        .cloned()
        .collect();
    if !missing.is_empty() && !include_secured {
        // Secured names are hidden when they are not asked for: tell them from names that
        // do not exist, without fetching any value.
        let infos = session.list_names(context).await?.infos;
        missing.retain(|n| !infos.iter().any(|i| i.secured && &i.name == n));
    }
    if !missing.is_empty() {
        return Err(messages::only_names_missing(&context.words, &missing));
    }
    Ok(found
        .into_iter()
        .map(|(name, value, secured, format, file_name)| Fetched {
            name: selection.env_name(&name),
            value,
            secured,
            format,
            source: name,
            file_name,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit;

    fn only(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn the_refused_names_are_the_adr_list() {
        for name in [
            "PATH",
            "IFS",
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "PROMPT_COMMAND",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "SERAF_CONFIG_DIR",
            "SERAF_REPO",
        ] {
            assert!(is_refused(name), "a name that must be refused is allowed");
        }
        for name in [
            "PATHS",
            "MY_PATH",
            "ENVIRONMENT",
            "LDFLAGS",
            "LD",
            "DYLD",
            "SERAF",
            "CRED_1",
            "HOME",
            "path",
        ] {
            assert!(!is_refused(name), "a harmless name is refused");
        }
    }

    #[test]
    fn the_list_covers_prompts_runtimes_git_and_helpers() {
        for name in [
            "PS0",
            "PS1",
            "RPROMPT2",
            "NODE_OPTIONS",
            "PERL5OPT",
            "PYTHONPATH",
            "_JAVA_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "GIT_SSH_COMMAND",
            "GIT_ASKPASS",
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_GLOBAL",
            "EDITOR",
            "PAGER",
            "LESSOPEN",
            "BROWSER",
            "ZDOTDIR",
            "HOSTALIASES",
        ] {
            assert!(is_refused(name), "a name that must be refused is allowed");
        }
        for name in [
            "GIT_CONFI",
            "GITHUB_TOKEN",
            "EDITORS",
            "PS",
            "PYTHONUNBUFFERED",
        ] {
            assert!(!is_refused(name), "a harmless name is refused");
        }
    }

    #[test]
    fn a_refused_name_is_found_before_connecting() {
        let err = Selection::parse(&only(&["CRED_1", "LD_PRELOAD"]), None).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("`LD_PRELOAD` cannot be set by seraf"));
        assert!(err.message.contains("--prefix"));
    }

    #[test]
    fn the_prefix_is_part_of_the_name_that_is_checked() {
        // A prefix gets a refused name out of the way...
        assert!(Selection::parse(&only(&["PATH"]), Some("CI_")).is_ok());
        // ... and makes a harmless one refused.
        let err = Selection::parse(&only(&["PRELOAD"]), Some("LD_")).unwrap_err();
        assert!(err.message.contains("`LD_PRELOAD`"));
        assert!(Selection::parse(&only(&["X"]), Some("SERAF_")).is_err());
    }

    #[test]
    fn a_bad_prefix_is_a_usage_error() {
        for prefix in ["1X", "A-B", "a b", "x=", "é", "A\n", "$(x)"] {
            let err = Selection::parse(&[], Some(prefix)).unwrap_err();
            assert!(err.code == exit::USAGE, "a bad prefix is a usage error");
        }
        for prefix in ["", "CI_", "_x", "a1"] {
            assert!(Selection::parse(&[], Some(prefix)).is_ok());
        }
    }

    #[test]
    fn names_are_checked_sorted_and_counted() {
        let selection = Selection::parse(&only(&["B", "A", "B"]), Some("P_")).unwrap();
        assert!(selection.only == ["A", "B"]);
        assert!(selection.env_name("A") == "P_A");
        assert!(selection.wants("A") && !selection.wants("C"));
        assert!(Selection::parse(&[], None).unwrap().wants("anything"));

        for bad in ["", "1A", "A-B", "A B"] {
            let err = Selection::parse(&only(&[bad]), None).unwrap_err();
            assert!(err.code == exit::USAGE);
            assert!(err.message.contains("is not valid"));
        }

        let many: Vec<String> = (0..=MAX_NAMES).map(|i| format!("N{i}")).collect();
        let err = Selection::parse(&many, None).unwrap_err();
        assert!(err.code == exit::USAGE);
        assert!(err.message.contains("at most 256"));
        assert!(Selection::parse(&many[..MAX_NAMES], None).is_ok());
    }
}
