//! Access rules and how they are evaluated (ADR 0019, "Access rules" and
//! "Protected environments"). Pure: no database, no clock.
//!
//! Rules only allow; there are no deny rules. A context is allowed or refused as a
//! whole before any variable is looked up.

use std::fmt;

use seraf_core::{Context, EnvironmentName, IdentityKind, RepositorySlug};

/// A repository or environment in a rule: any, or one by name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pattern<T> {
    /// `*`: any.
    Any,
    /// Exactly this one.
    Exact(T),
}

impl<T: PartialEq> Pattern<T> {
    /// Whether the pattern matches `value`.
    #[must_use]
    pub fn covers(&self, value: &T) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(v) => v == value,
        }
    }

    /// Whether the pattern names one thing, not `*`.
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        matches!(self, Self::Exact(_))
    }
}

/// One access rule.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// Global variables are visible.
    Global,
    /// A repository without an environment.
    Repository(Pattern<RepositorySlug>),
    /// A repository with an environment, and the repository without one.
    Environment {
        /// The repository.
        repository: Pattern<RepositorySlug>,
        /// The environment.
        environment: Pattern<EnvironmentName>,
        /// Whether the rule reaches protected environments even with a `*` in it,
        /// and whether a personal identity may reach them at all.
        allow_protected: bool,
    },
}

const ANY: &str = "*";

fn pattern_text<T: AsRef<str>>(p: &Pattern<T>) -> &str {
    match p {
        Pattern::Any => ANY,
        Pattern::Exact(v) => v.as_ref(),
    }
}

impl Rule {
    /// The stored columns: kind (1 global, 2 repository, 3 environment), repository,
    /// environment and `allow_protected`. `''` is none and `*` is any.
    pub(crate) fn columns(&self) -> (u8, &str, &str, bool) {
        match self {
            Self::Global => (1, "", "", false),
            Self::Repository(p) => (2, pattern_text(p), "", false),
            Self::Environment {
                repository,
                environment,
                allow_protected,
            } => (
                3,
                pattern_text(repository),
                pattern_text(environment),
                *allow_protected,
            ),
        }
    }

    /// Whether [`decide`] would look at this rule for `ctx`: the global rule always; a
    /// repository rule when `ctx` names no environment and the repository is covered; an
    /// environment rule when its repository is covered and, if `ctx` names an environment, its
    /// environment is covered too. A job token's status shows only these.
    pub(crate) fn applies_to(&self, ctx: &Context) -> bool {
        match self {
            Self::Global => true,
            Self::Repository(p) => ctx.environment.is_none() && p.covers(&ctx.repository),
            Self::Environment {
                repository,
                environment,
                ..
            } => {
                repository.covers(&ctx.repository)
                    && ctx
                        .environment
                        .as_ref()
                        .is_none_or(|e| environment.covers(e))
            }
        }
    }

    /// Reads stored columns back; `None` if they are not a valid rule.
    pub(crate) fn from_columns(
        kind: u8,
        repository: &str,
        environment: &str,
        allow_protected: bool,
    ) -> Option<Self> {
        fn repo(s: &str) -> Option<Pattern<RepositorySlug>> {
            if s == ANY {
                Some(Pattern::Any)
            } else {
                RepositorySlug::new(s).ok().map(Pattern::Exact)
            }
        }
        fn env(s: &str) -> Option<Pattern<EnvironmentName>> {
            if s == ANY {
                Some(Pattern::Any)
            } else {
                EnvironmentName::new(s).ok().map(Pattern::Exact)
            }
        }
        match kind {
            1 if repository.is_empty() && environment.is_empty() && !allow_protected => {
                Some(Self::Global)
            }
            2 if environment.is_empty() && !allow_protected => {
                repo(repository).map(Self::Repository)
            }
            3 => Some(Self::Environment {
                repository: repo(repository)?,
                environment: env(environment)?,
                allow_protected,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("global"),
            Self::Repository(p) => write!(f, "repository {}", pattern_text(p)),
            Self::Environment {
                repository,
                environment,
                allow_protected,
            } => {
                write!(
                    f,
                    "environment {}/{}",
                    pattern_text(repository),
                    pattern_text(environment)
                )?;
                if *allow_protected {
                    f.write_str(" (allow protected)")?;
                }
                Ok(())
            }
        }
    }
}

/// Why a context was refused. For the log and the audit log only: the caller
/// gets one answer for all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DenyReason {
    /// No rule matches the context.
    NoRule,
    /// A runner's or job's rule has a `*` in it and is not marked `--allow-protected`, and
    /// the environment is protected.
    ProtectedNeedsAllow,
    /// A personal identity's rule is not marked `--allow-protected`, and the
    /// environment is protected.
    PersonalNeedsAllow,
    /// A job token asked for a context other than the one its claims fix (ADR 0027).
    NotTheTokensContext,
}

impl DenyReason {
    /// A fixed text for the log and the audit entry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoRule => "no matching rule",
            Self::ProtectedNeedsAllow => {
                "environment is protected and no rule has --allow-protected"
            }
            Self::PersonalNeedsAllow => "personal identities need --allow-protected",
            Self::NotTheTokensContext => "a job token reads only the context its claims name",
        }
    }

    /// A short key for throttling.
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::NoRule => "no-rule",
            Self::ProtectedNeedsAllow => "protected-needs-allow",
            Self::PersonalNeedsAllow => "personal-needs-allow",
            Self::NotTheTokensContext => "not-the-tokens-context",
        }
    }
}

/// What an allowed context may see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    /// Whether global variables are included: only with an explicit `global` rule.
    pub include_global: bool,
}

/// Decides whether an identity of `kind` with `rules` may read `ctx`.
///
/// - with no environment: a repository rule matches the repository, or the
///   repository part of an environment rule does;
/// - with environment E: an environment rule matches the repository and E, and, if
///   E is protected, the rule is marked `allow_protected` or (runners and jobs) names
///   both exactly. A job is also held to its trust policy for a protected environment
///   (ADR 0027), which is checked where the policy is matched, not here.
pub(crate) fn decide(
    kind: IdentityKind,
    rules: &[Rule],
    ctx: &Context,
    is_protected: &dyn Fn(&RepositorySlug, &EnvironmentName) -> bool,
) -> Result<Decision, DenyReason> {
    let include_global = rules.iter().any(|r| matches!(r, Rule::Global));
    let repo = &ctx.repository;
    let Some(env) = &ctx.environment else {
        let allowed = rules.iter().any(|r| match r {
            Rule::Global => false,
            Rule::Repository(p) => p.covers(repo),
            Rule::Environment { repository, .. } => repository.covers(repo),
        });
        return if allowed {
            Ok(Decision { include_global })
        } else {
            Err(DenyReason::NoRule)
        };
    };
    let protected = is_protected(repo, env);
    let mut matched = false;
    for rule in rules {
        let Rule::Environment {
            repository,
            environment,
            allow_protected,
        } = rule
        else {
            continue;
        };
        if !repository.covers(repo) || !environment.covers(env) {
            continue;
        }
        matched = true;
        // A job rule that names both exactly reaches a protected environment as a runner's
        // does (ADR 0027): the trust policy adds its own, stricter check on top.
        let exact_machine = matches!(kind, IdentityKind::Runner | IdentityKind::Job)
            && repository.is_exact()
            && environment.is_exact();
        if !protected || *allow_protected || exact_machine {
            return Ok(Decision { include_global });
        }
    }
    Err(match (matched, kind) {
        (false, _) => DenyReason::NoRule,
        (true, IdentityKind::Runner | IdentityKind::Job) => DenyReason::ProtectedNeedsAllow,
        (true, IdentityKind::Personal) => DenyReason::PersonalNeedsAllow,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn r(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }
    fn e(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }
    fn ctx(repo: &str, env: Option<&str>) -> Context {
        Context {
            repository: r(repo),
            environment: env.map(e),
        }
    }
    fn repo_rule(repo: &str) -> Rule {
        Rule::Repository(Pattern::Exact(r(repo)))
    }
    fn env_rule(repo: Option<&str>, env: Option<&str>, allow: bool) -> Rule {
        Rule::Environment {
            repository: repo.map_or(Pattern::Any, |s| Pattern::Exact(r(s))),
            environment: env.map_or(Pattern::Any, |s| Pattern::Exact(e(s))),
            allow_protected: allow,
        }
    }
    fn prod_protected(repo: &RepositorySlug, env: &EnvironmentName) -> bool {
        repo.as_str() == "web" && env.as_str() == "prod"
    }
    fn none_protected(_: &RepositorySlug, _: &EnvironmentName) -> bool {
        false
    }

    type Case = (
        &'static str,
        IdentityKind,
        Vec<Rule>,
        Context,
        Result<(), DenyReason>,
    );

    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_decision_table() {
        use DenyReason::{NoRule, PersonalNeedsAllow, ProtectedNeedsAllow};
        use IdentityKind::{Personal, Runner};
        let cases: Vec<Case> = vec![
            (
                "no rules, no env",
                Runner,
                vec![],
                ctx("web", None),
                Err(NoRule),
            ),
            (
                "no rules, env",
                Runner,
                vec![],
                ctx("web", Some("dev")),
                Err(NoRule),
            ),
            (
                "global alone grants no context",
                Runner,
                vec![Rule::Global],
                ctx("web", None),
                Err(NoRule),
            ),
            (
                "repository rule",
                Runner,
                vec![repo_rule("web")],
                ctx("web", None),
                Ok(()),
            ),
            (
                "repository rule, other repo",
                Runner,
                vec![repo_rule("web")],
                ctx("api", None),
                Err(NoRule),
            ),
            (
                "repository rule gives no environment",
                Runner,
                vec![repo_rule("web")],
                ctx("web", Some("dev")),
                Err(NoRule),
            ),
            (
                "any repository",
                Runner,
                vec![Rule::Repository(Pattern::Any)],
                ctx("api", None),
                Ok(()),
            ),
            (
                "environment rule implies its repository",
                Runner,
                vec![env_rule(Some("web"), Some("dev"), false)],
                ctx("web", None),
                Ok(()),
            ),
            (
                "environment rule, same",
                Runner,
                vec![env_rule(Some("web"), Some("dev"), false)],
                ctx("web", Some("dev")),
                Ok(()),
            ),
            (
                "environment rule, other env",
                Runner,
                vec![env_rule(Some("web"), Some("dev"), false)],
                ctx("web", Some("qa")),
                Err(NoRule),
            ),
            (
                "any env",
                Runner,
                vec![env_rule(Some("web"), None, false)],
                ctx("web", Some("qa")),
                Ok(()),
            ),
            (
                "any repo and env",
                Runner,
                vec![env_rule(None, None, false)],
                ctx("x", Some("y")),
                Ok(()),
            ),
            (
                "global with a repository rule",
                Runner,
                vec![Rule::Global, repo_rule("web")],
                ctx("web", None),
                Ok(()),
            ),
            (
                "runner, exact rule reaches protected",
                Runner,
                vec![env_rule(Some("web"), Some("prod"), false)],
                ctx("web", Some("prod")),
                Ok(()),
            ),
            (
                "runner, any-env rule stops at protected",
                Runner,
                vec![env_rule(Some("web"), None, false)],
                ctx("web", Some("prod")),
                Err(ProtectedNeedsAllow),
            ),
            (
                "runner, any-repo rule stops at protected",
                Runner,
                vec![env_rule(None, Some("prod"), false)],
                ctx("web", Some("prod")),
                Err(ProtectedNeedsAllow),
            ),
            (
                "runner, any-env with allow-protected",
                Runner,
                vec![env_rule(Some("web"), None, true)],
                ctx("web", Some("prod")),
                Ok(()),
            ),
            (
                "runner, a second rule can allow it",
                Runner,
                vec![
                    env_rule(Some("web"), None, false),
                    env_rule(Some("web"), Some("prod"), false),
                ],
                ctx("web", Some("prod")),
                Ok(()),
            ),
            (
                "personal, exact rule without allow-protected",
                Personal,
                vec![env_rule(Some("web"), Some("prod"), false)],
                ctx("web", Some("prod")),
                Err(PersonalNeedsAllow),
            ),
            (
                "personal, exact rule with allow-protected",
                Personal,
                vec![env_rule(Some("web"), Some("prod"), true)],
                ctx("web", Some("prod")),
                Ok(()),
            ),
            (
                "personal, unprotected environment",
                Personal,
                vec![env_rule(Some("web"), Some("dev"), false)],
                ctx("web", Some("dev")),
                Ok(()),
            ),
            (
                "personal, other repository's rule",
                Personal,
                vec![env_rule(Some("api"), None, true)],
                ctx("web", Some("prod")),
                Err(NoRule),
            ),
            (
                "an environment rule without an environment asked",
                Runner,
                vec![env_rule(Some("web"), None, false)],
                ctx("web", None),
                Ok(()),
            ),
        ];
        for (what, kind, rules, ctx, expected) in cases {
            let got = decide(kind, &rules, &ctx, &prod_protected).map(|_| ());
            assert_eq!(got, expected, "{what}");
        }
    }

    #[test]
    fn a_job_rule_that_names_both_exactly_reaches_a_protected_environment_like_a_runner() {
        let exact = [Rule::Environment {
            repository: Pattern::Exact(r("web")),
            environment: Pattern::Exact(e("prod")),
            allow_protected: false,
        }];
        let c = ctx("web", Some("prod"));
        for kind in [IdentityKind::Runner, IdentityKind::Job] {
            assert!(
                decide(kind, &exact, &c, &prod_protected).is_ok(),
                "{kind:?}"
            );
            assert!(
                decide(kind, &exact, &c, &none_protected).is_ok(),
                "{kind:?}"
            );
        }
        // A `*` still stops at protection, for a job as for a runner.
        for wide in [
            env_rule(Some("web"), None, false),
            env_rule(None, Some("prod"), false),
        ] {
            assert_eq!(
                decide(IdentityKind::Job, &[wide], &c, &prod_protected).map(|_| ()),
                Err(DenyReason::ProtectedNeedsAllow)
            );
        }
        // Another environment's exact rule does not reach it.
        let other = [env_rule(Some("web"), Some("dev"), false)];
        assert_eq!(
            decide(IdentityKind::Job, &other, &c, &prod_protected).map(|_| ()),
            Err(DenyReason::NoRule)
        );
    }

    #[test]
    fn a_rule_applies_to_a_context_exactly_when_the_decision_looks_at_it() {
        let rules = [
            Rule::Global,
            repo_rule("web"),
            repo_rule("api"),
            env_rule(Some("web"), Some("prod"), false),
            env_rule(Some("web"), Some("dev"), false),
            env_rule(Some("api"), None, true),
            env_rule(None, Some("prod"), false),
        ];
        let shown = |c: &Context| -> Vec<String> {
            rules
                .iter()
                .filter(|r| r.applies_to(c))
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            shown(&ctx("web", None)),
            [
                "global",
                "repository web",
                "environment web/prod",
                "environment web/dev",
                "environment */prod",
            ]
        );
        assert_eq!(
            shown(&ctx("web", Some("prod"))),
            ["global", "environment web/prod", "environment */prod"]
        );
        assert_eq!(
            shown(&ctx("api", Some("x"))),
            ["global", "environment api/* (allow protected)"]
        );
    }

    #[test]
    fn global_is_included_only_with_its_rule() {
        let with = [Rule::Global, repo_rule("web")];
        let without = [repo_rule("web")];
        let c = ctx("web", None);
        let yes = decide(IdentityKind::Runner, &with, &c, &none_protected).unwrap();
        let no = decide(IdentityKind::Runner, &without, &c, &none_protected).unwrap();
        assert!(yes.include_global);
        assert!(!no.include_global);
    }

    #[test]
    fn protection_applies_only_to_the_protected_environment() {
        let rules = [env_rule(Some("web"), None, false)];
        let c = ctx("web", Some("prod"));
        assert!(decide(IdentityKind::Runner, &rules, &c, &none_protected).is_ok());
        assert!(decide(IdentityKind::Runner, &rules, &c, &prod_protected).is_err());
    }

    #[test]
    fn rules_round_trip_through_their_columns() {
        for rule in [
            Rule::Global,
            repo_rule("web"),
            Rule::Repository(Pattern::Any),
            env_rule(Some("web"), Some("prod"), true),
            env_rule(None, None, false),
        ] {
            let (kind, repo, env, allow) = rule.columns();
            assert_eq!(Rule::from_columns(kind, repo, env, allow), Some(rule));
        }
        assert_eq!(Rule::from_columns(1, "web", "", false), None);
        assert_eq!(Rule::from_columns(2, "", "", false), None);
        assert_eq!(Rule::from_columns(2, "web", "", true), None);
        assert_eq!(Rule::from_columns(3, "web", "", false), None);
        assert_eq!(Rule::from_columns(4, "web", "", false), None);
    }

    fn pattern<T: Clone + std::fmt::Debug + 'static>(
        values: Vec<T>,
    ) -> impl Strategy<Value = Pattern<T>> {
        prop_oneof![
            Just(Pattern::Any),
            prop::sample::select(values).prop_map(Pattern::Exact)
        ]
    }

    fn any_rule() -> impl Strategy<Value = Rule> {
        let repos = vec![r("a"), r("b")];
        let envs = vec![e("x"), e("y")];
        prop_oneof![
            Just(Rule::Global),
            pattern(repos.clone()).prop_map(Rule::Repository),
            (pattern(repos), pattern(envs), any::<bool>()).prop_map(
                |(repository, environment, allow_protected)| Rule::Environment {
                    repository,
                    environment,
                    allow_protected
                }
            ),
        ]
    }

    fn all_contexts() -> Vec<Context> {
        let mut out = Vec::new();
        for repo in ["a", "b", "c"] {
            out.push(ctx(repo, None));
            for env in ["x", "y", "z"] {
                out.push(ctx(repo, Some(env)));
            }
        }
        out
    }

    fn protected_x(repo: &RepositorySlug, env: &EnvironmentName) -> bool {
        env.as_str() == "x" && repo.as_str() != "c"
    }

    proptest! {
        /// Adding a rule never removes an allowed context; read the other way,
        /// removing a rule never adds one.
        #[test]
        fn rules_only_ever_allow_more(
            rules in prop::collection::vec(any_rule(), 0..6),
            extra in any_rule(),
            personal in any::<bool>(),
        ) {
            let kind = if personal { IdentityKind::Personal } else { IdentityKind::Runner };
            let mut more = rules.clone();
            more.push(extra);
            for ctx in all_contexts() {
                let before = decide(kind, &rules, &ctx, &protected_x).is_ok();
                let after = decide(kind, &more, &ctx, &protected_x).is_ok();
                prop_assert!(!before || after);
            }
        }
    }
}
