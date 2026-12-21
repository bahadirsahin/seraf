//! Helpers for the tests of this crate only: a mock `serafd`, and a way to run `seraf`
//! against it in this process with a made-up environment.

pub mod mock_serafd;

#[cfg(test)]
pub(crate) mod claims;
#[cfg(test)]
mod flows;

use std::collections::BTreeMap;

use crate::{Env, Memory, Options, RetryPolicy, run};

use self::mock_serafd::Mock;

/// A job token for tests, built from pieces so that no complete token is in the source: the
/// scanners for secrets would take it for one. It has the form of a real one.
pub fn fake_token(tag: &str) -> String {
    format!("e{}.e{}.sig{tag}", "yJfixturehead", "yJfixturebody")
}

/// What one run of `seraf` did.
pub struct Ran {
    /// The exit code.
    pub code: u8,
    /// Standard output.
    pub out: String,
    /// Standard error.
    pub err: String,
}

/// An environment and options for one run, and the means to run it.
pub struct Case {
    pairs: BTreeMap<String, String>,
    /// How the run is set up.
    pub options: Options,
}

impl Case {
    /// No variables at all, no retries, no detection of a CI platform.
    pub fn empty() -> Self {
        Self {
            pairs: BTreeMap::new(),
            options: Options {
                retry: RetryPolicy::none(),
                ..Options::default()
            },
        }
    }

    /// A job against `mock`: `SERAF_SERVER`, `SERAF_CA_PIN` and the token in `SERAF_ID_TOKEN`.
    pub fn job(mock: &Mock) -> Self {
        Self::empty()
            .set("SERAF_SERVER", &mock.server())
            .set("SERAF_CA_PIN", &mock.pin())
            .set("SERAF_ID_TOKEN", &fake_token("one"))
    }

    /// Sets a variable.
    #[must_use]
    pub fn set(mut self, name: &str, value: &str) -> Self {
        self.pairs.insert(name.to_owned(), value.to_owned());
        self
    }

    /// Removes a variable.
    #[must_use]
    pub fn without(mut self, name: &str) -> Self {
        self.pairs.remove(name);
        self
    }

    /// Runs `seraf` with `args`.
    pub fn run(&self, args: &[&str]) -> Ran {
        let env = Env::from_pairs(self.pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let mut out = Memory::new(false);
        let mut err = Vec::new();
        let code = run(
            std::iter::once("seraf").chain(args.iter().copied()),
            &env,
            &mut out,
            &mut err,
            &self.options,
        );
        Ran {
            code,
            out: String::from_utf8_lossy(&out.bytes).into_owned(),
            err: String::from_utf8_lossy(&err).into_owned(),
        }
    }
}
