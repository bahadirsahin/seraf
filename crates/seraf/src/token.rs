//! The token of a CI job (M6 step 8): the text of an OIDC token as `seraf` accepts it, and
//! where it comes from.
//!
//! [`JobToken`] is the shape check only: nothing odd is ever put into a header or sent to
//! `serafd`. A token is three non-empty parts of URL-safe characters and not larger than
//! [`MAX_LEN`]. [`TokenSource`] decides where the token comes from, in this order: the file
//! of `SERAF_ID_TOKEN_FILE`, the variable `SERAF_ID_TOKEN`, and GitHub's token request in a
//! GitHub Actions job. Everything that needs no network is checked when the source is
//! chosen; only the request to GitHub is made later ([`TokenSource::obtain`]).

use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use zeroize::Zeroizing;

use crate::Options;
use crate::env::Env;
use crate::exit::Failure;
use crate::github::{self, GithubUrl, UrlError};
use crate::messages;
use crate::trust::open_nonblocking;

/// The most bytes a token may have. A bigger one is refused rather than cut. The same limit
/// the server applies to the header.
pub const MAX_LEN: usize = seraf_proto::MAX_ID_TOKEN_BYTES;

/// The most bytes read from a token file. More than [`MAX_LEN`], so that a token with white
/// space around it fits, and still small.
const MAX_FILE_BYTES: usize = 16 * 1024;

/// The variable that holds the token.
pub const ID_TOKEN: &str = "SERAF_ID_TOKEN";
/// The variable that names a file that holds the token.
pub const ID_TOKEN_FILE: &str = "SERAF_ID_TOKEN_FILE";
/// The variable that holds the audience to ask GitHub for.
pub const AUDIENCE: &str = "SERAF_AUDIENCE";
/// The address of GitHub's token request, set by the runner.
const REQUEST_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
/// The token that authorises the request, set by the runner. A secret.
const REQUEST_TOKEN: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";

/// Where a job's token came from. The texts of some answers depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFrom {
    /// GitHub's token request.
    GitHub,
    /// The variable `SERAF_ID_TOKEN`.
    Variable,
    /// The file of `SERAF_ID_TOKEN_FILE`.
    File,
}

/// Why a text is not a token. No wording here: the texts belong to the messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Nothing is left after trimming.
    Empty,
    /// More than [`MAX_LEN`] bytes.
    TooLong,
    /// A character outside `A-Za-z0-9-_.`.
    BadCharacter,
    /// Not exactly three non-empty parts separated by dots.
    BadShape,
}

/// A job's token. It is wiped when dropped, and it has no `Debug`, `Display` or `Clone`,
/// so it cannot reach a log or a second copy by accident.
pub struct JobToken(Zeroizing<String>);

impl JobToken {
    /// Checks `text` and keeps a copy of it. ASCII white space at both ends is dropped
    /// first, because a file or a variable usually ends with a newline.
    ///
    /// # Errors
    ///
    /// [`TokenError`], with the first rule that failed.
    pub fn parse(text: &str) -> Result<Self, TokenError> {
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
        if text.is_empty() {
            return Err(TokenError::Empty);
        }
        if text.len() > MAX_LEN {
            return Err(TokenError::TooLong);
        }
        if !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(TokenError::BadCharacter);
        }
        let mut parts = text.split('.');
        let shaped = (0..3).all(|_| parts.next().is_some_and(|p| !p.is_empty()));
        if !shaped || parts.next().is_some() {
            return Err(TokenError::BadShape);
        }
        Ok(Self(Zeroizing::new(text.to_owned())))
    }

    /// The token text, for the one place that sends it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Where the token will come from, decided before anything is sent anywhere.
pub enum TokenSource {
    /// Read and checked already: from the variable or the file.
    Ready {
        /// The token.
        token: JobToken,
        /// Which of the two.
        from: TokenFrom,
    },
    /// To be requested from GitHub.
    GitHub {
        /// The address, checked, with the audience.
        url: GithubUrl,
        /// What authorises the request. Wiped when dropped, never printed.
        request_token: Zeroizing<String>,
    },
}

impl TokenSource {
    /// Chooses the source, first match wins, and checks all it can without the network.
    ///
    /// The file and the variable together are refused. An empty variable counts as not set,
    /// except that an empty `SERAF_ID_TOKEN` with no other source says so.
    ///
    /// # Errors
    ///
    /// The texts of section "job tokens" of [`crate::messages`].
    pub fn choose(env: &Env) -> Result<Self, Failure> {
        let file = env.non_empty(ID_TOKEN_FILE);
        let variable = env.secret(ID_TOKEN);
        let variable_text = variable.as_ref().filter(|v| !v.is_empty());
        match (file, variable_text) {
            (Some(_), Some(_)) => Err(messages::both_token_variables()),
            (Some(path), None) => read_file(Path::new(path)),
            (None, Some(text)) => JobToken::parse(text)
                .map(|token| Self::Ready {
                    token,
                    from: TokenFrom::Variable,
                })
                .map_err(|e| match e {
                    TokenError::TooLong => messages::token_too_large(TokenFrom::Variable),
                    _ => messages::token_variable_unusable(),
                }),
            (None, None) if env.get("GITHUB_ACTIONS") == Some("true") => github(env),
            (None, None) if variable.is_some() => Err(messages::token_variable_unusable()),
            (None, None) => Err(messages::no_job_token_found()),
        }
    }

    /// Where the token comes from.
    #[must_use]
    pub fn from(&self) -> TokenFrom {
        match self {
            Self::Ready { from, .. } => *from,
            Self::GitHub { .. } => TokenFrom::GitHub,
        }
    }

    /// The token. For GitHub this is the one request, with the tries of `options.retry`.
    ///
    /// # Errors
    ///
    /// "cannot get a token from GitHub (REASON)", exit 4.
    pub async fn obtain(self, options: &Options) -> Result<JobToken, Failure> {
        match self {
            Self::Ready { token, .. } => Ok(token),
            Self::GitHub { url, request_token } => {
                let client = github_client(options)?;
                client
                    .fetch(&url, &request_token, &options.retry)
                    .await
                    .map_err(|e| messages::github_failed(&e.reason()))
            }
        }
    }
}

/// The client of the token request: the real one, or in tests the one `options` names.
fn github_client(options: &Options) -> Result<github::Client, Failure> {
    #[cfg(test)]
    if let Some(test) = &options.github {
        return Ok(github::Client::for_tests(
            test.addr,
            test.root.clone(),
            test.limits,
        ));
    }
    let _ = options;
    github::Client::new().map_err(|e| messages::github_failed(&e.reason()))
}

/// The GitHub source: the audience, the permission, then the address.
fn github(env: &Env) -> Result<TokenSource, Failure> {
    let audience = env
        .non_empty(AUDIENCE)
        .ok_or_else(messages::audience_missing)?;
    let url = env.non_empty(REQUEST_URL);
    let request_token = env.secret(REQUEST_TOKEN).filter(|t| !t.is_empty());
    let (Some(url), Some(request_token)) = (url, request_token) else {
        return Err(messages::no_id_token_permission());
    };
    let url = GithubUrl::parse(url)
        .map_err(|e| match e {
            // Only a valid host name is safe to print.
            UrlError::Suffix(host) => messages::token_address_not_github(Some(&host)),
            _ => messages::token_address_not_github(None),
        })?
        .with_audience(audience);
    Ok(TokenSource::GitHub { url, request_token })
}

/// What is wrong with the open token file, on plain numbers: not a regular file, an owner
/// who is neither this user nor root, or a mode that lets the group or others change it.
/// A file that others can only read is accepted: tokens mounted by a CI system often are,
/// and refusing would not undo the exposure.
fn file_fault(is_file: bool, owner: u32, mode: u32, euid: u32) -> Option<String> {
    if !is_file {
        Some("it is not a regular file".to_owned())
    } else if owner != euid && owner != 0 {
        Some(format!("it belongs to uid {owner}"))
    } else if mode & 0o022 != 0 {
        Some("other users can change it".to_owned())
    } else {
        None
    }
}

/// Reads the token file: a regular file of yours or root's that others cannot change.
fn read_file(path: &Path) -> Result<TokenSource, Failure> {
    let unusable = |why: &str| messages::token_file_unusable(path, why);
    let mut file = open_nonblocking(path).map_err(|e| unusable(&e.to_string()))?;
    let meta = file.metadata().map_err(|e| unusable(&e.to_string()))?;
    if let Some(fault) = file_fault(
        meta.file_type().is_file(),
        meta.uid(),
        meta.mode(),
        nix::unistd::geteuid().as_raw(),
    ) {
        return Err(unusable(&fault));
    }
    // One buffer, never grown, so that no stray copy of the token is left behind.
    let mut buffer = Zeroizing::new(vec![0_u8; MAX_FILE_BYTES + 1]);
    let mut len = 0;
    while len < buffer.len() {
        match file.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(unusable(&e.to_string())),
        }
    }
    if len > MAX_FILE_BYTES {
        return Err(messages::token_too_large(TokenFrom::File));
    }
    let text =
        std::str::from_utf8(&buffer[..len]).map_err(|_| unusable("it does not hold a token"))?;
    JobToken::parse(text)
        .map(|token| TokenSource::Ready {
            token,
            from: TokenFrom::File,
        })
        .map_err(|e| match e {
            TokenError::TooLong => messages::token_too_large(TokenFrom::File),
            _ => unusable("it does not hold a token"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A token of exactly `len` bytes.
    fn sized(len: usize) -> String {
        format!("{}.b.c", "a".repeat(len - 4))
    }

    fn file_with(bytes: &[u8], mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, path)
    }

    fn read(path: &Path) -> Result<JobToken, Failure> {
        match read_file(path)? {
            TokenSource::Ready { token, from } => {
                assert!(from == TokenFrom::File);
                Ok(token)
            }
            TokenSource::GitHub { .. } => unreachable!(),
        }
    }

    #[test]
    fn a_token_file_may_end_in_a_newline_and_hold_8192_bytes() {
        let (_d, p) = file_with(format!("{}\n", sized(8192)).as_bytes(), 0o600);
        assert!(read(&p).unwrap().expose().len() == 8192);
        // Mounted read-only by a CI system: others may read it.
        let (_d, p) = file_with(b"a.b.c\r\n\n", 0o644);
        assert!(read(&p).unwrap().expose() == "a.b.c");
    }

    #[test]
    fn a_token_file_of_8193_bytes_gets_the_size_text() {
        let (_d, p) = file_with(sized(8193).as_bytes(), 0o600);
        let f = read(&p).err().unwrap();
        assert!(
            f.code == 1
                && f.message
                    .contains("SERAF_ID_TOKEN_FILE is larger than 8 KiB")
        );
        // Far larger than the read buffer: the same text, and the read stops.
        let (_d, p) = file_with(&vec![b'a'; 100_000], 0o600);
        assert!(
            read(&p)
                .err()
                .unwrap()
                .message
                .contains("larger than 8 KiB")
        );
    }

    #[test]
    fn a_token_file_that_others_can_change_is_refused() {
        for mode in [0o620, 0o602, 0o666, 0o622] {
            let (_d, p) = file_with(b"a.b.c", mode);
            let f = read(&p).err().unwrap();
            assert!(
                f.code == 1 && f.message.contains("other users can change it"),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let f = read(&path).err().unwrap();
        assert!(
            f.message.contains("it is not a regular file"),
            "{}",
            f.message
        );
    }

    #[test]
    fn the_owner_must_be_this_user_or_root() {
        assert!(file_fault(true, 1000, 0o100_600, 1000).is_none());
        assert!(file_fault(true, 0, 0o100_644, 1000).is_none());
        assert!(file_fault(true, 1001, 0o100_600, 1000).is_some_and(|m| m.contains("uid 1001")));
        assert!(file_fault(false, 1000, 0o100_600, 1000).is_some());
        assert!(file_fault(true, 1000, 0o100_020, 1000).is_some());
        assert!(file_fault(true, 1000, 0o100_002, 1000).is_some());
    }

    #[test]
    fn a_missing_empty_or_binary_token_file_is_refused_with_its_path() {
        let missing = Path::new("/nonexistent/seraf-token");
        let f = read(missing).err().unwrap();
        assert!(f.message.contains("/nonexistent/seraf-token"));
        let (_d, p) = file_with(b"", 0o600);
        assert!(
            read(&p)
                .err()
                .unwrap()
                .message
                .contains("does not hold a token")
        );
        let (_d, p) = file_with(&[0xff, 0xfe, 0x00], 0o600);
        assert!(
            read(&p)
                .err()
                .unwrap()
                .message
                .contains("does not hold a token")
        );
    }

    #[test]
    fn a_token_of_three_parts_is_accepted() {
        let t = JobToken::parse("eyJh-_.eyJz.sig_9").unwrap();
        assert!(t.expose() == "eyJh-_.eyJz.sig_9");
    }

    #[test]
    fn white_space_at_both_ends_is_dropped() {
        let t = JobToken::parse(" \t\r\na.b.c\n").unwrap();
        assert!(t.expose() == "a.b.c");
        assert!(JobToken::parse(" \n").err() == Some(TokenError::Empty));
        assert!(JobToken::parse("").err() == Some(TokenError::Empty));
        // White space inside is not a token.
        assert!(JobToken::parse("a.b .c").err() == Some(TokenError::BadCharacter));
    }

    #[test]
    fn the_size_limit_is_8192_bytes() {
        // Literal numbers, so that changing the constant fails here.
        assert!(JobToken::parse(&sized(8192)).is_ok());
        assert!(JobToken::parse(&sized(8193)).err() == Some(TokenError::TooLong));
        // Trailing white space does not count.
        assert!(JobToken::parse(&format!("{}\n\n", sized(8192))).is_ok());
    }

    #[test]
    fn only_url_safe_characters_are_accepted() {
        for bad in [
            "a.b.c=",
            "a.b.c+",
            "a.b/.c",
            "a.b.\u{e9}",
            "a.b.c\0",
            "a.\"b\".c",
        ] {
            assert!(
                JobToken::parse(bad).err() == Some(TokenError::BadCharacter),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn exactly_three_non_empty_parts() {
        for bad in [
            "a", "a.b", "a.b.c.d", ".b.c", "a..c", "a.b.", "..", "a.b.c.",
        ] {
            assert!(
                JobToken::parse(bad).err() == Some(TokenError::BadShape),
                "{bad:?}"
            );
        }
    }

    // The type has no Debug, Display or Clone. The trick: a method that is ambiguous, so
    // the test stops compiling, when the type implements the trait.
    trait NotDebug<A> {
        fn check() {}
    }
    impl<T: ?Sized> NotDebug<()> for T {}
    impl<T: ?Sized + std::fmt::Debug> NotDebug<u8> for T {}
    trait NotDisplay<A> {
        fn check() {}
    }
    impl<T: ?Sized> NotDisplay<()> for T {}
    impl<T: ?Sized + std::fmt::Display> NotDisplay<u8> for T {}
    trait NotClone<A> {
        fn check() {}
    }
    impl<T: ?Sized> NotClone<()> for T {}
    impl<T: Clone> NotClone<u8> for T {}

    #[test]
    fn a_token_has_no_debug_display_or_clone() {
        <JobToken as NotDebug<_>>::check();
        <JobToken as NotDisplay<_>>::check();
        <JobToken as NotClone<_>>::check();
    }
}
