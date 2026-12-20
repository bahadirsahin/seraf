//! The token of a CI job (M6 step 8): the text of an OIDC token as `seraf` accepts it.
//!
//! This is the shape check only. Where the token comes from (a variable, a file, GitHub)
//! is decided elsewhere. The check exists so that nothing odd is ever put into a header
//! or sent to `serafd`: a token is three non-empty parts of URL-safe characters and not
//! larger than [`MAX_LEN`].

use zeroize::Zeroizing;

/// The most bytes a token may have. A bigger one is refused rather than cut.
pub const MAX_LEN: usize = 8192;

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

#[cfg(test)]
mod tests {
    use super::*;

    /// A token of exactly `len` bytes.
    fn sized(len: usize) -> String {
        format!("{}.b.c", "a".repeat(len - 4))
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
