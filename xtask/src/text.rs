//! Patterns and text cleaning that the release scripts share. Each function says which bash line
//! it replaces.

use std::sync::OnceLock;

use regex::Regex;

fn matches(cell: &'static OnceLock<Regex>, pattern: &str, text: &str) -> bool {
    cell.get_or_init(|| Regex::new(pattern).unwrap_or_else(|e| unreachable!("bad pattern: {e}")))
        .is_match(text)
}

/// `X.Y.Z` or `X.Y.Z-rc.N`, no leading zeros (`is_release_version` in `release-lib.sh`).
#[must_use]
pub fn is_release_version(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    matches(
        &RE,
        r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?$",
        text,
    )
}

/// A full commit id: 40 lower-case hex digits.
#[must_use]
pub fn is_commit_id(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    matches(&RE, r"^[0-9a-f]{40}$", text)
}

/// An image digest: `sha256:` and 64 lower-case hex digits.
#[must_use]
pub fn is_image_digest(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    matches(&RE, r"^sha256:[0-9a-f]{64}$", text)
}

/// A file name in a `SHA256SUMS` list: starts with a letter or digit, then letters, digits, `.`, `_`
/// or `-` (`release-watch.sh`).
#[must_use]
pub fn is_release_file_name(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    matches(&RE, r"^[A-Za-z0-9][A-Za-z0-9._-]*$", text)
}

/// Text from the network, made safe to print (`rw_clean` in `release-watch.sh`): printable ASCII only
/// (every other byte becomes `?`), no backticks, angle brackets, pipes or backslashes, at most 300
/// bytes, and both GitHub workflow-command forms broken up (`::` becomes `: :`, `##[` becomes `## [`).
#[must_use]
pub fn rw_clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        let c = if (b' '..=b'~').contains(&byte) {
            char::from(byte)
        } else {
            '?'
        };
        if matches!(c, '`' | '<' | '>' | '|' | '\\') {
            continue;
        }
        // `sed -e ':a' -e 's/::/: :/' -e 'ta'` repeated until no "::" is left.
        if c == ':' && out.ends_with(':') {
            out.push(' ');
        }
        out.push(c);
    }
    let mut out = out.replace("##[", "## [");
    out.truncate(300);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_versions() {
        for ok in ["0.0.0", "1.2.3", "10.20.30", "0.5.0-rc.1", "1.0.0-rc.12"] {
            assert!(is_release_version(ok), "{ok}");
        }
        for bad in [
            "",
            "1",
            "1.2",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3-rc.0",
            "1.2.3-rc.01",
            "1.2.3-rc",
            "1.2.3-beta.1",
            "v1.2.3",
            "1.2.3 ",
            " 1.2.3",
            "1.2.3\n",
            "1.2.3.4",
            "1.2.3-rc.1-x",
        ] {
            assert!(!is_release_version(bad), "{bad:?}");
        }
    }

    #[test]
    fn commit_ids_and_digests() {
        let hex40 = "0123456789abcdef0123456789abcdef01234567";
        let hex64 = format!("{hex40}{}", &hex40[..24]);
        assert!(is_commit_id(hex40));
        assert!(!is_commit_id(&hex40[..39]));
        assert!(!is_commit_id(&format!("{hex40}0")));
        assert!(!is_commit_id(&hex40.to_uppercase()));
        assert!(!is_commit_id(&format!("{hex40}\n")));
        assert!(is_image_digest(&format!("sha256:{hex64}")));
        assert!(!is_image_digest(&format!("sha256:{}", &hex64[..63])));
        assert!(!is_image_digest(&format!("sha256:{hex64}0")));
        assert!(!is_image_digest(&hex64));
        assert!(!is_image_digest(&format!("sha512:{hex64}")));
        assert!(!is_image_digest(&format!("sha256:{hex64}\n")));
    }

    #[test]
    fn release_file_names() {
        for ok in ["SHA256SUMS", "seraf-0.5.0-x86_64.tar.gz", "a", "0"] {
            assert!(is_release_file_name(ok), "{ok}");
        }
        for bad in ["", ".hidden", "-x", "_x", "a b", "a/b", "a\n", "a;b", "é"] {
            assert!(!is_release_file_name(bad), "{bad:?}");
        }
    }

    // The cases of release-selftest.sh lines 370-380.
    #[test]
    fn rw_clean_makes_text_safe_to_print() {
        let cleaned = rw_clean("a\x1b[31m`b<c>|d\\e\n::set-output name=x::y\r\u{e9}");
        assert_eq!(cleaned, "a?[31mbcde?: :set-output name=x: :y???");
    }

    #[test]
    fn rw_clean_breaks_up_workflow_commands() {
        for hostile in [
            "::error::x",
            ":::error",
            "a:::b",
            "::::",
            "##[error]x",
            "###[add-mask]x",
            "x::",
            "::",
            "a ::: b ##[group]",
            ":|:",
            "#`#[",
        ] {
            let cleaned = rw_clean(hostile);
            assert!(
                !cleaned.contains("::") && !cleaned.contains("##["),
                "{hostile} -> {cleaned}"
            );
        }
        assert_eq!(rw_clean("a:::b"), "a: : :b");
        assert_eq!(rw_clean("###[x"), "### [x");
    }

    #[test]
    fn rw_clean_cuts_at_300_bytes() {
        assert_eq!(rw_clean(&"x".repeat(1000)).len(), 300);
        assert_eq!(rw_clean(&"x".repeat(300)).len(), 300);
        assert_eq!(rw_clean(&"x".repeat(299)).len(), 299);
        assert_eq!(rw_clean(""), "");
    }
}
