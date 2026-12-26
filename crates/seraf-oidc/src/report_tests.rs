//! What is printed is read back exactly, and nothing else is read.

#![allow(clippy::format_collect)]

use proptest::prelude::*;

use super::*;
use crate::MAX_DISPLAY_CHARS;

const FULL: &str = "\
issuer:         https://token.actions.githubusercontent.com
audience:       https://seraf.example.com
repository:     acme/web-app (id 123456789)
owner:          acme (id 987654)
ref:            refs/heads/main
environment:    production
trigger:        push
workflow:       acme/web-app/.github/workflows/deploy.yml@refs/heads/main
To map this repository, an operator runs:
  serafd oidc repo add REPO --issuer NAME --id 123456789 --owner-id 987654
";

/// The start of a token, made up, and in pieces so that no scanner takes it for one.
fn token() -> String {
    format!("ey{}.ey{}.c2ln", "JhbGciOiJSUzI1NiJ9", "JpZCI6InNlY3JldCJ9")
}

fn report(claims: &[(&str, &str)]) -> ClaimsReport {
    for (name, _) in claims {
        assert!(ClaimsReport::CLAIMS.contains(name), "{name}");
    }
    ClaimsReport {
        values: ClaimsReport::CLAIMS.map(|name| {
            claims
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v).to_owned())
        }),
    }
}

fn read(text: &str) -> Result<ClaimsReport, ReportError> {
    ClaimsReport::read(text.as_bytes())
}

/// Prints one value as `environment` and reads it back.
fn through(value: &str) -> Result<Option<String>, ReportError> {
    let text = report(&[("environment", value)]).to_text();
    read(&text).map(|r| r.claim("environment").map(str::to_owned))
}

#[test]
fn the_whole_output_is_read() {
    let r = read(FULL).unwrap();
    for (name, value) in [
        ("iss", "https://token.actions.githubusercontent.com"),
        ("aud", "https://seraf.example.com"),
        ("repository", "acme/web-app"),
        ("repository_id", "123456789"),
        ("repository_owner", "acme"),
        ("repository_owner_id", "987654"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        ("event_name", "push"),
        (
            "job_workflow_ref",
            "acme/web-app/.github/workflows/deploy.yml@refs/heads/main",
        ),
    ] {
        assert_eq!(r.claim(name), Some(value), "{name}");
    }
    assert_eq!(r.claim("sub"), None);
    assert_eq!(r.to_text(), FULL);
}

#[test]
fn a_missing_claim_differs_from_the_word_none() {
    let text = report(&[]).to_text();
    assert!(text.contains("environment:    none\n") && text.contains("owner:          none\n"));
    assert!(!text.contains("To map"));
    assert_eq!(read(&text).unwrap(), report(&[]));

    let named = report(&[("environment", "none"), ("repository", "none")]);
    let text = named.to_text();
    assert!(text.contains("environment:    \\u{6e}one\n"), "{text}");
    assert!(text.contains("repository:     \\u{6e}one\n"), "{text}");
    assert_eq!(read(&text).unwrap(), named);

    // Only the exact word is written that way.
    for value in ["None", "none ", " none", "nonee", ""] {
        assert!(!spell(Some(value)).contains('\\'));
        assert_eq!(through(value).unwrap().as_deref(), Some(value));
    }
}

#[test]
fn values_come_back_exactly() {
    for value in [
        "refs/heads/k\u{131}\u{15f}",
        "a\\b",
        "\\u{41}",
        "\\[cut]",
        "\u{202e}gnp.exe",
        "\u{0}\r\n\t\u{7f}\u{1b}[2J",
        "\u{10ffff}",
        "issuer:         x",
    ] {
        assert_eq!(through(value).unwrap().as_deref(), Some(value));
    }
    let longest = "\u{10ffff}".repeat(MAX_DISPLAY_CHARS);
    assert_eq!(through(&longest).unwrap(), Some(longest.clone()));
    assert_eq!(
        through(&"x".repeat(MAX_DISPLAY_CHARS + 1)),
        Err(ReportError::Cut(ReportLine::Environment))
    );
}

#[test]
fn a_name_and_its_id() {
    let of = |name: Option<&str>, id: Option<&str>| {
        let mut claims = Vec::new();
        claims.extend(name.map(|n| ("repository", n)));
        claims.extend(id.map(|i| ("repository_id", i)));
        report(&claims)
    };
    for (name, id) in [
        (None, Some("5")),
        (Some("a"), None),
        (Some(""), Some("5")),
        (Some("a"), Some("")),
        (Some("none"), Some("none")),
        (Some("a (b)"), Some("5)")),
        (Some("a (id 5"), None),
        (Some("a"), Some("\u{661}")),
    ] {
        let r = of(name, id);
        assert_eq!(read(&r.to_text()).unwrap(), r, "{name:?} {id:?}");
    }
    // More than one way to split it: refused, never guessed.
    for (name, id) in [
        ("a (id 5)", "6"),
        ("a", "6 (id 5"),
        // These two print the same text, with two ` (id ` that share a space.
        ("a (id", "5"),
        ("a", "(id 5"),
    ] {
        assert_eq!(
            read(&of(Some(name), Some(id)).to_text()),
            Err(ReportError::BadText { line: 3 })
        );
    }
    // Not the spelling of a missing id or of these values.
    for text in [
        "a (id none)",
        "none (id none)",
        "a (id \\u{35})",
        "a\\u{62} (id 5)",
    ] {
        assert_eq!(
            read(&FULL.replace("acme/web-app (id 123456789)", text)),
            Err(ReportError::BadText { line: 3 }),
            "{text}"
        );
    }
    // The one split that cannot be noticed; the documentation of `read` says so.
    let r = read(&of(Some("a (id 5)"), None).to_text()).unwrap();
    assert_eq!(r, of(Some("a"), Some("5")));
}

#[test]
fn the_end_of_the_text_may_differ() {
    let whole = read(FULL).unwrap();
    let eight = FULL.split("To map").next().unwrap();
    for text in [
        eight.to_owned(),
        eight.trim_end().to_owned(),
        format!("{eight}To map this repository, an operator runs:\n"),
        FULL.trim_end().to_owned(),
        format!("{FULL}\n\r\n\n"),
        FULL.replace('\n', "\r\n"),
        // The content of the command is not used.
        FULL.replace("--id 123456789 --owner-id 987654", "--id ***"),
    ] {
        assert_eq!(read(&text).unwrap(), whole, "{text}");
    }
    // Spaces at the end of a line are often lost.
    let empty = report(&[("ref", "")]).to_text();
    let cut = empty.replace("ref:            \n", "ref:\n");
    assert!(cut != empty && read(&cut).unwrap().claim("ref") == Some(""));
}

#[test]
fn github_puts_the_time_before_all_lines_or_none() {
    let time = "2026-12-26T10:00:00.1234567Z ";
    let timed: String = FULL.lines().map(|l| format!("{time}{l}\n")).collect();
    let whole = read(FULL).unwrap();
    assert_eq!(read(&timed).unwrap(), whole);
    assert_eq!(read(&format!("{timed}{time}\n")).unwrap(), whole);

    let line = |n: usize, text: &str, with: &str| {
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        lines[n - 1] = with.to_owned();
        lines.join("\n")
    };
    for (text, at) in [
        (line(3, &timed, FULL.lines().nth(2).unwrap()), 3),
        (line(3, FULL, timed.lines().nth(2).unwrap()), 3),
        (timed.replace("00.1234567Z", "00.123Z"), 1),
        (timed.replace("Z ", "+"), 1),
        (timed.replace("10:00", "1x:00"), 1),
        (timed.replace(time, &format!("{time}{time}")), 1),
    ] {
        assert_eq!(read(&text), Err(ReportError::Unexpected { line: at }));
    }
}

#[test]
fn bad_input_is_refused_with_the_line() {
    use ReportError as E;
    use ReportLine as L;
    for text in ["", "\n", "\r\n\n", "2026-12-26T10:00:00.1234567Z \n"] {
        assert_eq!(read(text), Err(E::Empty), "{text:?}");
    }
    let without = |label: &str| -> String {
        FULL.lines()
            .filter(|l| !l.starts_with(label))
            .map(|l| format!("{l}\n"))
            .collect()
    };
    for line in L::ALL {
        assert_eq!(read(&without(line.label())), Err(E::Missing(line)));
    }
    let swapped = FULL.replace("trigger:        push\n", "").replace(
        "ref:            refs/heads/main\n",
        "trigger:        push\nref:            refs/heads/main\n",
    );
    for (text, error) in [
        (
            format!("Run seraf claims\n{FULL}"),
            E::Unexpected { line: 1 },
        ),
        (format!("\n{FULL}"), E::Unexpected { line: 1 }),
        (format!("{FULL}Done\n"), E::Unexpected { line: 11 }),
        (swapped, E::Unexpected { line: 5 }),
        (FULL.replace("ref: ", "ref:"), E::Unexpected { line: 5 }),
        (FULL.replace("ref: ", "Ref: "), E::Unexpected { line: 5 }),
        (FULL.replace("To map", "To Map"), E::Unexpected { line: 9 }),
        (format!("{FULL}{FULL}"), E::Twice(L::Issuer)),
        (
            FULL.replace("trigger:        push", "ref:            x"),
            E::Twice(L::Ref),
        ),
        (
            FULL.replace("seraf.example.com", "***"),
            E::Masked(L::Audience),
        ),
        (FULL.replace("(id 987654)", "(id ***)"), E::Masked(L::Owner)),
        (FULL.replace("push", "push\\[cut]"), E::Cut(L::Trigger)),
    ] {
        // The command holds the id too: its line must not hide what is wrong with the owner's.
        assert_eq!(read(&text), Err(error), "{text}");
    }
}

#[test]
fn only_the_spelling_that_is_printed_is_read() {
    let bad = Err(ReportError::BadText { line: 6 });
    for value in [
        "k\u{131}\u{15f}",
        "\u{202e}x",
        "\u{1b}[31mx",
        "a\tb",
        "a\rb",
        "a\u{0}b",
        "\\",
        "\\n",
        "\\u{}",
        "\\u{41}",
        "\\u{0a}",
        "\\u{A}",
        "\\u{+a}",
        "\\u{110000}",
        "\\u{d800}",
        "\\u{0000000a}",
        "\\u{a",
        "\\u{6e}one ",
        "\\u{6e}",
    ] {
        assert_eq!(read(&FULL.replace("production", value)), bad, "{value:?}");
    }
    // Longer than what is printed, without the mark of a cut.
    let long = "x".repeat(MAX_DISPLAY_CHARS + 1);
    assert_eq!(read(&FULL.replace("production", &long)), bad);
    // Bytes that are not text at all.
    let mut bytes = FULL.as_bytes().to_vec();
    bytes[20] = 0xff;
    assert_eq!(
        ClaimsReport::read(&bytes),
        Err(ReportError::BadText { line: 1 })
    );
}

#[test]
fn the_size_limit() {
    let widest = "\u{10ffff}".repeat(MAX_DISPLAY_CHARS);
    let all: Vec<(&str, &str)> = ClaimsReport::CLAIMS
        .iter()
        .map(|n| (*n, widest.as_str()))
        .collect();
    let longest = report(&all);
    let time = "2026-12-26T10:00:00.1234567Z ";
    let text: String = longest
        .to_text()
        .lines()
        .map(|l| format!("{time}{l}\r\n"))
        .collect();
    assert!(text.len() < MAX_REPORT_BYTES, "{}", text.len());
    assert_eq!(read(&text).unwrap(), longest);

    let mut padded = FULL.to_owned();
    padded.push_str(&"\n".repeat(MAX_REPORT_BYTES - FULL.len()));
    assert!(read(&padded).is_ok());
    padded.push('\n');
    assert_eq!(read(&padded), Err(ReportError::TooLong));
}

#[test]
fn a_token_is_noticed_anywhere_and_never_repeated() {
    let token = token();
    let head = token.split('.').next().unwrap();
    for text in [
        token.clone(),
        format!("{token}\n"),
        format!("Bearer {token}"),
        format!("{{\"value\":\"{token}\"}}"),
        format!("SERAF_ID_TOKEN={token}"),
        format!("{FULL}{token}\n"),
        format!("{head}\u{e9}"),
        FULL.replace("production", &token),
        FULL.replace("production", head),
        // The first character was not selected, or something sticks to the front.
        token[1..].to_owned(),
        format!("\u{1b}[32m{token}\u{1b}[0m"),
        format!("\\n{token}"),
        format!("%22{token}"),
        format!("x_{token}"),
    ] {
        let error = read(&text).unwrap_err();
        assert_eq!(error, ReportError::LooksLikeToken, "{}", text.len());
    }
    // Names that only look a little like one.
    for name in ["heyJude-and-many-more-words", "eyJafjallajokull", "eyJ"] {
        let text = FULL.replace("production", name);
        assert_eq!(read(&text).unwrap().claim("environment"), Some(name));
    }
}

#[test]
fn nothing_of_the_input_is_in_an_error_or_in_debug_output() {
    let marker = "zqmarkerqz";
    let shown = format!("{:?}", read(&FULL.replace("production", marker)).unwrap());
    assert!(
        !shown.contains(marker) && !shown.contains("acme"),
        "{shown}"
    );
    for text in [
        format!("{marker}\n"),
        FULL.replace("production", &format!("{marker}\u{1b}")),
        FULL.replace("production", &format!("{marker}***")),
        FULL.replace("production", &format!("{marker}\\[cut]")),
        FULL.replace("environment:  ", marker),
        format!("{marker} {}", token()),
    ] {
        let error = read(&text).unwrap_err();
        for shown in [format!("{error}"), format!("{error:?}")] {
            assert!(!shown.contains(marker) && !shown.contains("eyJ"), "{shown}");
        }
    }
}

#[test]
fn a_report_is_recognized_where_a_token_was_expected() {
    assert!(ClaimsReport::is_likely(FULL.as_bytes()));
    assert!(ClaimsReport::is_likely(
        b"2026-12-26T10:00:00.1234567Z issuer:   x"
    ));
    for other in ["", "issuer", " issuer:", &token()] {
        assert!(!ClaimsReport::is_likely(other.as_bytes()));
    }
}

fn value() -> impl Strategy<Value = Option<String>> {
    let text = prop_oneof![
        3 => "[ -~]{0,40}",
        3 => proptest::collection::vec(any::<char>(), 0..60).prop_map(|c| c.into_iter().collect()),
        1 => Just("none".to_owned()),
    ];
    proptest::option::weighted(0.8, text).prop_filter(
        "a case with its own test",
        |v: &Option<String>| {
            v.as_deref().is_none_or(|v| {
                !v.contains("(id") && !v.contains(MASK) && !holds_a_token(spell(Some(v)).as_bytes())
            })
        },
    )
}

fn pieces() -> impl Strategy<Value = String> {
    let piece = proptest::sample::select(vec![
        " (id ", "(id", ")", " ", "none", "\\u{6e}", "one", "\\u{", "}", "41", "202e", "\\", "a",
        "5", "acme", "***", "\\[cut]", "\u{e9}", "\r",
    ]);
    proptest::collection::vec(piece, 0..8).prop_map(|p| p.concat())
}

/// The eight lines, without what may be lost at their ends.
fn eight(text: &str) -> Vec<&str> {
    text.split('\n').take(8).map(str::trim_end).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn whatever_is_printed_is_read_back(values in proptest::array::uniform10(value())) {
        let printed = ClaimsReport { values };
        let text = printed.to_text();
        prop_assert!(text.bytes().all(|b| matches!(b, b'\n' | b' '..=b'~')));
        prop_assert_eq!(read(&text), Ok(printed));
    }

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = ClaimsReport::read(&bytes);
        let _ = ClaimsReport::is_likely(&bytes);
    }

    /// Damaged output: it is refused, or it says what a person sees in it.
    #[test]
    fn a_changed_byte_never_reads_as_something_else(at in 0..FULL.len(), to in any::<u8>()) {
        let mut bytes = FULL.as_bytes().to_vec();
        bytes[at] = to;
        if let Ok(r) = ClaimsReport::read(&bytes) {
            let text = String::from_utf8(bytes).unwrap();
            let again = r.to_text();
            prop_assert_eq!(eight(&again), eight(&text));
        }
    }

    /// The same for whole values, made of the pieces that mean something to the reader.
    #[test]
    fn a_changed_value_never_reads_as_something_else(line in 0..8_usize, value in pieces()) {
        let text: String = FULL
            .lines()
            .enumerate()
            .map(|(i, l)| if i == line { format!("{}{value}\n", &l[..LABEL_WIDTH]) } else { format!("{l}\n") })
            .collect();
        if let Ok(r) = read(&text) {
            let again = r.to_text();
            prop_assert_eq!(eight(&again), eight(&text));
            prop_assert_eq!(read(&again), Ok(r));
        }
    }
}
