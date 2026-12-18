//! The terminal dialogs of the client commands: new passphrases, recovery key entry and
//! the show-and-confirm step for a new recovery key.
//!
//! The functions that talk to the terminal return a process exit code as their error.
//! The decisions they take (does the entry match, may the operator try again) live in
//! small functions that need no terminal, so they are unit-tested.

use std::io::{self, Write};

use seraf_store::{Passphrase, RecoveryKey, RecoveryKeyError, RecoveryKeyId};
use zeroize::Zeroizing;

use crate::commands::{EXIT_DENIED, EXIT_ERROR};
use crate::tty::{
    CLEAR_SCREEN, MAX_PASSPHRASE_BYTES, TtyError, prompt_line, prompt_passphrase, prompt_secret,
    write_tty,
};

/// How many times an entry may fail before the command gives up.
pub const MAX_ATTEMPTS: u8 = 3;
/// How many times the operator may ask to see the key again.
const MAX_SHOW_AGAIN: u8 = 3;
/// Longest recovery key line read from the terminal (the store accepts 256 with separators).
const MAX_KEY_INPUT: usize = RecoveryKey::MAX_INPUT;

/// A counter of failed attempts.
#[derive(Debug)]
pub(crate) struct Attempts {
    failed: u8,
    max: u8,
}

impl Attempts {
    pub(crate) const fn new(max: u8) -> Self {
        Self { failed: 0, max }
    }

    /// Records a failure. Returns whether another attempt is allowed.
    pub(crate) fn fail(&mut self) -> bool {
        self.failed = self.failed.saturating_add(1);
        self.failed < self.max
    }
}

/// How the retyped recovery key compares with the one shown.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// The same key.
    Match,
    /// Nothing was typed: show the key again.
    ShowAgain,
    /// Not a well-formed key (usually a typo).
    Typo(RecoveryKeyError),
    /// A well-formed key, but not the one shown.
    Different,
}

/// Compares what the operator typed with the key that was shown.
pub(crate) fn check_confirmation(shown: &RecoveryKey, typed: &[u8]) -> Confirmation {
    if typed.is_empty() {
        return Confirmation::ShowAgain;
    }
    match RecoveryKey::parse(typed) {
        Err(e) => Confirmation::Typo(e),
        Ok(key) if key.same_key(shown) => Confirmation::Match,
        Ok(_) => Confirmation::Different,
    }
}

/// What to do after one confirmation attempt.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Confirmed.
    Done,
    /// Show the sheet again, then ask again.
    ShowSheet,
    /// Ask again without showing the sheet.
    Retry,
    /// Too many tries: give up.
    GiveUp,
}

/// Counts the attempts of the confirmation loop.
///
/// An empty entry shows the key again at most [`MAX_SHOW_AGAIN`] times, and a wrong
/// entry may be retried until [`MAX_ATTEMPTS`] have failed. Both limits matter because
/// an input that has ended reads as empty lines forever.
#[derive(Debug, Default)]
pub(crate) struct ConfirmTracker {
    shown_again: u8,
    failures: u8,
}

impl ConfirmTracker {
    pub(crate) fn next(&mut self, outcome: &Confirmation) -> Step {
        match outcome {
            Confirmation::Match => Step::Done,
            Confirmation::ShowAgain => {
                self.shown_again = self.shown_again.saturating_add(1);
                if self.shown_again > MAX_SHOW_AGAIN {
                    Step::GiveUp
                } else {
                    Step::ShowSheet
                }
            }
            Confirmation::Typo(_) | Confirmation::Different => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= MAX_ATTEMPTS {
                    Step::GiveUp
                } else {
                    Step::Retry
                }
            }
        }
    }
}

/// Writes the recovery key sheet. Every line is at most 80 columns.
///
/// The key goes out with a plain `write_all` of its own text, never through `format!`.
///
/// # Errors
///
/// Any write failure.
pub fn write_sheet(out: &mut impl Write, heading: &str, key: &RecoveryKey) -> io::Result<()> {
    write!(out, "\n  {heading} (ID {})\n\n    ", key.id())?;
    let text = key.to_text();
    out.write_all(text.expose_secret().as_bytes())?;
    drop(text);
    out.write_all(
        b"\n\n\
  This key unseals the store and sets a new passphrase if the passphrase\n\
  is lost. It is shown only now and is not stored anywhere.\n\
  - Write it down, or save it in a password manager.\n\
  - Keep it apart from the passphrase, and away from this server and its backups.\n\
  - Anyone with this key and a copy of the database can read every secret.\n\
\n\
Press Enter when you have saved it.\n",
    )
}

pub(crate) fn tty_exit(err: &TtyError) -> u8 {
    if matches!(err, TtyError::Cancelled) {
        eprintln!(
            "serafd: cancelled; nothing was changed: run the command again when you are ready"
        );
    } else {
        eprintln!("serafd: {err}");
    }
    EXIT_ERROR
}

/// Reads a secret line; a line that is too long is reported and read as `None`.
fn prompt_or_none(prompt: &str, max: usize) -> Result<Option<Zeroizing<Vec<u8>>>, u8> {
    match prompt_secret(prompt, max) {
        Ok(line) => Ok(Some(line)),
        Err(TtyError::TooLong) => {
            eprintln!("serafd: {}", TtyError::TooLong);
            Ok(None)
        }
        Err(e) => Err(tty_exit(&e)),
    }
}

/// Why a new passphrase pair was not accepted.
fn check_new_pair(first: &[u8], second: &[u8]) -> Result<(), String> {
    if first != second {
        return Err("the passphrases do not match: type the same passphrase twice".into());
    }
    Passphrase::from_bytes(first)
        .and_then(|p| p.check_new())
        .map_err(|e| e.to_string())
}

/// Reports that the attempts are used up and returns the exit code for it.
pub(crate) fn give_up() -> u8 {
    eprintln!("serafd: too many failed attempts; nothing was changed: run the command again");
    EXIT_DENIED
}

/// Asks for a new passphrase twice, up to [`MAX_ATTEMPTS`] rounds.
///
/// # Errors
///
/// An exit code: 3 after too many failed rounds, 1 for a terminal problem or a cancel.
pub fn new_passphrase() -> Result<Zeroizing<Vec<u8>>, u8> {
    new_passphrase_prompted("New unseal passphrase: ")
}

/// [`new_passphrase`] with the wording of the first prompt chosen by the caller.
///
/// # Errors
///
/// An exit code: 3 after too many failed rounds, 1 for a terminal problem or a cancel.
pub fn new_passphrase_prompted(prompt: &str) -> Result<Zeroizing<Vec<u8>>, u8> {
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        let first = prompt_or_none(prompt, MAX_PASSPHRASE_BYTES)?;
        let second = match &first {
            Some(_) => prompt_or_none("Repeat passphrase: ", MAX_PASSPHRASE_BYTES)?,
            None => None,
        };
        if let (Some(first), Some(second)) = (first, second) {
            match check_new_pair(&first, &second) {
                Ok(()) => return Ok(first),
                Err(reason) => eprintln!("serafd: {reason}"),
            }
        }
        if !attempts.fail() {
            return Err(give_up());
        }
    }
}

/// Whether a typed answer is a yes. Only the whole word counts: a stray `y` or Enter is a no.
pub(crate) fn is_yes(answer: &str) -> bool {
    answer.trim().eq_ignore_ascii_case("yes")
}

/// Asks a question on the terminal and goes on only if the operator types `yes`.
///
/// There is no way to skip it: a command that asks needs a terminal.
///
/// # Errors
///
/// An exit code: 1 for any other answer, a terminal problem or a cancel; nothing was changed.
pub fn confirm_yes(prompt: &str, again: &str) -> Result<(), u8> {
    match prompt_line(prompt, 64) {
        Ok(answer) if is_yes(&answer) => Ok(()),
        Ok(_) | Err(TtyError::TooLong) => {
            eprintln!(
                "serafd: cancelled; nothing was changed: run {again} again when you are ready"
            );
            Err(EXIT_ERROR)
        }
        Err(e) => Err(tty_exit(&e)),
    }
}

/// Whether a typed answer is a `y` or a `yes`, in any case. Anything else, Enter included,
/// is a no.
pub(crate) fn is_y(answer: &str) -> bool {
    let answer = answer.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

/// Asks `prompt` (ending in `[y/N]`) on the terminal and goes on only for a yes. `refusal` is
/// the text for a no or for a missing terminal: it says what to do next.
///
/// # Errors
///
/// An exit code: 1 for a no, no terminal or a cancel; nothing was changed.
pub fn confirm_yn(prompt: &str, refusal: &str) -> Result<(), u8> {
    match prompt_line(prompt, 64) {
        Ok(answer) if is_y(&answer) => Ok(()),
        Ok(_) | Err(TtyError::TooLong) => {
            eprintln!("serafd: cancelled; {refusal}");
            Err(EXIT_ERROR)
        }
        Err(TtyError::NoTerminal) => {
            eprintln!("serafd: no terminal to confirm on; {refusal}");
            Err(EXIT_ERROR)
        }
        Err(e) => Err(tty_exit(&e)),
    }
}

/// Asks for the existing passphrase once.
///
/// # Errors
///
/// An exit code for a terminal problem or a cancel.
pub fn existing_passphrase(prompt: &str) -> Result<Zeroizing<Vec<u8>>, u8> {
    prompt_passphrase(prompt).map_err(|e| tty_exit(&e))
}

/// Parses a typed recovery key and compares its id with the store's.
fn check_entered_key(typed: &[u8], expected: RecoveryKeyId) -> Result<RecoveryKey, String> {
    let key = RecoveryKey::parse(typed).map_err(|e| e.to_string())?;
    if key.id() == expected {
        Ok(key)
    } else {
        Err(format!(
            "this is recovery key {}; the store's current recovery key is {expected} (an older key?): type the current key, or see `serafd recovery status`",
            key.id()
        ))
    }
}

/// Asks for the recovery key (echo off) until it parses and has the store's id.
///
/// # Errors
///
/// An exit code: 3 after too many attempts, 1 for a terminal problem or a cancel.
pub fn enter_recovery_key(expected: RecoveryKeyId) -> Result<RecoveryKey, u8> {
    let mut attempts = Attempts::new(MAX_ATTEMPTS);
    loop {
        if let Some(typed) = prompt_or_none("Recovery key: ", MAX_KEY_INPUT)? {
            match check_entered_key(&typed, expected) {
                Ok(key) => return Ok(key),
                Err(reason) => eprintln!("serafd: {reason}"),
            }
        }
        if !attempts.fail() {
            return Err(give_up());
        }
    }
}

/// Shows a new recovery key on the terminal and has the operator type it back.
///
/// The key goes to `/dev/tty` only. After the first Enter the screen is cleared, and the
/// operator retypes the whole key (pasting works; Enter alone shows it again).
///
/// # Errors
///
/// An exit code: 3 if the key was not confirmed, 1 for a terminal problem or a cancel.
pub fn confirm_new_recovery_key(key: &RecoveryKey, heading: &str) -> Result<(), u8> {
    let mut tracker = ConfirmTracker::default();
    let mut show = true;
    loop {
        if show {
            write_tty(|tty| write_sheet(tty, heading, key)).map_err(|e| tty_exit(&e))?;
            // Any line, or the end of input, goes on.
            match prompt_secret("", 1024) {
                Ok(_) | Err(TtyError::TooLong) => {}
                Err(e) => {
                    // Best effort: the key must not stay on the screen.
                    let _ = write_tty(|tty| tty.write_all(CLEAR_SCREEN));
                    return Err(tty_exit(&e));
                }
            }
            write_tty(|tty| tty.write_all(CLEAR_SCREEN)).map_err(|e| tty_exit(&e))?;
        }
        let outcome = match prompt_or_none(
            "Type the recovery key to confirm (Enter alone shows it again): ",
            MAX_KEY_INPUT,
        )? {
            Some(typed) => check_confirmation(key, &typed),
            None => Confirmation::Typo(RecoveryKeyError::TooLong),
        };
        match &outcome {
            Confirmation::Typo(e) => eprintln!("serafd: {e}"),
            Confirmation::Different => {
                eprintln!(
                    "serafd: that is a valid recovery key, but not the one shown: type the key shown above"
                );
            }
            Confirmation::Match | Confirmation::ShowAgain => {}
        }
        match tracker.next(&outcome) {
            Step::Done => return Ok(()),
            Step::ShowSheet => show = true,
            Step::Retry => show = false,
            Step::GiveUp => {
                eprintln!(
                    "serafd: the recovery key was not confirmed; nothing was changed: run the command again"
                );
                return Err(EXIT_DENIED);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sheet(heading: &str, key: &RecoveryKey) -> String {
        let mut out = Vec::new();
        write_sheet(&mut out, heading, key).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_sheet_has_the_grouped_key_and_its_id_and_fits_80_columns() {
        let key = RecoveryKey::generate().unwrap();
        let text = sheet("Recovery key", &key);
        let written = key.to_text();
        assert!(text.contains(&format!("Recovery key (ID {})", key.id())));
        // The key is one line, with the indentation and nothing else on it.
        let line = text
            .lines()
            .find(|l| l.contains(written.expose_secret()))
            .unwrap();
        // `eq` keeps the secret out of an assertion failure message.
        assert!(line.eq(&format!("    {}", written.expose_secret())));
        assert_eq!(written.expose_secret().split('-').count(), 14);
        for line in text.lines() {
            assert!(line.chars().count() <= 80, "{line:?}");
        }
        assert!(text.ends_with("Press Enter when you have saved it.\n"));
        assert!(sheet("New recovery key", &key).contains("New recovery key (ID "));
    }

    #[test]
    fn only_the_word_yes_is_a_yes() {
        for answer in ["yes", "YES", " Yes \n"] {
            assert!(is_yes(answer), "{answer:?}");
        }
        for answer in ["", "y", "ye", "yess", "no", "yes please", "1"] {
            assert!(!is_yes(answer), "{answer:?}");
        }
    }

    #[test]
    fn check_confirmation_covers_every_outcome() {
        let shown = RecoveryKey::generate().unwrap();
        let text = shown.to_text();
        let typed = text.expose_secret();
        assert_eq!(
            check_confirmation(&shown, typed.as_bytes()),
            Confirmation::Match
        );
        // Pasting without hyphens and in lower case works too.
        let loose = typed.replace('-', "").to_lowercase();
        assert_eq!(
            check_confirmation(&shown, loose.as_bytes()),
            Confirmation::Match
        );
        assert_eq!(check_confirmation(&shown, b""), Confirmation::ShowAgain);
        assert_eq!(
            check_confirmation(&shown, b"ABCD-EFGH"),
            Confirmation::Typo(RecoveryKeyError::WrongLength { found: 8 })
        );
        // One wrong symbol is a checksum error, not "a different key".
        let mut broken = typed.as_bytes().to_vec();
        broken[0] = if broken[0] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            check_confirmation(&shown, &broken),
            Confirmation::Typo(RecoveryKeyError::Checksum)
        );
        let other = RecoveryKey::generate().unwrap();
        assert_eq!(
            check_confirmation(&shown, other.to_text().expose_secret().as_bytes()),
            Confirmation::Different
        );
    }

    #[test]
    fn the_tracker_bounds_show_again_and_failures() {
        let mut t = ConfirmTracker::default();
        assert_eq!(t.next(&Confirmation::ShowAgain), Step::ShowSheet);
        assert_eq!(t.next(&Confirmation::ShowAgain), Step::ShowSheet);
        assert_eq!(t.next(&Confirmation::ShowAgain), Step::ShowSheet);
        assert_eq!(t.next(&Confirmation::ShowAgain), Step::GiveUp);

        let mut t = ConfirmTracker::default();
        assert_eq!(t.next(&Confirmation::Different), Step::Retry);
        assert_eq!(
            t.next(&Confirmation::Typo(RecoveryKeyError::Checksum)),
            Step::Retry
        );
        assert_eq!(t.next(&Confirmation::Different), Step::GiveUp);

        // The two counters are independent, and a match always finishes.
        let mut t = ConfirmTracker::default();
        assert_eq!(t.next(&Confirmation::Different), Step::Retry);
        assert_eq!(t.next(&Confirmation::ShowAgain), Step::ShowSheet);
        assert_eq!(t.next(&Confirmation::Different), Step::Retry);
        assert_eq!(t.next(&Confirmation::Match), Step::Done);
    }

    #[test]
    fn attempts_allow_exactly_the_maximum() {
        let mut a = Attempts::new(3);
        assert!(a.fail());
        assert!(a.fail());
        assert!(!a.fail());
        assert!(!a.fail());
    }

    #[test]
    fn a_new_passphrase_pair_is_checked() {
        let good = b"a long enough passphrase";
        assert_eq!(check_new_pair(good, good), Ok(()));
        assert_eq!(
            check_new_pair(good, b"a long enough passphrasf"),
            Err("the passphrases do not match: type the same passphrase twice".into())
        );
        let short = check_new_pair(b"short", b"short").unwrap_err();
        assert!(short.contains("short") || short.contains("16"), "{short}");
        assert!(
            check_new_pair(
                b"bad \x07 control characters",
                b"bad \x07 control characters"
            )
            .is_err()
        );
        assert!(check_new_pair(&[0xff; 20], &[0xff; 20]).is_err());
    }

    #[test]
    fn an_entered_key_must_parse_and_be_the_stores() {
        let key = RecoveryKey::generate().unwrap();
        let text = key.to_text();
        let ok = check_entered_key(text.expose_secret().as_bytes(), key.id()).unwrap();
        assert!(ok.same_key(&key));

        let older = RecoveryKey::generate().unwrap();
        let err =
            check_entered_key(older.to_text().expose_secret().as_bytes(), key.id()).unwrap_err();
        assert!(
            err.contains(&format!("this is recovery key {}", older.id())),
            "{err}"
        );
        assert!(
            err.contains(&format!("current recovery key is {}", key.id())),
            "{err}"
        );
        assert!(err.contains("older key"), "{err}");

        let err = check_entered_key(b"nonsense", key.id()).unwrap_err();
        assert!(err.contains("characters"), "{err}");
        // Messages never contain the typed key.
        assert!(!err.contains("nonsense"));
    }
}
