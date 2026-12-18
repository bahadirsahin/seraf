//! Value formats (ADR 0026): Text, Multiline text and File.
//!
//! One implementation of the rules for new values, the line count and the checks, used by the
//! store, the admin UI handler and `serafd var set`. Nothing here ever puts content into an
//! error, a `Debug` output or a warning: errors and warnings name a code or a count at most.
//!
//! Plaintext handling: input is borrowed as `&str`; anything this module builds from it
//! (a normalized copy, a decoded file) lives in a zeroizing container and is wiped on every
//! path, including the error paths.

use std::fmt;
use std::str::FromStr;

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::{MAX_VALUE_LEN, SecretValue};

/// Maximum size of a file, in bytes (48 KiB). Its base64 form is exactly [`MAX_VALUE_LEN`].
pub const MAX_FILE_BYTES: usize = 49_152;

/// Maximum length of a file name, in bytes.
pub const MAX_FILE_NAME_LEN: usize = 128;

// 4/3 of a file must fit what is stored; the file name is length-prefixed with one byte.
const _: () = assert!(MAX_FILE_BYTES / 3 * 4 == MAX_VALUE_LEN);
const _: () = assert!(MAX_FILE_NAME_LEN <= 255);

/// How a value is entered, stored and delivered (ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValueFormat {
    /// Tokens, URLs and flags: no line break in a new value.
    Text,
    /// SSH keys, PEM, kubeconfig: UTF-8 with line breaks; CRLF becomes LF.
    Multiline,
    /// A binary file, stored as canonical base64 with its file name.
    File,
}

impl ValueFormat {
    /// The code stored in the database and bound into the encryption context: 1, 2 or 3.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Text => 1,
            Self::Multiline => 2,
            Self::File => 3,
        }
    }

    /// The format with this code, if there is one.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Text),
            2 => Some(Self::Multiline),
            3 => Some(Self::File),
            _ => None,
        }
    }

    /// `text`, `multiline` or `file`: what listings, flags and audit entries show.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Multiline => "multiline",
            Self::File => "file",
        }
    }
}

impl fmt::Display for ValueFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The text is not a value format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownFormat;

impl fmt::Display for UnknownFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown value format: choose text, multiline or file")
    }
}

impl std::error::Error for UnknownFormat {}

impl FromStr for ValueFormat {
    type Err = UnknownFormat;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "text" => Ok(Self::Text),
            "multiline" => Ok(Self::Multiline),
            "file" => Ok(Self::File),
            _ => Err(UnknownFormat),
        }
    }
}

/// Why a string is not a valid [`FileName`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileNameError {
    /// Nothing, or only spaces, is left after the last `/` or `\`.
    Empty,
    /// More than [`MAX_FILE_NAME_LEN`] bytes.
    TooLong {
        /// Length in bytes.
        len: usize,
    },
    /// A control character.
    ControlCharacter,
    /// An invisible or text-direction character (see `is_hidden_char`).
    HiddenCharacter,
    /// `.` or `..`.
    Dots,
    /// A name read back from storage that is not in the form [`FileName::new`] produces.
    NotCanonical,
}

impl fmt::Display for FileNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str(
                "The file name is empty. Give a file name of 1 to 128 bytes, or leave it out.",
            ),
            Self::TooLong { len } => write!(
                f,
                "The file name is {len} bytes long. Give a file name of at most {MAX_FILE_NAME_LEN} bytes."
            ),
            Self::ControlCharacter => f.write_str(
                "The file name contains a control character. Give a file name made of printable characters.",
            ),
            Self::HiddenCharacter => f.write_str(
                "The file name contains a hidden character. Rename the file and try again.",
            ),
            Self::Dots => f.write_str(
                "The file name cannot be \".\" or \"..\". Give the name of the file, such as release.jks.",
            ),
            Self::NotCanonical => f.write_str(
                "The file name is not in its stored form. Give only the name, without a path.",
            ),
        }
    }
}

impl std::error::Error for FileNameError {}

/// Invisible, blank and text-direction characters that could make a name look like another
/// (the list of ADR 0026). Stored names are checked again when read, so this list may shrink
/// after a release but never grow. U+FE0F stays allowed, because common emoji contain it.
const fn is_hidden_char(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{34F}'
            | '\u{61C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0D}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// The original name of a File value: 1 to 128 bytes of UTF-8, no control or
/// hidden characters, not only spaces, not `.` or `..`, and only the last path component
/// (ADR 0026). It is shown to people and gives
/// the extension of the files `seraf run` writes; it is never used as a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileName(String);

impl FileName {
    /// Keeps the part after the last `/` or `\` and validates it.
    ///
    /// # Errors
    ///
    /// A [`FileNameError`] if nothing or only spaces are left, it is longer than
    /// [`MAX_FILE_NAME_LEN`] bytes, it has a control or hidden character, or it is `.` or `..`.
    pub fn new(raw: &str) -> Result<Self, FileNameError> {
        let name = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
        if name.is_empty() {
            return Err(FileNameError::Empty);
        }
        if name.len() > MAX_FILE_NAME_LEN {
            return Err(FileNameError::TooLong { len: name.len() });
        }
        if name.chars().any(char::is_control) {
            return Err(FileNameError::ControlCharacter);
        }
        if name.chars().any(is_hidden_char) {
            return Err(FileNameError::HiddenCharacter);
        }
        if name.chars().all(char::is_whitespace) {
            return Err(FileNameError::Empty);
        }
        if name == "." || name == ".." {
            return Err(FileNameError::Dots);
        }
        Ok(Self(name.to_owned()))
    }

    /// A name read back from storage: valid, and already only its last component.
    ///
    /// # Errors
    ///
    /// As [`FileName::new`], and [`FileNameError::NotCanonical`] if it holds a path.
    pub fn from_stored(stored: &str) -> Result<Self, FileNameError> {
        let name = Self::new(stored)?;
        if name.0 == stored {
            Ok(name)
        } else {
            Err(FileNameError::NotCanonical)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The extension, if it has 1 to 16 ASCII letters or digits (ADR 0026: it is what
    /// `seraf run` appends to the file it writes). A name that starts with its only dot has
    /// none.
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        let (stem, ext) = self.0.rsplit_once('.')?;
        let fits = (1..=16).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric());
        (fits && !stem.is_empty()).then_some(ext)
    }
}

impl fmt::Display for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A check that warns and never blocks (ADR 0026). The code and the text are used in the
/// form, in the notice after saving and on standard error of `serafd var set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Warning {
    /// A PEM block whose label ends in `PRIVATE KEY`, ending with a line break.
    PrivateKey,
    /// The same, without a final line break.
    NoFinalNewline,
    /// A `-----BEGIN X-----` that does not parse as PEM.
    PemInvalid,
}

impl Warning {
    /// Every warning, in the order they are listed.
    pub const ALL: [Self; 3] = [Self::PrivateKey, Self::NoFinalNewline, Self::PemInvalid];

    const fn bit(self) -> u8 {
        match self {
            Self::PrivateKey => 1,
            Self::NoFinalNewline => 2,
            Self::PemInvalid => 4,
        }
    }

    /// The code: `private-key`, `no-final-newline` or `pem-invalid`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key",
            Self::NoFinalNewline => "no-final-newline",
            Self::PemInvalid => "pem-invalid",
        }
    }

    /// The one text of this warning.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::PrivateKey => "Looks like a private key: kept with its final newline.",
            Self::NoFinalNewline => {
                "Looks like a private key without a final newline. Some tools, such as OpenSSH, refuse it."
            }
            Self::PemInvalid => {
                "Looks like a PEM block, but it does not parse. It is saved as typed."
            }
        }
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// A set of [`Warning`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Warnings(u8);

impl Warnings {
    /// No warning.
    pub const NONE: Self = Self(0);

    /// Whether there is no warning.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `warning` is in the set.
    #[must_use]
    pub const fn contains(self, warning: Warning) -> bool {
        self.0 & warning.bit() != 0
    }

    #[must_use]
    const fn with(self, warning: Warning) -> Self {
        Self(self.0 | warning.bit())
    }

    /// The warnings in the set, in the order of [`Warning::ALL`].
    pub fn iter(self) -> impl Iterator<Item = Warning> {
        Warning::ALL.into_iter().filter(move |w| self.contains(*w))
    }

    /// The codes separated by commas, for audit entries (`private-key,pem-invalid`); empty
    /// without a warning.
    #[must_use]
    pub fn codes(self) -> String {
        self.iter().map(Warning::code).collect::<Vec<_>>().join(",")
    }
}

/// What normalization of a Multiline value changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Normalized {
    /// At least one CRLF became LF.
    pub crlf: bool,
    /// A leading UTF-8 byte order mark was removed.
    pub bom: bool,
}

impl Normalized {
    /// Whether nothing was changed.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.crlf && !self.bom
    }

    /// `bom`, `crlf` or `bom,crlf` for audit entries; empty if nothing was changed.
    #[must_use]
    pub fn codes(self) -> String {
        match (self.bom, self.crlf) {
            (false, false) => String::new(),
            (true, false) => "bom".to_owned(),
            (false, true) => "crlf".to_owned(),
            (true, true) => "bom,crlf".to_owned(),
        }
    }
}

/// A size as KiB with one decimal, rounded up, for the errors that name a limit.
fn kib(bytes: usize) -> String {
    let tenths = (bytes * 10).div_ceil(1024);
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Why a new value does not fit its format (ADR 0026). The texts are the ones the admin UI
/// shows; they never contain content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueRuleError {
    /// A Text value with a line break.
    TextLineBreak,
    /// A Text or Multiline value over [`MAX_VALUE_LEN`] bytes.
    TooLong {
        /// Size in bytes.
        len: usize,
    },
    /// A NUL byte in a Text or Multiline value.
    ContainsNul,
    /// A file over [`MAX_FILE_BYTES`] bytes.
    FileTooLarge {
        /// Size of the file in bytes (an estimate when the content is not valid base64).
        len: usize,
        /// The file name, if there is one.
        name: Option<String>,
    },
    /// A file of 0 bytes.
    FileEmpty,
    /// The content of a File is not canonical, padded, standard base64 on one line.
    FileNotBase64,
    /// A file name given with a format other than File.
    FileNameWithoutFile,
}

impl fmt::Display for ValueRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextLineBreak => f.write_str(
                "A Text value cannot contain a line break. Choose Multiline text for values with line breaks.",
            ),
            Self::TooLong { len } => write!(
                f,
                "The value must be 64 KiB or smaller. It is {} KiB.",
                kib(*len)
            ),
            Self::ContainsNul => f.write_str(
                "A value cannot contain a NUL character. Remove it, or choose File for binary content.",
            ),
            Self::FileTooLarge { len, name } => {
                write!(
                    f,
                    "The file must be 48 KiB or smaller, which is 64 KiB as base64. {} is {} KiB.",
                    name.as_deref().unwrap_or("The file"),
                    kib(*len)
                )
            }
            Self::FileEmpty => f.write_str("The file is empty. Choose a file that has content."),
            Self::FileNotBase64 => f.write_str(
                "The file content is not canonical base64 (standard alphabet, padded, one line). Choose the file again.",
            ),
            Self::FileNameWithoutFile => f.write_str(
                "A file name only goes with the File format. Remove the file name, or choose File.",
            ),
        }
    }
}

impl std::error::Error for ValueRuleError {}

/// Why a format cannot change without a new value (ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatChangeError {
    /// To File: bytes are never reinterpreted as base64.
    ToFileNeedsValue,
    /// From File: base64 is never reinterpreted as text.
    FromFileNeedsValue,
    /// Multiline to Text, and the content has a line break.
    LineBreakInText,
}

impl fmt::Display for FormatChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ToFileNeedsValue => {
                "Choose a file. Changing the format to File needs a new value."
            }
            Self::FromFileNeedsValue => {
                "Enter a value. Changing the format from File needs a new value."
            }
            Self::LineBreakInText => {
                "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
            }
        })
    }
}

impl std::error::Error for FormatChangeError {}

/// Whether `s` has a CR or an LF.
#[must_use]
pub fn has_line_break(s: &str) -> bool {
    s.bytes().any(|b| b == b'\n' || b == b'\r')
}

/// The number of lines of `content`: LF characters, plus one if it is not empty and does not
/// end with LF (ADR 0026). The admin UI's script counts the same way.
#[must_use]
#[allow(
    clippy::naive_bytecount,
    reason = "at most 64 KiB; not worth a dependency"
)]
pub fn count_lines(content: &[u8]) -> u32 {
    let lf = content.iter().filter(|b| **b == b'\n').count();
    let open = usize::from(content.last().is_some_and(|b| *b != b'\n'));
    // At most MAX_VALUE_LEN bytes in practice; saturate for anything larger.
    u32::try_from(lf + open).unwrap_or(u32::MAX)
}

/// A new value that passed the rules of its format.
///
/// It holds only what the caller needs besides the original: a normalized copy (in a
/// zeroizing container) if normalization changed anything, the line count, the warnings.
/// `Debug` shows no content.
#[derive(Debug)]
pub struct Checked {
    format: ValueFormat,
    replacement: Option<SecretValue>,
    normalized: Normalized,
    line_count: Option<u32>,
    warnings: Warnings,
    content_len: usize,
}

impl Checked {
    /// The format the value was checked for.
    #[must_use]
    pub const fn format(&self) -> ValueFormat {
        self.format
    }

    /// What normalization changed.
    #[must_use]
    pub const fn normalized(&self) -> Normalized {
        self.normalized
    }

    /// The number of lines: for Text and Multiline, always; for a File, only if its content is
    /// UTF-8 text without NUL (otherwise `None`: the UI shows "binary").
    #[must_use]
    pub const fn line_count(&self) -> Option<u32> {
        self.line_count
    }

    /// The warnings (Multiline only).
    #[must_use]
    pub const fn warnings(&self) -> Warnings {
        self.warnings
    }

    /// The size of the content in bytes: the text itself, or the decoded file.
    #[must_use]
    pub const fn content_len(&self) -> usize {
        self.content_len
    }

    /// The value to store: the normalized copy if normalization changed anything, else
    /// `original`, which must be the text this was checked from.
    #[must_use]
    pub fn content<'a>(&'a self, original: &'a str) -> &'a str {
        self.replacement
            .as_ref()
            .map_or(original, SecretValue::expose_secret)
    }
}

/// Applies the rules of `format` to a new value (ADR 0026), without storing anything.
///
/// - **Text:** no CR or LF, at most [`MAX_VALUE_LEN`] bytes, no NUL.
/// - **Multiline:** a leading byte order mark is removed and CRLF becomes LF; then at most
///   [`MAX_VALUE_LEN`] bytes and no NUL. The checks run on the result.
/// - **File:** `input` is canonical padded standard base64 of 1 to [`MAX_FILE_BYTES`] bytes.
///   Nothing is changed. `file_name` is optional.
///
/// # Errors
///
/// A [`ValueRuleError`], which names no content.
pub fn check_new_value(
    format: ValueFormat,
    input: &str,
    file_name: Option<&FileName>,
) -> Result<Checked, ValueRuleError> {
    if format != ValueFormat::File && file_name.is_some() {
        return Err(ValueRuleError::FileNameWithoutFile);
    }
    match format {
        ValueFormat::Text => {
            if has_line_break(input) {
                return Err(ValueRuleError::TextLineBreak);
            }
            check_text(input, ValueFormat::Text)
        }
        ValueFormat::Multiline => {
            let (replacement, normalized) = normalize(input);
            let text = replacement
                .as_ref()
                .map_or(input, SecretValue::expose_secret);
            let mut checked = check_text(text, ValueFormat::Multiline)?;
            checked.replacement = replacement;
            checked.normalized = normalized;
            Ok(checked)
        }
        ValueFormat::File => check_file(input, file_name),
    }
}

fn check_text(text: &str, format: ValueFormat) -> Result<Checked, ValueRuleError> {
    if text.len() > MAX_VALUE_LEN {
        return Err(ValueRuleError::TooLong { len: text.len() });
    }
    if text.contains('\0') {
        return Err(ValueRuleError::ContainsNul);
    }
    let warnings = if format == ValueFormat::Multiline {
        scan_pem(text)
    } else {
        Warnings::NONE
    };
    Ok(Checked {
        format,
        replacement: None,
        normalized: Normalized::default(),
        line_count: Some(count_lines(text.as_bytes())),
        warnings,
        content_len: text.len(),
    })
}

/// The Multiline normalization: `None` for the copy if nothing changed.
fn normalize(input: &str) -> (Option<SecretValue>, Normalized) {
    let body = input.strip_prefix('\u{feff}');
    let bom = body.is_some();
    let rest = body.unwrap_or(input);
    let crlf = rest.contains("\r\n");
    if !bom && !crlf {
        return (None, Normalized::default());
    }
    // Sized up front: it never reallocates, so no unwiped copy is left behind.
    let mut out = Zeroizing::new(String::with_capacity(rest.len()));
    if crlf {
        let mut parts = rest.split("\r\n");
        if let Some(first) = parts.next() {
            out.push_str(first);
        }
        for part in parts {
            out.push('\n');
            out.push_str(part);
        }
    } else {
        out.push_str(rest);
    }
    (Some(SecretValue(out)), Normalized { crlf, bom })
}

fn check_file(input: &str, file_name: Option<&FileName>) -> Result<Checked, ValueRuleError> {
    let too_large = |len: usize| ValueRuleError::FileTooLarge {
        len,
        name: file_name.map(|n| n.as_str().to_owned()),
    };
    if input.is_empty() {
        return Err(ValueRuleError::FileEmpty);
    }
    if input.len() > MAX_VALUE_LEN {
        return Err(too_large(input.len() / 4 * 3));
    }
    if !input.len().is_multiple_of(4) || !input.is_ascii() {
        return Err(ValueRuleError::FileNotBase64);
    }
    // The decoded bytes live in a zeroizing buffer, sized for the longest result.
    let mut buf = Zeroizing::new(vec![0_u8; input.len() / 4 * 3]);
    let decoded =
        Base64::decode(input.as_bytes(), &mut buf).map_err(|_| ValueRuleError::FileNotBase64)?;
    let len = decoded.len();
    if len == 0 {
        return Err(ValueRuleError::FileEmpty);
    }
    if len > MAX_FILE_BYTES {
        return Err(too_large(len));
    }
    let line_count = std::str::from_utf8(decoded)
        .ok()
        .filter(|text| !text.contains('\0'))
        .map(|text| count_lines(text.as_bytes()));
    Ok(Checked {
        format: ValueFormat::File,
        replacement: None,
        normalized: Normalized::default(),
        line_count,
        warnings: Warnings::NONE,
        content_len: len,
    })
}

/// The line count and warnings of content that is kept as it is (ADR 0026: normalization
/// applies to new values only, and the checks run on the kept content). For [`ValueFormat::Text`]
/// and [`ValueFormat::Multiline`]; a File is not text.
#[must_use]
pub fn inspect_kept(format: ValueFormat, content: &str) -> (u32, Warnings) {
    let warnings = if format == ValueFormat::Multiline {
        scan_pem(content)
    } else {
        Warnings::NONE
    };
    (count_lines(content.as_bytes()), warnings)
}

/// One line of a value, without its line break (a CR before the LF is dropped too).
struct Line<'a> {
    text: &'a str,
    /// Whether an LF ended it.
    terminated: bool,
}

fn lines_of(text: &str) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (raw, terminated, next) = match rest.find('\n') {
            Some(i) => (&rest[..i], true, &rest[i + 1..]),
            None => (rest, false, ""),
        };
        out.push(Line {
            text: raw.strip_suffix('\r').unwrap_or(raw),
            terminated,
        });
        rest = next;
    }
    out
}

/// The label of a `-----<which> X-----` line, if it is one (RFC 7468 boundary lines).
fn boundary_label<'a>(line: &'a str, which: &str) -> Option<&'a str> {
    let inner = line.trim().strip_prefix("-----")?.strip_suffix("-----")?;
    let label = inner.strip_prefix(which)?.strip_prefix(' ')?;
    let printable = label.bytes().all(|b| (0x20..=0x7e).contains(&b));
    let edges_ok = !label.starts_with([' ', '-']) && !label.ends_with([' ', '-']);
    (!label.is_empty() && printable && edges_ok).then_some(label)
}

/// Whether the lines between a BEGIN and an END line are a base64 body, with the RFC 1421
/// headers `Proc-Type` and `DEK-Info` allowed before it (RFC 7468 section 2).
fn body_is_base64(body: &[Line<'_>]) -> bool {
    let mut rest = body;
    let is_header =
        |l: &Line<'_>| l.text.starts_with("Proc-Type:") || l.text.starts_with("DEK-Info:");
    if rest.first().is_some_and(is_header) {
        let end = rest.iter().position(|l| l.text.trim().is_empty());
        let Some(end) = end else { return false };
        if !rest[..end].iter().all(is_header) {
            return false;
        }
        rest = &rest[end + 1..];
    }
    let mut data_len = 0_usize;
    let mut padding = 0_usize;
    for line in rest {
        let text = line.text.trim_end();
        if text.trim().is_empty() {
            continue;
        }
        for b in text.bytes() {
            match b {
                b'=' => padding += 1,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if padding == 0 => {
                    data_len += 1;
                }
                _ => return false,
            }
        }
    }
    data_len > 0 && padding <= 2 && (data_len + padding).is_multiple_of(4)
}

/// The three checks of ADR 0026 on the text of a Multiline value. No other parsing.
fn scan_pem(text: &str) -> Warnings {
    let lines = lines_of(text);
    let mut found = Warnings::NONE;
    let mut i = 0;
    while i < lines.len() {
        let Some(label) = boundary_label(lines[i].text, "BEGIN") else {
            i += 1;
            continue;
        };
        // The block runs to the next END line, or stops short at the next BEGIN or the end.
        let mut j = i + 1;
        let mut end = None;
        while j < lines.len() {
            if boundary_label(lines[j].text, "BEGIN").is_some() {
                break;
            }
            if let Some(end_label) = boundary_label(lines[j].text, "END") {
                end = Some(end_label);
                break;
            }
            j += 1;
        }
        let (last, parses, next) = match end {
            Some(end_label) => (
                j,
                end_label == label && body_is_base64(&lines[i + 1..j]),
                j + 1,
            ),
            None => (j - 1, false, j),
        };
        if !parses {
            found = found.with(Warning::PemInvalid);
        }
        if label.ends_with("PRIVATE KEY") {
            found = found.with(if lines[last].terminated {
                Warning::PrivateKey
            } else {
                Warning::NoFinalNewline
            });
        }
        i = next;
    }
    found
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::assert_is_empty)]
mod tests {
    use super::*;

    /// A fake PEM block, assembled at run time so that no scanner sees a key in the source.
    fn pem(label: &str, body: &str, final_newline: bool) -> String {
        let mut out = format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----");
        if final_newline {
            out.push('\n');
        }
        out
    }

    fn fake_body() -> String {
        // A full line, then a short last line with padding, of an obviously fake text.
        let one = Base64::encode_string(&[b'x'; 48]);
        let two = Base64::encode_string(b"fake");
        format!("{one}\n{two}")
    }

    fn warn(text: &str) -> Vec<&'static str> {
        check_new_value(ValueFormat::Multiline, text, None)
            .unwrap()
            .warnings()
            .iter()
            .map(Warning::code)
            .collect()
    }

    #[test]
    fn format_codes_and_names() {
        for (f, code, name) in [
            (ValueFormat::Text, 1, "text"),
            (ValueFormat::Multiline, 2, "multiline"),
            (ValueFormat::File, 3, "file"),
        ] {
            assert_eq!(f.code(), code);
            assert_eq!(ValueFormat::from_code(code), Some(f));
            assert_eq!(f.to_string(), name);
            assert_eq!(name.parse::<ValueFormat>().unwrap(), f);
        }
        assert_eq!(ValueFormat::from_code(0), None);
        assert_eq!(ValueFormat::from_code(4), None);
        assert!("Text".parse::<ValueFormat>().is_err());
        assert!("".parse::<ValueFormat>().is_err());
    }

    #[test]
    fn file_names_keep_the_last_component() {
        for (raw, kept) in [
            ("release.jks", "release.jks"),
            ("/etc/ssh/id_ed25519", "id_ed25519"),
            ("C:\\Users\\me\\key.p12", "key.p12"),
            ("a/b\\c/d.txt", "d.txt"),
            ("../../x.pem", "x.pem"),
            ("my key.p12", "my key.p12"),
            ("ключ.pem", "ключ.pem"),
        ] {
            assert_eq!(FileName::new(raw).unwrap().as_str(), kept, "{raw}");
        }
    }

    #[test]
    fn file_names_are_checked() {
        assert_eq!(FileName::new(""), Err(FileNameError::Empty));
        assert_eq!(FileName::new("dir/"), Err(FileNameError::Empty));
        assert_eq!(FileName::new("a\\"), Err(FileNameError::Empty));
        assert_eq!(FileName::new("."), Err(FileNameError::Dots));
        assert_eq!(FileName::new(".."), Err(FileNameError::Dots));
        assert_eq!(FileName::new("x/.."), Err(FileNameError::Dots));
        for bad in ["a\nb", "a\tb", "a\0b", "a\u{7f}b", "a\u{85}b", "\u{1b}[0m"] {
            assert_eq!(
                FileName::new(bad),
                Err(FileNameError::ControlCharacter),
                "{bad:?}"
            );
        }
        assert!(FileName::new(&"a".repeat(128)).is_ok());
        assert_eq!(
            FileName::new(&"a".repeat(129)),
            Err(FileNameError::TooLong { len: 129 })
        );
        // Bytes, not characters: 64 two-byte characters fit, 65 do not.
        assert!(FileName::new(&"é".repeat(64)).is_ok());
        assert_eq!(
            FileName::new(&"é".repeat(65)),
            Err(FileNameError::TooLong { len: 130 })
        );
        assert!(FileName::new(".hidden").is_ok());
        assert!(FileName::new("...").is_ok());
    }

    #[test]
    fn hidden_characters_are_refused_at_both_ends_of_every_range() {
        let hidden = [
            '\u{AD}',
            '\u{34F}',
            '\u{61C}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180F}',
            '\u{200B}',
            '\u{200F}',
            '\u{2028}',
            '\u{202E}',
            '\u{2060}',
            '\u{206F}',
            '\u{2800}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0D}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{FFF0}',
            '\u{FFFB}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0000}',
            '\u{E0FFF}',
        ];
        for c in hidden {
            let name = format!("a{c}b.pem");
            assert_eq!(
                FileName::new(&name),
                Err(FileNameError::HiddenCharacter),
                "{c:?}"
            );
            assert_eq!(
                FileName::from_stored(&name),
                Err(FileNameError::HiddenCharacter),
                "{c:?}"
            );
        }
        // Neighbours just outside the ranges are ordinary characters.
        for c in [
            '\u{AC}',
            '\u{AE}',
            '\u{34E}',
            '\u{350}',
            '\u{61B}',
            '\u{61D}',
            '\u{115E}',
            '\u{1161}',
            '\u{17B3}',
            '\u{17B6}',
            '\u{180A}',
            '\u{1810}',
            '\u{200A}',
            '\u{2010}',
            '\u{2027}',
            '\u{202F}',
            '\u{205F}',
            '\u{2070}',
            '\u{27FF}',
            '\u{2801}',
            '\u{3163}',
            '\u{3165}',
            '\u{FDFF}',
            '\u{FE0E}',
            '\u{FEFE}',
            '\u{FF00}',
            '\u{FF9F}',
            '\u{FFA1}',
            '\u{FFEF}',
            '\u{FFFC}',
            '\u{1BC9F}',
            '\u{1BCA4}',
            '\u{1D172}',
            '\u{1D17B}',
            '\u{DFFFF}',
            '\u{E1000}',
        ] {
            let name = format!("a{c}b.pem");
            assert!(FileName::new(&name).is_ok(), "{c:?}");
        }
        for ok in [
            "café.pem",
            "cafe\u{301}.pem",
            "ключ.pem",
            "鍵.p12",
            "key\u{1F511}.pem",
            "❤\u{FE0F}.pem",
            "a\u{A0}b.pem",
            "a\u{202F}b.pem",
            "a\u{3000}b.pem",
        ] {
            assert!(FileName::new(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn a_name_of_only_spaces_is_empty() {
        for blank in [" ", "   ", "\u{3000}", "\u{A0} ", "dir/ "] {
            assert_eq!(FileName::new(blank), Err(FileNameError::Empty), "{blank:?}");
        }
        assert!(FileName::new("my key.p12").is_ok());
    }

    #[test]
    fn stored_file_names_must_be_canonical() {
        assert!(FileName::from_stored("a.jks").is_ok());
        assert_eq!(
            FileName::from_stored("dir/a.jks"),
            Err(FileNameError::NotCanonical)
        );
        assert_eq!(FileName::from_stored(""), Err(FileNameError::Empty));
    }

    #[test]
    fn extensions() {
        let ext = |n: &str| FileName::new(n).unwrap().extension().map(str::to_owned);
        assert_eq!(ext("release.jks").as_deref(), Some("jks"));
        assert_eq!(ext("a.tar.gz").as_deref(), Some("gz"));
        assert_eq!(ext("noext"), None);
        assert_eq!(ext(".bashrc"), None);
        assert_eq!(ext("trailing."), None);
        assert_eq!(ext("a.p-12"), None);
        assert_eq!(ext("a.ключ"), None);
        assert_eq!(ext(&format!("a.{}", "x".repeat(16))), Some("x".repeat(16)));
        assert_eq!(ext(&format!("a.{}", "x".repeat(17))), None);
    }

    #[test]
    fn line_counts() {
        for (text, n) in [
            ("", 0),
            ("a", 1),
            ("a\n", 1),
            ("a\nb", 2),
            ("a\nb\n", 2),
            ("\n", 1),
            ("\n\n", 2),
            ("a\n\nb", 3),
        ] {
            assert_eq!(count_lines(text.as_bytes()), n, "{text:?}");
        }
    }

    #[test]
    fn text_refuses_line_breaks_in_new_values() {
        for bad in ["a\nb", "a\rb", "a\r\nb", "\n", "x\n"] {
            assert_eq!(
                check_new_value(ValueFormat::Text, bad, None).unwrap_err(),
                ValueRuleError::TextLineBreak,
                "{bad:?}"
            );
        }
        let ok = check_new_value(ValueFormat::Text, "token value", None).unwrap();
        assert_eq!(ok.line_count(), Some(1));
        assert_eq!(ok.content("token value"), "token value");
        assert!(ok.warnings().is_empty() && ok.normalized().is_empty());
        let empty = check_new_value(ValueFormat::Text, "", None).unwrap();
        assert_eq!(empty.line_count(), Some(0));
    }

    #[test]
    fn size_limits_of_text_and_multiline() {
        for format in [ValueFormat::Text, ValueFormat::Multiline] {
            assert!(check_new_value(format, &"a".repeat(65_536), None).is_ok());
            assert_eq!(
                check_new_value(format, &"a".repeat(65_537), None).unwrap_err(),
                ValueRuleError::TooLong { len: 65_537 }
            );
            assert_eq!(
                check_new_value(format, "a\0b", None).unwrap_err(),
                ValueRuleError::ContainsNul
            );
        }
        // Multiline is measured after normalization: 32768 CRLF pairs are 65536 bytes of LF.
        let crlf = "\r\n".repeat(32_769);
        let ok = check_new_value(ValueFormat::Multiline, &crlf, None).unwrap();
        assert_eq!(ok.content(&crlf).len(), 32_769);
    }

    #[test]
    fn size_error_texts() {
        assert_eq!(
            ValueRuleError::TooLong { len: 65_537 }.to_string(),
            "The value must be 64 KiB or smaller. It is 64.1 KiB."
        );
        assert_eq!(
            ValueRuleError::FileTooLarge {
                len: 49_153,
                name: Some("release.jks".to_owned())
            }
            .to_string(),
            "The file must be 48 KiB or smaller, which is 64 KiB as base64. release.jks is 48.1 KiB."
        );
        assert_eq!(
            ValueRuleError::FileEmpty.to_string(),
            "The file is empty. Choose a file that has content."
        );
        assert_eq!(
            ValueRuleError::TextLineBreak.to_string(),
            "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
        );
    }

    #[test]
    fn multiline_normalization() {
        let input = "\u{feff}a\r\nb\r\n";
        let ok = check_new_value(ValueFormat::Multiline, input, None).unwrap();
        assert_eq!(ok.content(input), "a\nb\n");
        assert_eq!(
            ok.normalized(),
            Normalized {
                crlf: true,
                bom: true
            }
        );
        assert_eq!(ok.normalized().codes(), "bom,crlf");
        assert_eq!(ok.line_count(), Some(2));
        assert_eq!(ok.content_len(), 4);

        let only_bom = check_new_value(ValueFormat::Multiline, "\u{feff}x", None).unwrap();
        assert_eq!(only_bom.content("\u{feff}x"), "x");
        assert_eq!(only_bom.normalized().codes(), "bom");

        let only_crlf = check_new_value(ValueFormat::Multiline, "a\r\nb", None).unwrap();
        assert_eq!(only_crlf.normalized().codes(), "crlf");

        // Only a leading mark goes; a lone CR stays; LF-only input is untouched.
        let keep = "a\u{feff}b\rc\n";
        let same = check_new_value(ValueFormat::Multiline, keep, None).unwrap();
        assert!(same.normalized().is_empty());
        assert_eq!(same.content(keep), keep);
        assert_eq!(same.normalized().codes(), "");
        // One mark only.
        let two = "\u{feff}\u{feff}x";
        let r = check_new_value(ValueFormat::Multiline, two, None).unwrap();
        assert_eq!(r.content(two), "\u{feff}x");
    }

    #[test]
    fn a_file_name_only_goes_with_a_file() {
        let name = FileName::new("a.txt").unwrap();
        for format in [ValueFormat::Text, ValueFormat::Multiline] {
            assert_eq!(
                check_new_value(format, "x", Some(&name)).unwrap_err(),
                ValueRuleError::FileNameWithoutFile
            );
        }
    }

    fn b64(bytes: &[u8]) -> String {
        Base64::encode_string(bytes)
    }

    #[test]
    fn file_limits() {
        let max = vec![0xa5_u8; MAX_FILE_BYTES];
        let ok = check_new_value(ValueFormat::File, &b64(&max), None).unwrap();
        assert_eq!(ok.content_len(), MAX_FILE_BYTES);
        assert_eq!(ok.line_count(), None, "binary content has no line count");
        assert_eq!(b64(&max).len(), MAX_VALUE_LEN);

        let over = vec![0xa5_u8; MAX_FILE_BYTES + 1];
        let name = FileName::new("big.bin").unwrap();
        assert!(matches!(
            check_new_value(ValueFormat::File, &b64(&over), Some(&name)).unwrap_err(),
            ValueRuleError::FileTooLarge { len: 49_155, name: Some(n) } if n == "big.bin"
        ));
        assert_eq!(
            check_new_value(ValueFormat::File, &b64(&[1]), None)
                .unwrap()
                .content_len(),
            1
        );
        assert_eq!(
            check_new_value(ValueFormat::File, "", None).unwrap_err(),
            ValueRuleError::FileEmpty
        );
    }

    #[test]
    fn file_base64_must_be_canonical() {
        for bad in [
            "QQ",         // unpadded
            "QQ=",        // short padding
            "QR==",       // non-zero trailing bits
            "QQ==\n",     // a line break
            "QQ== ",      // a space
            "Q Q==",      // inside space
            "QUJD\nREVG", // two lines
            "QU-_",       // url-safe alphabet
            "=QUJ",       // padding first
            "QQ==QQ==",   // padding in the middle
            "ééé=",       // not ascii
            "====",
        ] {
            assert_eq!(
                check_new_value(ValueFormat::File, bad, None).unwrap_err(),
                ValueRuleError::FileNotBase64,
                "{bad:?}"
            );
        }
        assert!(check_new_value(ValueFormat::File, "QQ==", None).is_ok());
        assert!(check_new_value(ValueFormat::File, "QUI=", None).is_ok());
        assert!(check_new_value(ValueFormat::File, "QUJD", None).is_ok());
    }

    #[test]
    fn a_text_file_has_a_line_count() {
        let text = b64(b"one\ntwo\nthree");
        let ok = check_new_value(ValueFormat::File, &text, None).unwrap();
        assert_eq!(ok.line_count(), Some(3));
        let nul = check_new_value(ValueFormat::File, &b64(b"text\0more"), None).unwrap();
        assert_eq!(nul.line_count(), None);
        let not_utf8 = check_new_value(ValueFormat::File, &b64(&[0xff, 0xfe, b'\n']), None);
        assert_eq!(not_utf8.unwrap().line_count(), None);
        // A file is never normalized: its CRLF survive.
        let crlf = b64(b"a\r\nb\r\n");
        let ok = check_new_value(ValueFormat::File, &crlf, None).unwrap();
        assert!(ok.normalized().is_empty());
        assert_eq!(ok.content(&crlf), crlf);
    }

    #[test]
    fn a_private_key_is_noted() {
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "EC PRIVATE KEY",
        ] {
            assert_eq!(
                warn(&pem(label, &fake_body(), true)),
                ["private-key"],
                "{label}"
            );
            assert_eq!(
                warn(&pem(label, &fake_body(), false)),
                ["no-final-newline"],
                "{label}"
            );
        }
        // Not a private key: no private-key note, still a block that parses.
        assert!(warn(&pem("CERTIFICATE", &fake_body(), true)).is_empty());
        assert!(warn(&pem("CERTIFICATE", &fake_body(), false)).is_empty());
        assert!(warn(&pem("PUBLIC KEY", &fake_body(), false)).is_empty());
        // Windows line endings are normalized first, so the key keeps its final newline.
        let crlf = pem("PRIVATE KEY", &fake_body(), true).replace('\n', "\r\n");
        assert_eq!(warn(&crlf), ["private-key"]);
    }

    #[test]
    fn broken_pem_is_noted() {
        let body = fake_body();
        let missing_end = format!("-----BEGIN CERTIFICATE-----\n{body}\n");
        assert_eq!(warn(&missing_end), ["pem-invalid"]);
        let mismatch = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END PUBLIC KEY-----\n");
        assert_eq!(warn(&mismatch), ["pem-invalid"]);
        let not_base64 =
            "-----BEGIN CERTIFICATE-----\nthis is not base64!\n-----END CERTIFICATE-----\n";
        assert_eq!(warn(not_base64), ["pem-invalid"]);
        let empty_body = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";
        assert_eq!(warn(empty_body), ["pem-invalid"]);
        let bad_length = "-----BEGIN CERTIFICATE-----\nQUJDR\n-----END CERTIFICATE-----\n";
        assert_eq!(warn(bad_length), ["pem-invalid"]);
        let bad_padding = "-----BEGIN CERTIFICATE-----\nQQ=A\n-----END CERTIFICATE-----\n";
        assert_eq!(warn(bad_padding), ["pem-invalid"]);
        // A truncated private key is both a private key and broken.
        let label = "PRIVATE KEY";
        let key = format!("-----BEGIN {label}-----\n{body}\n");
        assert_eq!(warn(&key), ["private-key", "pem-invalid"]);
        let key = format!("-----BEGIN {label}-----\n{body}");
        assert_eq!(warn(&key), ["no-final-newline", "pem-invalid"]);
        // A BEGIN inside an open block starts a new one.
        let nested = format!(
            "-----BEGIN CERTIFICATE-----\n{body}\n{}",
            pem("CERTIFICATE", &body, true)
        );
        assert_eq!(warn(&nested), ["pem-invalid"]);
    }

    #[test]
    fn pem_details_that_are_fine() {
        let body = fake_body();
        // RFC 1421 headers.
        let label = "RSA PRIVATE KEY";
        let encrypted = format!(
            "-----BEGIN {label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n{body}\n-----END {label}-----\n"
        );
        assert_eq!(warn(&encrypted), ["private-key"]);
        // Other headers do not parse.
        let other = format!(
            "-----BEGIN CERTIFICATE-----\nSubject: x\n\n{body}\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(warn(&other), ["pem-invalid"]);
        // Text around blocks, several blocks, a chain.
        let chain = format!(
            "notes\n{}\n{}",
            pem("CERTIFICATE", &body, true),
            pem("CERTIFICATE", &body, true)
        );
        assert!(warn(&chain).is_empty());
        // Padding and a short last line.
        let padded = "-----BEGIN CERTIFICATE-----\nQUJDREVGR0g=\n-----END CERTIFICATE-----\n";
        assert!(warn(padded).is_empty());
        // Plain text and half markers are not PEM.
        assert!(warn("just some text\nin lines\n").is_empty());
        assert!(warn("-----BEGIN-----\n").is_empty());
        assert!(warn("-----BEGIN X----\n").is_empty());
        assert!(warn("").is_empty());
    }

    #[test]
    fn only_multiline_values_are_checked() {
        let key = pem("PRIVATE KEY", &fake_body(), true);
        assert!(
            check_new_value(ValueFormat::File, &b64(key.as_bytes()), None)
                .unwrap()
                .warnings()
                .is_empty()
        );
        let (_, w) = inspect_kept(ValueFormat::Text, &key);
        assert!(w.is_empty());
        let (lines, w) = inspect_kept(ValueFormat::Multiline, &key);
        assert_eq!(lines, 4);
        assert!(w.contains(Warning::PrivateKey) && !w.contains(Warning::PemInvalid));
    }

    #[test]
    fn warning_codes_and_texts() {
        assert_eq!(Warning::PrivateKey.code(), "private-key");
        assert_eq!(Warning::NoFinalNewline.code(), "no-final-newline");
        assert_eq!(Warning::PemInvalid.code(), "pem-invalid");
        assert_eq!(
            Warning::PrivateKey.text(),
            "Looks like a private key: kept with its final newline."
        );
        assert_eq!(
            Warning::NoFinalNewline.text(),
            "Looks like a private key without a final newline. Some tools, such as OpenSSH, refuse it."
        );
        assert_eq!(
            Warning::PemInvalid.text(),
            "Looks like a PEM block, but it does not parse. It is saved as typed."
        );
        let both = Warnings::NONE
            .with(Warning::PemInvalid)
            .with(Warning::PrivateKey);
        assert_eq!(both.codes(), "private-key,pem-invalid");
        assert_eq!(Warnings::NONE.codes(), "");
    }

    #[test]
    fn debug_output_and_errors_hold_no_content() {
        let secret = "CONTENT-MARKER-123";
        let checked =
            check_new_value(ValueFormat::Multiline, &format!("{secret}\r\nx"), None).unwrap();
        assert!(!format!("{checked:?}").contains(secret));
        for text in [
            check_new_value(ValueFormat::Text, &format!("{secret}\n"), None)
                .unwrap_err()
                .to_string(),
            check_new_value(ValueFormat::File, secret, None)
                .unwrap_err()
                .to_string(),
            check_new_value(ValueFormat::Text, &format!("{secret}\0"), None)
                .unwrap_err()
                .to_string(),
        ] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    #[test]
    fn format_change_error_texts() {
        assert_eq!(
            FormatChangeError::ToFileNeedsValue.to_string(),
            "Choose a file. Changing the format to File needs a new value."
        );
        assert_eq!(
            FormatChangeError::FromFileNeedsValue.to_string(),
            "Enter a value. Changing the format from File needs a new value."
        );
    }
}
