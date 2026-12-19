//! The value field of the add and edit form, and the texts about sizes and formats that the
//! lists and the variable page share (ADR 0026).
//!
//! Everything the form's script needs is rendered here, once, from one Rust source: the hints,
//! the counters, the error texts (taken from `seraf_core`, with `{size}` and `{name}` in place
//! of the numbers) and the limits. The script never builds markup and never invents a text.
//! The contract between this module, `templates/value_field.html` and `value-field.js` is
//! written at the top of that template.
//!
//! Nothing here sees the size or line count of a secured Text value: [`VariableRow`] does not
//! carry them.

use seraf_core::{
    FileName, FormatChangeError, MAX_FILE_BYTES, MAX_VALUE_LEN, SecretValue, UnknownFormat,
    ValueFormat, ValueRuleError, Warning, check_new_value, count_lines,
};

use crate::vars::VariableRow;

/// A text file read into the box is refused above this many bytes, before it is decoded
/// (twice the largest value, so that a file with CRLF line endings still fits).
pub const MAX_LOAD_BYTES: usize = 131_072;

/// Shown when a file loaded into the box is not UTF-8 text (ADR 0026, approved 2026-12-18).
const NOT_TEXT: &str = "This file is not text. Choose File as the format.";

// ---- shell words ------------------------------------------------------------------------

/// A word for a POSIX shell: as it is if it has only ASCII letters, digits, `.`, `_` and `-`,
/// otherwise in single quotes with each `'` written as `'\''`. A name that starts with `-`
/// gets `./` in front, so that it is not read as an option. The form's script does the same;
/// `tests/ui/fixtures/value-checks.json` holds the cases both must agree on.
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let word = if plain {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    };
    if s.starts_with('-') {
        format!("./{word}")
    } else {
        word
    }
}

/// `seraf get KEY --to-file NAME` for a file value. Without a file name the key is the path.
pub fn runner_command(key: &str, file_name: Option<&FileName>) -> String {
    let name = file_name.map_or(key, FileName::as_str);
    format!("seraf get {key} --to-file {}", shell_word(name))
}

// ---- sizes ------------------------------------------------------------------------------

/// `2.7 KiB`: one decimal, rounded up, as `file_size_text` of `serafd var ls`.
pub fn kib_text(bytes: u64) -> String {
    format!("{} KiB", kib_number(bytes))
}

fn kib_number(bytes: u64) -> String {
    let tenths = (u128::from(bytes) * 10).div_ceil(1024);
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// `27 lines`, `1 line`.
fn lines_text(n: u64) -> String {
    if n == 1 {
        "1 line".to_owned()
    } else {
        format!("{n} lines")
    }
}

/// `1742 bytes`, `1 byte`.
fn bytes_text(n: u64) -> String {
    if n == 1 {
        "1 byte".to_owned()
    } else {
        format!("{n} bytes")
    }
}

/// `27 lines · 1742 bytes`.
pub fn counter_text(lines: u64, bytes: u64) -> String {
    format!("{} \u{b7} {}", lines_text(lines), bytes_text(bytes))
}

/// The Size of the variable page: `27 lines · 1742 bytes` (bytes only without a line count),
/// `2.7 KiB · binary` for a file that is not text, `2.7 KiB · text` for one that is. `None`
/// when the row carries no size (a secured Text value).
pub fn size_text(r: &VariableRow) -> Option<String> {
    let bytes = r.size_bytes?;
    Some(if r.format == ValueFormat::File {
        format!(
            "{} \u{b7} {}",
            kib_text(bytes),
            if r.line_count.is_some() {
                "text"
            } else {
                "binary"
            }
        )
    } else if let Some(lines) = r.line_count {
        counter_text(u64::from(lines), bytes)
    } else {
        bytes_text(bytes)
    })
}

/// `text`, `multiline`, `file` or `file .jks`: the Format badge of the list.
pub fn format_tag(r: &VariableRow) -> String {
    match (r.format, r.file_name.as_ref().and_then(FileName::extension)) {
        (ValueFormat::File, Some(ext)) => format!("file .{ext}"),
        (f, _) => f.as_str().to_owned(),
    }
}

/// `Text`, `Multiline text`, `File`: the Format row of the variable page.
pub const fn format_label(f: ValueFormat) -> &'static str {
    match f {
        ValueFormat::Text => "Text",
        ValueFormat::Multiline => "Multiline text",
        ValueFormat::File => "File",
    }
}

/// What the Value column of the list shows, or `None` for the mask.
///
/// Plain Text: the value. Plain Multiline: `{first} + {n} lines` (`n` counts the lines after
/// the first; one line shows the line alone). File: `{name} · {size}`, or the size alone, for
/// plain and secured alike: it is metadata. Secured Text and Multiline: the mask.
pub fn list_value(r: &VariableRow) -> Option<String> {
    match r.format {
        ValueFormat::File => {
            let size = r.size_bytes.map(kib_text);
            match (r.file_name.as_ref(), size) {
                (Some(n), Some(s)) => Some(format!("{n} \u{b7} {s}")),
                (Some(n), None) => Some(n.to_string()),
                (None, s) => s,
            }
        }
        _ if r.secured => None,
        ValueFormat::Text => r.plain_value.as_ref().map(|v| v.expose_secret().to_owned()),
        ValueFormat::Multiline => r.plain_value.as_ref().map(|v| {
            let text = v.expose_secret();
            let first = text.split('\n').next().unwrap_or("").trim_end_matches('\r');
            let rest = count_lines(text.as_bytes()).saturating_sub(1);
            match rest {
                0 => first.to_owned(),
                1 => format!("{first} + 1 line"),
                n => format!("{first} + {n} lines"),
            }
        }),
    }
}

// ---- the texts the script needs ---------------------------------------------------------

/// The texts and limits that the form's script reads from `data-*` attributes of
/// `#value-field`. Placeholders: `{size}` (KiB, one decimal, rounded up), `{name}`, `{kind}`,
/// `{key}`, `{n}`, `{lines}`, `{bytes}`.
pub struct FieldTexts {
    /// A Multiline value over 64 KiB. `{size}`.
    pub err_too_large: String,
    /// A file over 48 KiB. `{name}`, `{size}`.
    pub err_file_large: String,
    /// A file of 0 bytes.
    pub err_file_empty: String,
    /// A line break in a Text value.
    pub err_text_newline: String,
    /// A file loaded into the box that is not UTF-8 text.
    pub err_not_text: &'static str,
    /// The file control before a file is chosen.
    pub no_file: &'static str,
    /// The same after a refusal.
    pub no_file_again: &'static str,
    /// The chosen file. `{name}`, `{size}`, `{kind}`.
    pub file_chosen: &'static str,
    /// The chosen file of a variable that has no file name. `{size}`, `{kind}`.
    pub file_chosen_unnamed: &'static str,
    /// `binary`.
    pub kind_binary: &'static str,
    /// `text`.
    pub kind_text: &'static str,
    /// The command of the runner hint. `{key}`, `{name}` (already quoted by the script).
    pub runner_cmd: &'static str,
    /// `{n} KiB`: how the script writes a file size.
    pub kib: &'static str,
    /// `1 line`.
    pub lines_one: &'static str,
    /// `{n} lines`.
    pub lines_many: &'static str,
    /// `1 byte`.
    pub bytes_one: &'static str,
    /// `{n} bytes`.
    pub bytes_many: &'static str,
    /// What goes between the line and byte counts.
    pub counter_join: &'static str,
    /// Largest Text or Multiline value, in bytes.
    pub max_value: usize,
    /// Largest file, in bytes.
    pub max_file: usize,
    /// Largest text file the box loads, in bytes.
    pub max_load: usize,
}

// A size and a name that cannot occur in a real message, to find where a text puts them.
const SIZE_BYTES: usize = 123_456_789;
const SIZE_MARK: &str = "120563.3";
const NAME_MARK: &str = "\u{2063}name\u{2063}";

/// The `ValueRuleError` text with `{size}` and `{name}` where the numbers go.
fn template_of(e: &ValueRuleError) -> String {
    e.to_string()
        .replace(SIZE_MARK, "{size}")
        .replace(NAME_MARK, "{name}")
}

/// Fills a template of [`FieldTexts`]: what the script does, written in Rust for the tests.
#[cfg(test)]
fn fill(template: &str, pairs: &[(&str, &str)]) -> String {
    pairs.iter().fold(template.to_owned(), |t, (k, v)| {
        t.replace(&format!("{{{k}}}"), v)
    })
}

/// The texts, from the one source.
pub fn texts() -> FieldTexts {
    FieldTexts {
        err_too_large: template_of(&ValueRuleError::TooLong { len: SIZE_BYTES }),
        err_file_large: template_of(&ValueRuleError::FileTooLarge {
            len: SIZE_BYTES,
            name: Some(NAME_MARK.to_owned()),
        }),
        err_file_empty: ValueRuleError::FileEmpty.to_string(),
        err_text_newline: ValueRuleError::TextLineBreak.to_string(),
        err_not_text: NOT_TEXT,
        no_file: "No file chosen.",
        no_file_again: FILE_AGAIN,
        file_chosen: "{name} \u{b7} {size} \u{b7} {kind}",
        file_chosen_unnamed: "{size} \u{b7} {kind}",
        kind_binary: "binary",
        kind_text: "text",
        runner_cmd: "seraf get {key} --to-file {name}",
        kib: "{n} KiB",
        lines_one: "1 line",
        lines_many: "{n} lines",
        bytes_one: "1 byte",
        bytes_many: "{n} bytes",
        counter_join: " \u{b7} ",
        max_value: MAX_VALUE_LEN,
        max_file: MAX_FILE_BYTES,
        max_load: MAX_LOAD_BYTES,
    }
}

// ---- the form's value field ---------------------------------------------------------------

const HINT_ML_SECURED: &str =
    "The value is hidden when you leave this field. Select Show to check it.";
const HINT_ML_EXISTING: &str =
    "The current value is kept unless you replace it. Secured values are never shown.";
const HINT_FILE_EXISTING: &str =
    "The current file is kept unless you replace it. Secured files are never shown.";
const HINT_SWITCH: &str =
    "The current value is kept. Text and Multiline text can be switched without a new value.";
const HINT_TO_FILE: &str =
    "Changing the format to File needs a file. The current value is not kept.";
const HINT_FROM_FILE: &str =
    "Changing the format from File needs a new value. Enter it, or load it from a file.";

/// One sentence of a hint. Exactly the spans whose `key` applies are shown; see the contract
/// in `value_field.html`.
pub struct Hint {
    pub key: &'static str,
    pub text: &'static str,
    pub shown: bool,
}

/// What the form was asked to show.
pub struct FormatState {
    /// The format the radio buttons have ticked, if the request said so.
    pub chosen: Option<ValueFormat>,
    /// `format_was` as it goes back into the form: the stored format of a variable that
    /// exists, kept from the first form after a refusal.
    pub was: Option<ValueFormat>,
}

/// The Text group.
pub struct TextGroup {
    pub hidden: bool,
    /// The stored value is damaged: says so above the field.
    pub damaged: Option<&'static str>,
    /// `v-error` while it is the chosen group, else `v-error-text`.
    pub error_id: &'static str,
    /// `v` while it is the chosen group, else `v-text`.
    pub id: &'static str,
    pub value: String,
    /// Whether the input says that leaving it empty keeps the value.
    pub keeps: bool,
    pub hints: Vec<Hint>,
    pub error: Option<String>,
    pub describedby: String,
}

/// The Multiline group.
pub struct MultilineGroup {
    pub hidden: bool,
    /// The stored value is damaged: says so above the box.
    pub damaged: Option<&'static str>,
    /// `v-error` while it is the chosen group, else `v-error-multiline`.
    pub error_id: &'static str,
    pub id: &'static str,
    /// `open` (the box, prefilled for a plain stored value) or `existing` (a stored secured
    /// value: only its counter and Replace).
    pub state: &'static str,
    pub existing: bool,
    /// The content of a plain stored value; empty otherwise. Never a typed value.
    pub value: String,
    /// The counter of the box.
    pub count: String,
    /// The counter of a stored secured Multiline value, or `None` for the mask (a stored
    /// secured Text value has no counter).
    pub stored_count: Option<String>,
    pub hints: Vec<Hint>,
    pub error: Option<String>,
    pub describedby: String,
    pub warnings: Vec<WarningLine>,
}

/// One live warning line, hidden until its check fires.
pub struct WarningLine {
    pub code: &'static str,
    pub text: &'static str,
}

/// The File group.
pub struct FileGroup {
    pub hidden: bool,
    /// The stored file is damaged: says so above the field.
    pub damaged: Option<&'static str>,
    /// `v-error` while it is the chosen group, else `v-error-file`.
    pub error_id: &'static str,
    pub id: &'static str,
    /// `none` (nothing chosen) or `existing` (a stored file: its line and Replace file).
    pub state: &'static str,
    pub existing: bool,
    /// The status next to Choose file.
    pub status: &'static str,
    /// `{name} · {size} · {kind}` of the stored file.
    pub stored_status: String,
    /// The command of the runner hint; shown for a stored file.
    pub runner: String,
    pub hints: Vec<Hint>,
    pub error: Option<String>,
    pub describedby: String,
}

/// Everything `value_field.html` shows.
#[allow(clippy::struct_excessive_bools)] // what the template shows or hides
pub struct ValueField {
    pub chosen_text: bool,
    pub chosen_multiline: bool,
    pub chosen_file: bool,
    /// The stored format of an existing variable, else empty.
    pub stored: &'static str,
    pub secured_stored: bool,
    pub is_new: bool,
    /// The form is shown again after a refusal.
    pub after_error: bool,
    /// The hidden `format_was`; `None` for a new variable.
    pub was: Option<&'static str>,
    pub text: TextGroup,
    pub multiline: MultilineGroup,
    pub file: FileGroup,
    pub texts: FieldTexts,
}

/// The hint keys that apply to `group` for a variable stored as `stored` while `group` is
/// chosen. `existing` says that the group shows a stored value in its `existing` state.
fn hint_key(group: ValueFormat, stored: Option<ValueFormat>, existing: bool) -> &'static str {
    match stored {
        None => "default",
        Some(s) if s == group => {
            if existing {
                "existing"
            } else {
                "default"
            }
        }
        Some(_) if group == ValueFormat::File => "to-file",
        Some(ValueFormat::File) => "from-file",
        Some(_) => "switch",
    }
}

fn span(key: &'static str, text: &'static str, shown_key: &str) -> Hint {
    Hint {
        key,
        text,
        shown: key == shown_key,
    }
}

/// The ids named in `aria-describedby`, with the error slot when there is an error.
fn described(base: &[&str], error_id: &str, error: Option<&String>) -> String {
    let mut ids: Vec<&str> = base.to_vec();
    if error.is_some() {
        ids.push(error_id);
    }
    ids.join(" ")
}

fn id_of(group: ValueFormat, chosen: ValueFormat) -> &'static str {
    if group == chosen {
        return "v";
    }
    match group {
        ValueFormat::Text => "v-text",
        ValueFormat::Multiline => "v-multiline",
        ValueFormat::File => "v-file",
    }
}

fn error_id_of(group: ValueFormat, chosen: ValueFormat) -> &'static str {
    if group == chosen {
        return "v-error";
    }
    match group {
        ValueFormat::Text => "v-error-text",
        ValueFormat::Multiline => "v-error-multiline",
        ValueFormat::File => "v-error-file",
    }
}

fn kind_of(r: &VariableRow) -> &'static str {
    if r.line_count.is_some() {
        "text"
    } else {
        "binary"
    }
}

/// `{name} · {size} · {kind}` of a stored file, or without the name.
fn stored_file_status(r: &VariableRow) -> String {
    [
        r.file_name.as_ref().map(ToString::to_string),
        r.size_bytes.map(kib_text),
        Some(kind_of(r).to_owned()),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" \u{b7} ")
}

/// The value field for the form of `stored` (or a new variable), with `chosen` ticked.
///
/// `secured` is what the Secured box shows now; `error` the refusal of the value, if there was
/// one; `after_error` whether the form is shown again after any refusal. A typed value is never
/// passed in: the only content here is a plain stored value.
#[allow(clippy::too_many_lines)] // one pass that fills the three groups side by side
pub fn build(
    key: &str,
    stored: Option<&VariableRow>,
    state: &FormatState,
    secured: bool,
    error: Option<&str>,
    after_error: bool,
) -> ValueField {
    let stored_format = stored.map(|r| r.format);
    let chosen = state.chosen.or(stored_format).unwrap_or(ValueFormat::Text);
    let secured_stored = stored.is_some_and(|r| r.secured);
    let error = error.map(str::to_owned);
    let err_for = |g: ValueFormat| error.clone().filter(|_| g == chosen);
    let plain = stored
        .and_then(|r| r.plain_value.as_ref())
        .map(|v| v.expose_secret().to_owned())
        .unwrap_or_default();

    // A damaged value cannot be kept, so no text may say that it is.
    let damaged = stored.is_some_and(|r| r.damaged);
    let file_stored = stored_format == Some(ValueFormat::File);
    let notice = (damaged && !file_stored).then_some(DAMAGED);

    // Text.
    let text_err = err_for(ValueFormat::Text);
    let text_hint = hint_key(ValueFormat::Text, stored_format, false);
    let mut text_hints = Vec::new();
    if stored.is_some() {
        if !damaged {
            text_hints.push(span("switch", HINT_SWITCH, text_hint));
        }
        text_hints.push(span("from-file", HINT_FROM_FILE, text_hint));
    }
    let text = TextGroup {
        hidden: chosen != ValueFormat::Text,
        damaged: notice,
        error_id: error_id_of(ValueFormat::Text, chosen),
        id: id_of(ValueFormat::Text, chosen),
        value: if stored_format == Some(ValueFormat::Text) {
            plain.clone()
        } else {
            String::new()
        },
        keeps: stored.is_some() && stored_format != Some(ValueFormat::File) && !damaged,
        describedby: described(
            if notice.is_some() {
                &["vd-text", "vh-text"]
            } else {
                &["vh-text"]
            },
            error_id_of(ValueFormat::Text, chosen),
            text_err.as_ref(),
        ),
        hints: text_hints,
        error: text_err,
    };

    // Multiline: a stored secured value of either text format is shown as its counter or the
    // mask, with Replace only.
    // After a refusal of this value the box is open and empty, as after Replace: the error
    // links to the box, which must be there to take the focus.
    let ml_existing = secured_stored
        && !damaged
        && matches!(
            stored_format,
            Some(ValueFormat::Text | ValueFormat::Multiline)
        )
        && !(after_error && chosen == ValueFormat::Multiline && error.is_some());
    let ml_err = err_for(ValueFormat::Multiline);
    let ml_key = hint_key(ValueFormat::Multiline, stored_format, ml_existing);
    let mut ml_hints = Vec::new();
    let secured_sentence = Hint {
        key: "secured",
        text: HINT_ML_SECURED,
        shown: secured && ml_key == "default",
    };
    ml_hints.push(secured_sentence);
    if stored.is_some() {
        if !damaged {
            ml_hints.push(span("existing", HINT_ML_EXISTING, ml_key));
            ml_hints.push(span("switch", HINT_SWITCH, ml_key));
        }
        ml_hints.push(span("from-file", HINT_FROM_FILE, ml_key));
    }
    let ml_value = if ml_existing || stored_format == Some(ValueFormat::File) {
        String::new()
    } else {
        plain.clone()
    };
    let multiline = MultilineGroup {
        hidden: chosen != ValueFormat::Multiline,
        damaged: notice,
        error_id: error_id_of(ValueFormat::Multiline, chosen),
        id: id_of(ValueFormat::Multiline, chosen),
        state: if ml_existing { "existing" } else { "open" },
        existing: ml_existing,
        count: counter_text(
            u64::from(count_lines(ml_value.as_bytes())),
            u64::try_from(ml_value.len()).unwrap_or(u64::MAX),
        ),
        value: ml_value,
        stored_count: stored
            .filter(|r| ml_existing && r.format == ValueFormat::Multiline)
            .and_then(|r| Some(counter_text(u64::from(r.line_count?), r.size_bytes?))),
        describedby: described(
            if notice.is_some() {
                &["vd-multiline", "vh-multiline", "vc-multiline"]
            } else {
                &["vh-multiline", "vc-multiline"]
            },
            error_id_of(ValueFormat::Multiline, chosen),
            ml_err.as_ref(),
        ),
        hints: ml_hints,
        error: ml_err,
        warnings: Warning::ALL
            .iter()
            .map(|w| WarningLine {
                code: w.code(),
                text: w.text(),
            })
            .collect(),
    };

    // File.
    let file_existing =
        file_stored && !damaged && !(after_error && chosen == ValueFormat::File && error.is_some());
    let file_err = err_for(ValueFormat::File);
    let file_key = hint_key(ValueFormat::File, stored_format, file_existing);
    let mut file_hints = Vec::new();
    if stored.is_some() {
        if !damaged {
            file_hints.push(span("existing", HINT_FILE_EXISTING, file_key));
        }
        file_hints.push(span("to-file", HINT_TO_FILE, file_key));
    }
    let stored_file = stored.filter(|r| r.format == ValueFormat::File);
    let file = FileGroup {
        hidden: chosen != ValueFormat::File,
        damaged: (damaged && file_stored).then_some(DAMAGED),
        error_id: error_id_of(ValueFormat::File, chosen),
        id: id_of(ValueFormat::File, chosen),
        state: if file_existing { "existing" } else { "none" },
        existing: file_existing,
        status: if after_error {
            FILE_AGAIN
        } else {
            "No file chosen."
        },
        stored_status: stored_file.map(stored_file_status).unwrap_or_default(),
        runner: runner_command(key, stored_file.and_then(|r| r.file_name.as_ref())),
        describedby: described(
            if damaged && file_stored {
                &["vd-file", "vh-file", "fs-file"]
            } else {
                &["vh-file", "fs-file"]
            },
            error_id_of(ValueFormat::File, chosen),
            file_err.as_ref(),
        ),
        hints: file_hints,
        error: file_err,
    };

    ValueField {
        chosen_text: chosen == ValueFormat::Text,
        chosen_multiline: chosen == ValueFormat::Multiline,
        chosen_file: chosen == ValueFormat::File,
        stored: stored_format.map_or("", ValueFormat::as_str),
        secured_stored,
        is_new: stored.is_none(),
        after_error,
        was: stored.map(|_| {
            state
                .was
                .or(stored_format)
                .unwrap_or(ValueFormat::Text)
                .as_str()
        }),
        text,
        multiline,
        file,
        texts: texts(),
    }
}

// ---- what a save does with the value -------------------------------------------------------

/// The value fields of a `POST /variables/set`, as the form sent them.
pub struct ValueInput<'a> {
    /// `format`: `text`, `multiline` or `file`. Absent: the stored format, else Text.
    pub format: Option<&'a str>,
    /// `format_was`: the stored format the form was loaded with.
    pub format_was: Option<&'a str>,
    /// `value`, sent by the Text or Multiline control that was not disabled.
    pub value: &'a str,
    /// `file_b64`: the file as standard base64, written by the script.
    pub file_b64: &'a str,
    /// `file_name`: the name of the chosen file.
    pub file_name: &'a str,
}

/// What a save does with the value.
pub enum ValuePlan {
    /// No new content: the value stays (`switch` is `None`), or is written again under the
    /// other of Text and Multiline.
    Keep { switch: Option<ValueFormat> },
    /// New content, already through the rules of `seraf_core`.
    New {
        value: SecretValue,
        format: ValueFormat,
        file_name: Option<FileName>,
    },
}

/// A refusal: the id of the field and the approved text.
pub type Refusal = (&'static str, String);

/// The format a form asks for. An unknown one is refused on the first radio button.
pub fn parse_format(format: Option<&str>) -> Result<Option<ValueFormat>, Refusal> {
    format
        .map(str::parse::<ValueFormat>)
        .transpose()
        .map_err(|e: UnknownFormat| ("f-text", e.to_string()))
}

/// The text as a textarea holds it: CRLF and a lone CR are LF. An iterator, so that no copy of
/// a value is made.
fn lf(s: &str) -> impl Iterator<Item = char> + '_ {
    let mut after_cr = false;
    s.chars().filter_map(move |c| {
        let second_half = after_cr && c == '\n';
        after_cr = c == '\r';
        (!second_half).then_some(if c == '\r' { '\n' } else { c })
    })
}

/// Whether `sent` is the stored plain value as the form shows it in the field of `asked`,
/// which makes it no new value. `loaded` is the stored format when the form was loaded. The
/// Text field is one line, so a browser drops the line breaks of a stored Text value (0.3.0
/// allowed them). A textarea keeps them and sends CRLF, so there
/// a removed line break is an edit like any other. Never true for a secured variable: its value is
/// not shown, so anything typed there is a new value and no guess is confirmed.
pub fn is_as_shown(
    sent: &str,
    asked: ValueFormat,
    loaded: ValueFormat,
    plain: Option<&SecretValue>,
) -> bool {
    let one_line = asked == ValueFormat::Text && loaded == ValueFormat::Text;
    plain.is_some_and(|v| {
        let v = v.expose_secret();
        sent == v
            || lf(sent).eq(lf(v))
            || (one_line
                && sent
                    .chars()
                    .eq(v.chars().filter(|c| !matches!(c, '\r' | '\n'))))
    })
}

/// The refusal of a save that would replace a value the admin has not seen.
pub const OUTDATED_PLAIN: &str = "This variable was changed after you opened this form, and your change was not saved. Check the current value on the variable's page, then make your change again.";
/// The same for a secured variable, whose value is never shown.
pub const OUTDATED_SECURED: &str = "This variable was changed after you opened this form, and your change was not saved. To replace the newer value, enter your value again.";

/// The same when its lifetime was changed. The Lifetime section starts again from what is
/// stored, so this asks for every change, the value included.
pub const LIFETIME_OUTDATED: &str = "This variable was changed after you opened this form, and nothing was saved. The Lifetime section now shows the current settings. Make all your changes again, including any new value.";

/// Above the value field of a variable whose stored value is damaged.
pub const DAMAGED: &str = "The current value is damaged or was changed outside serafd, so it cannot be shown or kept. Enter a new value.";
/// Instead of the value field, and as the refusal of a save: nothing shows whether the variable
/// was secured, so a new value could make a secret plain.
pub const NO_INTACT_VERSION: &str = "No stored version of this value is intact, so it cannot be replaced here. Delete the variable, then add it again.";
/// The refusal of a new format without a new value for it.
pub const DAMAGED_SWITCH: &str =
    "The current value is damaged. Enter a new value to change the format.";
/// The refusal, at Secured, of making a variable with a damaged version secured.
pub const DAMAGED_SECURED: &str = "This variable cannot be secured, because a stored version of its value is damaged. Delete the variable, then add it again as secured.";

/// The refusal of a save of a variable that is gone.
pub const DELETED: &str = "This variable was deleted after you opened this form, and your change was not saved. To create it again, enter a value.";
/// Next to the error of another field, when the form came with a new value: that is never sent
/// back, so without this the next save would keep the old value and report success.
pub const VALUE_AGAIN: &str = "Your new value was not saved. Enter it again.";
/// The same for a file.
pub const FILE_AGAIN: &str = "No file chosen. Choose the file again.";

/// For a form opened at a version that is not the current one: whether its save would replace
/// the value or the format. `opened` is the value of the version the form was opened at, if the
/// form showed it. Sent back as it was then (or as it is now), it is no change: the newer value
/// stays. For a secured variable anything typed is a change, whatever it is, so the answer
/// confirms no guess.
pub fn replaces_unseen(
    input: &ValueInput<'_>,
    current: &VariableRow,
    opened: Option<&SecretValue>,
) -> Result<bool, Refusal> {
    let given = parse_format(input.format)?;
    if given.is_some_and(|g| input.format_was != Some(g.as_str())) {
        return Ok(true);
    }
    let asked = given.unwrap_or(current.format);
    if asked == ValueFormat::File {
        return Ok(!input.file_b64.is_empty() || !input.file_name.is_empty());
    }
    let unchanged = !current.secured
        && (is_as_shown(input.value, asked, asked, opened)
            || is_as_shown(
                input.value,
                asked,
                current.format,
                current.plain_value.as_ref(),
            ));
    Ok(!input.value.is_empty() && !unchanged)
}

/// Decides what a save does with the value (ADR 0026), from what the form sent and the
/// variable as stored now.
///
/// - **Which format.** `asked` is the format of the form, else the stored one, else Text. If
///   it equals `format_was`, the admin did not touch the format: a form that went stale does
///   not switch a format back.
/// - **New content.** Text and Multiline: a non-empty `value` that is not the stored value as
///   shown. File: a `file_b64`, or a `file_name` alone, which is an empty file. What was sent
///   for another format is ignored.
/// - **No new content.** A new variable needs a value (the store says so). A touched format
///   switches between Text and Multiline, and is refused to or from File.
/// - **New content** goes through `seraf_core::check_new_value` on the raw input, so that the
///   approved texts show, before it becomes a [`SecretValue`].
pub fn plan(input: &ValueInput<'_>, stored: Option<&VariableRow>) -> Result<ValuePlan, Refusal> {
    let given = parse_format(input.format)?;
    let asked = given
        .or(stored.map(|r| r.format))
        .unwrap_or(ValueFormat::Text);
    let touched = given.is_some_and(|g| input.format_was != Some(g.as_str()));
    let loaded = input.format_was.and_then(|f| f.parse().ok());
    let has_content = match asked {
        ValueFormat::Text | ValueFormat::Multiline => {
            !input.value.is_empty()
                && !stored.is_some_and(|r| {
                    is_as_shown(
                        input.value,
                        asked,
                        loaded.unwrap_or(r.format),
                        r.plain_value.as_ref(),
                    )
                })
        }
        ValueFormat::File => !input.file_b64.is_empty() || !input.file_name.is_empty(),
    };
    if !has_content {
        let switch = stored
            .filter(|r| touched && r.format != asked)
            .map(|r| (r.format, asked));
        return match switch {
            Some((_, ValueFormat::File)) => Err(refused(&FormatChangeError::ToFileNeedsValue)),
            Some((ValueFormat::File, _)) => Err(refused(&FormatChangeError::FromFileNeedsValue)),
            Some(_) if stored.is_some_and(|r| r.damaged) => Err(("v", DAMAGED_SWITCH.to_owned())),
            Some((_, to)) => Ok(ValuePlan::Keep { switch: Some(to) }),
            None => Ok(ValuePlan::Keep { switch: None }),
        };
    }
    let (raw, file_name) = if asked == ValueFormat::File {
        let name = if input.file_name.is_empty() {
            None
        } else {
            Some(FileName::new(input.file_name).map_err(|e| ("v", e.to_string()))?)
        };
        (input.file_b64, name)
    } else {
        (input.value, None)
    };
    let checked = check_new_value(asked, raw, file_name.as_ref()).map_err(|e| refused(&e))?;
    // The raw text goes on when it is a valid value, so that the store records what it
    // normalized; else the checked copy (a CRLF value just over the limit is under it after).
    let value = SecretValue::new(raw.to_owned())
        .or_else(|_| SecretValue::new(checked.content(raw).to_owned()))
        .map_err(|e| ("v", e.to_string()))?;
    Ok(ValuePlan::New {
        value,
        format: asked,
        file_name,
    })
}

fn refused(e: &impl std::fmt::Display) -> Refusal {
    ("v", e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use seraf_core::SecretValue;

    fn row(format: ValueFormat, secured: bool) -> VariableRow {
        VariableRow {
            name: seraf_core::VariableName::new("K").unwrap(),
            secured,
            version: 1,
            updated_at: 0,
            created_at: 0,
            format,
            file_name: None,
            size_bytes: None,
            line_count: None,
            plain_value: None,
            damaged: false,
            no_intact_version: false,
            lifecycle: crate::vars::LifecycleView::new(),
        }
    }

    /// What `plan` makes of `value`, sent in the format `asked` for a plain stored value.
    fn planned(stored: &VariableRow, asked: &str, value: &str) -> ValuePlan {
        plan(
            &ValueInput {
                format: Some(asked),
                format_was: Some(stored.format.as_str()),
                value,
                file_b64: "",
                file_name: "",
            },
            Some(stored),
        )
        .unwrap()
    }

    #[test]
    fn removing_line_breaks_from_a_multiline_value_is_a_new_value() {
        let mut r = row(ValueFormat::Multiline, false);
        for (stored, asked, sent) in [
            ("x\n", "multiline", "x"),
            ("a\nb", "multiline", "ab"),
            ("a\n\nb\n", "multiline", "a\r\nb\r\n"),
            ("a\nb", "text", "ab"),
        ] {
            r.plain_value = Some(SecretValue::new(stored.to_owned()).unwrap());
            let ValuePlan::New { value, format, .. } = planned(&r, asked, sent) else {
                panic!("{stored:?} sent as {sent:?} ({asked}) was taken for no new value");
            };
            assert_eq!(value.expose_secret(), sent);
            assert_eq!(format.as_str(), asked);
        }
    }

    #[test]
    fn a_stale_text_form_does_not_replace_a_value_that_became_multiline() {
        let mut r = row(ValueFormat::Multiline, false);
        r.plain_value = Some(SecretValue::new("a\nb".to_owned()).unwrap());
        let input = ValueInput {
            format: Some("text"),
            format_was: Some("text"),
            value: "ab",
            file_b64: "",
            file_name: "",
        };
        assert!(matches!(
            plan(&input, Some(&r)),
            Ok(ValuePlan::Keep { switch: None })
        ));
    }

    #[test]
    fn a_value_as_its_own_field_shows_it_is_no_new_value() {
        for (format, stored, sent) in [
            (ValueFormat::Multiline, "a\nb\n", "a\r\nb\r\n"),
            (ValueFormat::Multiline, "a\nb\n", "a\nb\n"),
            // 0.3.0 stored line breaks in a Text value; the one-line field drops them.
            (ValueFormat::Text, "a\nb\n", "ab"),
            (ValueFormat::Text, "a\r\nb", "ab"),
        ] {
            let mut r = row(format, false);
            r.plain_value = Some(SecretValue::new(stored.to_owned()).unwrap());
            assert!(
                matches!(
                    planned(&r, format.as_str(), sent),
                    ValuePlan::Keep { switch: None }
                ),
                "{stored:?} sent as {sent:?}"
            );
        }
    }

    #[test]
    fn a_name_is_one_shell_word() {
        assert_eq!(shell_word("release.jks"), "release.jks");
        assert_eq!(shell_word("my key.p12"), "'my key.p12'");
        assert_eq!(shell_word("it's"), "'it'\\''s'");
        assert_eq!(shell_word("-rf"), "./-rf");
        assert_eq!(shell_word("-a b"), "./'-a b'");
        assert_eq!(shell_word("a;b"), "'a;b'");
        assert_eq!(shell_word("k\u{e9}y"), "'k\u{e9}y'");
    }

    #[test]
    fn a_file_without_a_name_uses_the_key_as_the_path() {
        assert_eq!(
            runner_command("KEYSTORE", None),
            "seraf get KEYSTORE --to-file KEYSTORE"
        );
        let n = FileName::new("my key.p12").unwrap();
        assert_eq!(
            runner_command("KEYSTORE", Some(&n)),
            "seraf get KEYSTORE --to-file 'my key.p12'"
        );
    }

    #[test]
    fn sizes_round_up_to_one_decimal() {
        assert_eq!(kib_text(2764), "2.7 KiB");
        assert_eq!(kib_text(2765), "2.8 KiB");
        assert_eq!(kib_text(1), "0.1 KiB");
        assert_eq!(counter_text(1, 1), "1 line \u{b7} 1 byte");
        assert_eq!(counter_text(27, 1742), "27 lines \u{b7} 1742 bytes");
    }

    #[test]
    fn the_size_line_follows_the_format() {
        let mut r = row(ValueFormat::Multiline, false);
        assert_eq!(size_text(&r), None);
        r.size_bytes = Some(412);
        assert_eq!(size_text(&r).as_deref(), Some("412 bytes"));
        r.line_count = Some(11);
        assert_eq!(size_text(&r).as_deref(), Some("11 lines \u{b7} 412 bytes"));
        r.format = ValueFormat::File;
        r.size_bytes = Some(2764);
        assert_eq!(size_text(&r).as_deref(), Some("2.7 KiB \u{b7} text"));
        r.line_count = None;
        assert_eq!(size_text(&r).as_deref(), Some("2.7 KiB \u{b7} binary"));
    }

    #[test]
    fn the_list_value_follows_the_format() {
        let mut r = row(ValueFormat::Multiline, false);
        r.plain_value = Some(SecretValue::new("# deploy hosts\na\nb\n".to_owned()).unwrap());
        assert_eq!(list_value(&r).as_deref(), Some("# deploy hosts + 2 lines"));
        r.plain_value = Some(SecretValue::new("one\ntwo\n".to_owned()).unwrap());
        assert_eq!(list_value(&r).as_deref(), Some("one + 1 line"));
        r.plain_value = Some(SecretValue::new("only\n".to_owned()).unwrap());
        assert_eq!(list_value(&r).as_deref(), Some("only"));
        r.secured = true;
        assert_eq!(list_value(&r), None, "a secured value is the mask");
        let mut f = row(ValueFormat::File, true);
        assert_eq!(list_value(&f), None);
        f.size_bytes = Some(2764);
        assert_eq!(list_value(&f).as_deref(), Some("2.7 KiB"));
        f.file_name = Some(FileName::new("release.jks").unwrap());
        assert_eq!(
            list_value(&f).as_deref(),
            Some("release.jks \u{b7} 2.7 KiB")
        );
        assert_eq!(format_tag(&f), "file .jks");
        assert_eq!(format_tag(&row(ValueFormat::Text, false)), "text");
    }

    #[test]
    fn the_script_texts_filled_in_equal_the_display_texts() {
        let t = texts();
        assert!(t.err_too_large.contains("{size}"), "{}", t.err_too_large);
        assert!(t.err_file_large.contains("{size}") && t.err_file_large.contains("{name}"));
        for len in [65_537_usize, 73_011, 1_048_576] {
            let shown = ValueRuleError::TooLong { len }.to_string();
            let kib = kib_number(len as u64);
            assert_eq!(fill(&t.err_too_large, &[("size", &kib)]), shown);
        }
        for (len, name) in [(53_350_usize, "release.jks"), (49_153, "a b.p12")] {
            let shown = ValueRuleError::FileTooLarge {
                len,
                name: Some(name.to_owned()),
            }
            .to_string();
            let kib = kib_number(len as u64);
            assert_eq!(
                fill(&t.err_file_large, &[("size", &kib), ("name", name)]),
                shown
            );
        }
        assert_eq!(t.err_file_empty, ValueRuleError::FileEmpty.to_string());
        assert_eq!(
            t.err_text_newline,
            ValueRuleError::TextLineBreak.to_string()
        );
        // The counter pieces make the text the server writes.
        let pieces = |lines: u64, bytes: u64| {
            let l = if lines == 1 {
                t.lines_one.to_owned()
            } else {
                fill(t.lines_many, &[("n", &lines.to_string())])
            };
            let b = if bytes == 1 {
                t.bytes_one.to_owned()
            } else {
                fill(t.bytes_many, &[("n", &bytes.to_string())])
            };
            format!("{l}{}{b}", t.counter_join)
        };
        for (l, b) in [(0, 0), (1, 1), (27, 1742), (1, 40)] {
            assert_eq!(pieces(l, b), counter_text(l, b));
        }
        assert_eq!(fill(t.kib, &[("n", "2.7")]), kib_text(2764));
        assert_eq!(t.max_file, 49_152);
        assert_eq!(t.max_value, 65_536);
    }

    #[test]
    fn the_warning_lines_are_the_texts_of_core_in_its_order() {
        let f = build(
            "K",
            None,
            &FormatState {
                chosen: None,
                was: None,
            },
            false,
            None,
            false,
        );
        let codes: Vec<_> = f.multiline.warnings.iter().map(|w| w.code).collect();
        let want: Vec<_> = Warning::ALL.iter().map(|w| w.code()).collect();
        assert_eq!(codes, want);
        assert_eq!(f.multiline.warnings[0].text, Warning::PrivateKey.text());
    }

    #[test]
    fn only_the_chosen_group_owns_the_main_id() {
        let f = build(
            "K",
            None,
            &FormatState {
                chosen: Some(ValueFormat::File),
                was: None,
            },
            true,
            None,
            false,
        );
        assert_eq!(
            (f.text.id, f.multiline.id, f.file.id),
            ("v-text", "v-multiline", "v")
        );
        assert!(f.text.hidden && f.multiline.hidden && !f.file.hidden);
    }

    #[test]
    fn a_secured_text_value_shows_the_mask_in_the_multiline_group() {
        let mut r = row(ValueFormat::Text, true);
        r.size_bytes = None;
        r.line_count = None;
        let f = build(
            "K",
            Some(&r),
            &FormatState {
                chosen: Some(ValueFormat::Multiline),
                was: Some(ValueFormat::Text),
            },
            true,
            None,
            false,
        );
        assert!(f.multiline.existing);
        assert_eq!(f.multiline.stored_count, None);
        assert!(
            f.multiline
                .hints
                .iter()
                .any(|h| h.key == "switch" && h.shown)
        );
    }

    // ---- the shared fixture (tests/ui/fixtures/value-checks.json) -------------------------
    //
    // The browser test checks the script against the same file. The fixture is read by a small
    // parser of its own, so that seraf-web needs no JSON crate for one test file.

    #[derive(Debug)]
    enum Json {
        Str(String),
        Num(u64),
        Arr(Vec<Json>),
        Obj(Vec<(String, Json)>),
    }

    impl Json {
        fn get(&self, key: &str) -> &Json {
            match self {
                Json::Obj(o) => &o.iter().find(|(k, _)| k == key).unwrap().1,
                other => panic!("{other:?} is not an object"),
            }
        }
        fn str(&self) -> &str {
            match self {
                Json::Str(s) => s,
                other => panic!("{other:?} is not a string"),
            }
        }
        fn num(&self) -> u64 {
            match self {
                Json::Num(n) => *n,
                other => panic!("{other:?} is not a number"),
            }
        }
        fn arr(&self) -> &[Json] {
            match self {
                Json::Arr(a) => a,
                other => panic!("{other:?} is not an array"),
            }
        }
    }

    struct Parser<'a> {
        src: &'a [u8],
        at: usize,
    }

    impl Parser<'_> {
        fn ws(&mut self) {
            while self.src[self.at].is_ascii_whitespace() {
                self.at += 1;
            }
        }
        fn eat(&mut self, b: u8) {
            self.ws();
            assert_eq!(self.src[self.at], b, "at {}", self.at);
            self.at += 1;
        }
        fn peek(&mut self) -> u8 {
            self.ws();
            self.src[self.at]
        }
        fn value(&mut self) -> Json {
            match self.peek() {
                b'"' => Json::Str(self.string()),
                b'[' => {
                    self.eat(b'[');
                    let mut items = Vec::new();
                    while self.peek() != b']' {
                        items.push(self.value());
                        if self.peek() == b',' {
                            self.eat(b',');
                        }
                    }
                    self.eat(b']');
                    Json::Arr(items)
                }
                b'{' => {
                    self.eat(b'{');
                    let mut items = Vec::new();
                    while self.peek() != b'}' {
                        let key = self.string();
                        self.eat(b':');
                        items.push((key, self.value()));
                        if self.peek() == b',' {
                            self.eat(b',');
                        }
                    }
                    self.eat(b'}');
                    Json::Obj(items)
                }
                b'0'..=b'9' => {
                    let start = self.at;
                    while self.src[self.at].is_ascii_digit() {
                        self.at += 1;
                    }
                    Json::Num(
                        std::str::from_utf8(&self.src[start..self.at])
                            .unwrap()
                            .parse()
                            .unwrap(),
                    )
                }
                other => panic!("unexpected {:?} at {}", other as char, self.at),
            }
        }
        fn hex4(&mut self) -> u32 {
            let h = std::str::from_utf8(&self.src[self.at..self.at + 4]).unwrap();
            self.at += 4;
            u32::from_str_radix(h, 16).unwrap()
        }
        fn string(&mut self) -> String {
            self.eat(b'"');
            let mut out: Vec<u8> = Vec::new();
            loop {
                let b = self.src[self.at];
                self.at += 1;
                match b {
                    b'"' => return String::from_utf8(out).unwrap(),
                    b'\\' => {
                        let e = self.src[self.at];
                        self.at += 1;
                        let ch = match e {
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            b'f' => '\u{c}',
                            b'b' => '\u{8}',
                            b'"' => '"',
                            b'\\' => '\\',
                            b'/' => '/',
                            b'u' => {
                                let mut c = self.hex4();
                                if (0xd800..0xdc00).contains(&c) {
                                    assert_eq!(&self.src[self.at..self.at + 2], b"\\u");
                                    self.at += 2;
                                    c = 0x10000 + ((c - 0xd800) << 10) + (self.hex4() - 0xdc00);
                                }
                                char::from_u32(c).unwrap()
                            }
                            other => panic!("escape {}", other as char),
                        };
                        let mut buf = [0_u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => out.push(b),
                }
            }
        }
    }

    fn fixture() -> Json {
        let src = include_str!("../tests/ui/fixtures/value-checks.json");
        Parser {
            src: src.as_bytes(),
            at: 0,
        }
        .value()
    }

    /// `{BEGIN X}` and `{END X}` are the PEM boundary lines of X, `{D}` is five dashes.
    fn expand(text: &str) -> String {
        let mut out = text.replace("{D}", "-----");
        for which in ["BEGIN", "END"] {
            while let Some(i) = out.find(&format!("{{{which} ")) {
                let close = i + out[i..].find('}').unwrap();
                let label = out[i + which.len() + 2..close].to_owned();
                out.replace_range(i..=close, &format!("-----{which} {label}-----"));
            }
        }
        out
    }

    #[test]
    fn the_fixture_texts_agree_with_the_server_rules() {
        use seraf_core::check_new_value;
        let doc = fixture();
        let cases = doc.get("texts").arr();
        assert!(cases.len() > 50);
        for case in cases {
            let name = case.get("name").str();
            let text = expand(case.get("text").str());
            let checked = check_new_value(ValueFormat::Multiline, &text, None).unwrap();
            assert_eq!(
                u64::from(checked.line_count().unwrap()),
                case.get("lines").num(),
                "{name}: lines"
            );
            assert_eq!(
                checked.content_len() as u64,
                case.get("bytes").num(),
                "{name}: bytes"
            );
            let want: Vec<&str> = case.get("warnings").arr().iter().map(Json::str).collect();
            let got: Vec<&str> = checked
                .warnings()
                .iter()
                .map(seraf_core::Warning::code)
                .collect();
            assert_eq!(got, want, "{name}: warnings");
        }
    }

    #[test]
    fn the_fixture_file_names_and_sizes_agree_with_the_shell_word_and_kib_rules() {
        let doc = fixture();
        for case in doc.get("fileNames").arr() {
            let name = case.get("name").str();
            assert_eq!(shell_word(name), case.get("word").str(), "{name:?}");
        }
        for case in doc.get("kib").arr() {
            assert_eq!(kib_number(case.get("bytes").num()), case.get("text").str());
        }
    }
}
