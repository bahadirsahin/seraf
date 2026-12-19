//! Text from the database, the network or an error on one line of a terminal or a log.
//!
//! Every log line of the daemon goes through [`LogWriter`], so no log call has to escape its
//! fields itself.

use std::io::{self, Write};

/// `text` on one line: control characters, and the marks that reorder or hide text, are
/// written as escapes. Backslashes stay, because some keys are escaped already.
pub(crate) fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}' => out.extend(c.escape_unicode()),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out
}

/// The longest event in the log, in bytes. Log collectors cut longer lines into several records
/// (Docker at 16 KiB).
const MAX_EVENT: usize = 8 * 1024;

/// Writes log events to `W`, each on one line (see [`one_line`]).
///
/// `tracing_subscriber` formats an event completely, with one line break at its end, and hands
/// it over in one `write_all`. That last line break is the only one that stays.
pub(crate) struct LogWriter<W>(pub W);

impl<W: Write> Write for LogWriter<W> {
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(event);
        let (text, line_end) = match text.strip_suffix('\n') {
            Some(rest) => (rest, "\n"),
            None => (&*text, ""),
        };
        let mut line = one_line(text);
        if line.len() > MAX_EVENT {
            let mut end = MAX_EVENT;
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
            line.push_str(" [cut off]");
        }
        line.push_str(line_end);
        self.0.write_all(line.as_bytes())?;
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What the daemon's subscriber writes for the events of `log`.
    fn written(log: impl FnOnce()) -> String {
        let sink = Sink::default();
        let out = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || LogWriter(out.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, log);
        let bytes = sink.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn an_event_is_one_line_whatever_its_message_fields_and_spans_hold() {
        let bad = "a\n2026-12-20T00:00:00Z  INFO other\r\u{1b}[2J\u{202e}\u{2028}\u{85}z";
        let log = written(|| {
            let span = tracing::info_span!("span", name = %bad);
            let _in = span.enter();
            tracing::error!("{bad}");
            tracing::warn!(%bad, "field");
            tracing::warn!(?bad, "debug field");
        });
        assert_eq!(log.lines().count(), 3, "{log}");
        assert_eq!(log.matches('\n').count(), 3, "{log}");
        assert!(log.ends_with('\n'));
        for c in ['\r', '\u{1b}', '\u{202e}', '\u{2028}', '\u{85}'] {
            assert!(!log.contains(c), "{c:?} in {log:?}");
        }
        assert!(log.contains(r"a\n2026-12-20T00:00:00Z  INFO other\r\u{1b}[2J\u{202e}"));
    }

    #[test]
    fn a_long_event_is_cut_off_after_escaping() {
        let log = written(|| tracing::error!("{}", "\u{1}日ş".repeat(MAX_EVENT / 4)));
        assert_eq!(log.matches('\n').count(), 1);
        assert!(log.ends_with(" [cut off]\n"));
        assert!(log.len() <= MAX_EVENT + " [cut off]\n".len());
    }

    #[test]
    fn ordinary_text_stays_as_it_is() {
        let text = r"dal/ş-é-日本 C:\path 'x' {1}";
        assert_eq!(one_line(text), text);
        assert!(written(|| tracing::info!("{text}")).ends_with(&format!("{text}\n")));
    }
}
