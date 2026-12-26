//! The log lines of one test.
//!
//! `cargo test` runs all tests of a crate in one process, each on its own thread; nextest runs
//! each test in its own process. There is one subscriber for the process, because one that is
//! set for a thread can miss a call site that another test used first. It writes each line to a
//! buffer of the thread that logged it, so a test sees its own lines and no others.
//!
//! A line that is logged on a thread the test started is not seen here.

use std::cell::RefCell;
use std::sync::Once;

static ONCE: Once = Once::new();

thread_local! {
    static LINES: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct Writer;

impl std::io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LINES.with_borrow_mut(|lines| lines.extend_from_slice(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Starts the subscriber of this process, if no test has done so yet.
pub(crate) fn start() {
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(|| Writer)
                .finish(),
        )
        .expect("only this module sets a subscriber for the process");
    });
}

/// What this test logged. Call [`start`] first: without it, lines can be missing.
pub(crate) fn text() -> String {
    LINES.with_borrow(|lines| String::from_utf8_lossy(lines).into_owned())
}

#[test]
fn a_test_sees_its_own_lines_and_none_of_another_thread() {
    start();
    tracing::info!("a line of this test");
    std::thread::spawn(|| {
        assert_eq!(text(), "");
        tracing::info!("a line of another thread");
        assert!(text().contains("a line of another thread"));
    })
    .join()
    .unwrap();
    assert!(text().contains("a line of this test"));
    assert!(!text().contains("another thread"));
}
