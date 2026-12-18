//! `serafd webhook ...`: the client side of the webhook requests (ADR 0024).
//!
//! The one secret these commands handle is the signing secret that `webhook set` (the first
//! time) and `webhook rotate-secret` print: it arrives in a zeroizing body and goes to file
//! descriptor 1 directly, alone, with the advice on standard error. The URL is the only
//! argument that can carry a token: it is not echoed by usage errors, and it is held in
//! zeroizing memory on its way to the daemon.
//!
//! Exit codes are those of the access commands: 0 done; 1 refused or failed; 2 usage; 3 the
//! peer was refused; 4 the daemon is down, or the store is sealed or uninitialized.

use zeroize::Zeroizing;

use crate::admin::{
    Confirmation, bad_answer, confirmation, fail, refused, run, say, send, write_stdout,
};
use crate::cli::{WebhookClearArgs, WebhookCommand, WebhookRotateArgs, WebhookSetArgs};
use crate::commands::EXIT_OK;
use crate::control::protocol::MAX_WEBHOOK_URL;
use crate::control::webhook::SecretRecord;
use crate::control::{Request, Response, Status, WebhookRequest};
use crate::interactive::tty_exit;
use crate::tty::{prompt_line, prompt_value};

/// Runs a `webhook` subcommand and returns the exit code.
#[must_use]
pub fn dispatch(command: &WebhookCommand) -> u8 {
    match command {
        WebhookCommand::Show(a) => show(&a.socket),
        WebhookCommand::Set(a) => set(a),
        WebhookCommand::Enable(a) => plain(&a.socket, WebhookRequest::Enable(true)),
        WebhookCommand::Disable(a) => plain(&a.socket, WebhookRequest::Enable(false)),
        WebhookCommand::RotateSecret(a) => rotate(a),
        WebhookCommand::Test(a) => plain(&a.socket, WebhookRequest::Test),
        WebhookCommand::Clear(a) => clear(a),
    }
}

fn plain(socket: &std::path::Path, req: WebhookRequest) -> u8 {
    run(socket, &Request::Webhook(req), |resp| {
        say(&resp.message);
        EXIT_OK
    })
}

fn show(socket: &std::path::Path) -> u8 {
    run(socket, &Request::Webhook(WebhookRequest::Show), |resp| {
        // The report is a text body: settings only, no secret and no path.
        say(String::from_utf8_lossy(&resp.body).trim_end());
        EXIT_OK
    })
}

/// The refusals of reading the URL.
pub mod texts {
    /// No URL, and nobody to ask.
    pub const NO_URL_NO_TERMINAL: &str = "no URL was given and there is no terminal to ask on: pipe the URL in and run `serafd webhook set` with `-` as the URL, or give the URL as an argument";
    /// `-` with a terminal on standard input.
    pub const STDIN_IS_TERMINAL: &str = "`-` reads the URL from a pipe or a file, not from a terminal: run `serafd webhook set` without a URL to type it when asked, or pipe the URL in";
    /// The URL on standard input or typed is too long.
    pub const TOO_LONG: &str = "the webhook URL is longer than 2048 bytes: use a shorter URL, then run `serafd webhook set` again";
    /// Not text.
    pub const NOT_TEXT: &str = "the webhook URL is empty or not text: check what was piped in, then run `serafd webhook set` again";
    /// The advice printed when the URL came from the command line.
    pub const ARGV_NOTE: &str = "a URL on the command line stays in your shell history and the process list; next time run `serafd webhook set` without a URL to type it, or with `-` to read it from standard input";
}

/// Where the URL comes from: the argument, `-` for standard input, or a hidden prompt.
fn url_from(
    arg: Option<&str>,
    stdin: impl std::io::Read,
    stdin_is_terminal: bool,
    prompt: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, crate::tty::TtyError>,
) -> Result<Zeroizing<String>, u8> {
    use crate::tty::TtyError;
    let bytes: Zeroizing<Vec<u8>> = match arg {
        Some("-") => {
            if stdin_is_terminal {
                return Err(fail(texts::STDIN_IS_TERMINAL));
            }
            let mut buf = crate::var::read_value_limited(stdin).map_err(|e| match e {
                crate::var::ValueReadError::TooLong => fail(texts::TOO_LONG),
                crate::var::ValueReadError::Io(e) => fail(&format!(
                    "cannot read stdin: {e}: check the pipe or file and try again"
                )),
            })?;
            // One final line break is the end of the line, not part of the URL.
            if buf.ends_with(b"\n") {
                buf.pop();
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
            }
            buf
        }
        Some(url) => {
            eprintln!("serafd: {}", texts::ARGV_NOTE);
            Zeroizing::new(url.as_bytes().to_vec())
        }
        None => match prompt() {
            Ok(line) => line,
            Err(TtyError::NoTerminal) => return Err(fail(texts::NO_URL_NO_TERMINAL)),
            Err(TtyError::TooLong) => return Err(fail(texts::TOO_LONG)),
            Err(e) => return Err(tty_exit(&e)),
        },
    };
    if bytes.is_empty() || bytes.len() > MAX_WEBHOOK_URL {
        return Err(fail(if bytes.is_empty() {
            texts::NOT_TEXT
        } else {
            texts::TOO_LONG
        }));
    }
    let url = std::str::from_utf8(&bytes).map_err(|_| fail(texts::NOT_TEXT))?;
    Ok(Zeroizing::new(url.to_owned()))
}

fn set(args: &WebhookSetArgs) -> u8 {
    // A duplicate of fd 0 read directly: the standard library's stdin keeps an internal buffer
    // that is not zeroized.
    let stdin = match nix::unistd::dup(std::io::stdin()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(e) => {
            return fail(&format!(
                "cannot read stdin: {e}: check the pipe or file and try again"
            ));
        }
    };
    let url = match url_from(
        args.url.as_deref(),
        stdin,
        std::io::IsTerminal::is_terminal(&std::io::stdin()),
        || prompt_value("Webhook URL (not shown): ", MAX_WEBHOOK_URL),
    ) {
        Ok(url) => url,
        Err(code) => return code,
    };
    let req = Request::Webhook(WebhookRequest::Set {
        url,
        allow_internal: args.allow_internal,
    });
    run(&args.socket, &req, |resp| {
        answer_with_secret(resp, args.quiet, "webhook set")
    })
}

fn rotate(args: &WebhookRotateArgs) -> u8 {
    run(
        &args.socket,
        &Request::Webhook(WebhookRequest::Rotate),
        |resp| answer_with_secret(resp, args.quiet, "rotate-secret"),
    )
}

/// Prints the message and, if the answer carries one, the secret: alone on standard output.
fn answer_with_secret(resp: &Response, quiet: bool, what: &str) -> u8 {
    if resp.body.is_empty() {
        // `set` on an existing webhook: no new secret.
        say(&resp.message);
        return EXIT_OK;
    }
    let record = match SecretRecord::decode(&resp.body) {
        Ok(record) => record,
        Err(e) => return bad_answer(&e),
    };
    if !quiet {
        eprintln!("{}", resp.message);
        eprintln!(
            "The secret is shown once and is not stored in the clear; if it is lost, run `serafd webhook rotate-secret`."
        );
    }
    let mut line = Zeroizing::new(String::with_capacity(record.secret.len() + 1));
    line.push_str(&record.secret);
    line.push('\n');
    match write_stdout(line.as_bytes()) {
        Ok(()) => EXIT_OK,
        Err(e) => fail(&format!(
            "cannot write the secret: {e}: run `serafd webhook rotate-secret` to get a new one ({what} was done)"
        )),
    }
}

fn clear(args: &WebhookClearArgs) -> u8 {
    clear_with(args, |question| prompt_line(question, 16))
}

fn clear_with(
    args: &WebhookClearArgs,
    ask: impl FnOnce(&str) -> Result<String, crate::tty::TtyError>,
) -> u8 {
    // Ask the daemon first, so a stopped daemon is reported before anything is typed.
    match send(&args.socket, &Request::Status) {
        Ok(resp) if resp.status == Status::Ok => {}
        Ok(resp) => return refused(&resp),
        Err(code) => return code,
    }
    let question = "Remove the webhook and its signing secret? The receiver stops getting \
                    notices; to send again you set a new URL and put the new secret into the \
                    receiver. [y/N] ";
    match confirmation(args.yes, || ask(question)) {
        Ok(Confirmation::Confirmed) => {}
        Ok(Confirmation::Declined) => {
            return fail(
                "cancelled; nothing was changed: run the command again and answer y, or pass --yes",
            );
        }
        Ok(Confirmation::NoTerminal) => {
            return fail("no terminal to ask on; pass --yes to remove without asking");
        }
        Err(e) => return tty_exit(&e),
    }
    plain(&args.socket, WebhookRequest::Clear)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tty::TtyError;

    fn no_prompt() -> Result<Zeroizing<Vec<u8>>, TtyError> {
        panic!("asked on a terminal")
    }

    fn url(
        arg: Option<&str>,
        stdin: &[u8],
        tty: bool,
        prompt: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, TtyError>,
    ) -> Result<String, u8> {
        url_from(arg, stdin, tty, prompt).map(|u| (*u).clone())
    }

    #[test]
    fn a_dash_reads_the_url_from_standard_input_without_its_line_break() {
        for input in [
            &b"https://hooks.example.com/x?t=1"[..],
            b"https://hooks.example.com/x?t=1\n",
            b"https://hooks.example.com/x?t=1\r\n",
        ] {
            assert_eq!(
                url(Some("-"), input, false, no_prompt).unwrap(),
                "https://hooks.example.com/x?t=1"
            );
        }
        // Only one line break goes.
        assert_eq!(
            url(Some("-"), b"https://a.b/\n\n", false, no_prompt).unwrap(),
            "https://a.b/\n"
        );
    }

    #[test]
    fn a_dash_refuses_a_terminal_an_empty_input_and_too_much() {
        assert_eq!(url(Some("-"), b"https://a.b/", true, no_prompt), Err(1));
        assert_eq!(url(Some("-"), b"", false, no_prompt), Err(1));
        assert_eq!(url(Some("-"), b"\n", false, no_prompt), Err(1));
        assert_eq!(url(Some("-"), b"\xff\xfe", false, no_prompt), Err(1));
        let long = vec![b'a'; MAX_WEBHOOK_URL + 1];
        assert_eq!(url(Some("-"), &long, false, no_prompt), Err(1));
        let max = vec![b'a'; MAX_WEBHOOK_URL];
        assert_eq!(
            url(Some("-"), &max, false, no_prompt).unwrap().len(),
            MAX_WEBHOOK_URL
        );
    }

    #[test]
    fn no_url_asks_on_the_terminal_or_refuses_naming_the_dash() {
        let typed = url(None, b"", false, || {
            Ok(Zeroizing::new(b"https://typed.example.com/p".to_vec()))
        });
        assert_eq!(typed.unwrap(), "https://typed.example.com/p");
        assert_eq!(url(None, b"", false, || Err(TtyError::NoTerminal)), Err(1));
        assert_eq!(url(None, b"", false, || Err(TtyError::TooLong)), Err(1));
        assert!(texts::NO_URL_NO_TERMINAL.contains("`-`"));
        // An argument is taken as it is.
        assert_eq!(
            url(Some("https://a.b/c"), b"ignored", false, no_prompt).unwrap(),
            "https://a.b/c"
        );
    }
}
