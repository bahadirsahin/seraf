//! `seraf ui`: open the admin UI through an ssh tunnel (ADR 0020).
//!
//! The helper binds `127.0.0.1:<port>` itself and keeps the listener for its
//! whole run, so no other local user can take the port. ssh forwards to a
//! Unix socket inside a fresh private (0700) directory, and the helper relays
//! each accepted TCP connection to that socket. Only then is the browser
//! opened. No credentials are handled; ssh uses the operator's own config,
//! agent and host-key checks.
//!
//! The listeners cover both `127.0.0.1` and `[::1]` on the same port, because
//! `seraf.localhost` resolves to both and another local user could otherwise
//! take the IPv6 side.
//!
//! Ctrl-C or SIGTERM sent to the helper alone (not to the whole process group)
//! may leave ssh or the 0700 directory behind: without a signal handler (no
//! `unsafe`, no extra crate) no cleanup runs. Ctrl-C in a terminal reaches ssh
//! too, but the directory stays. No stale-directory cleanup is done, on
//! purpose, to avoid deleting a concurrent run's socket.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::cli::UiArgs;
use crate::exit::{self, Failure};
use crate::output::Output;

/// Remote socket used when `--socket` is not given: the container path from
/// ADR 0020, which is also where the host directory is conventionally mounted.
pub const DEFAULT_SOCKET: &str = "/run/serafd-ui/ui.sock";
const MAX_SOCKET_LEN: usize = 104;
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const WAIT_LIMIT: Duration = Duration::from_secs(15);
const MAX_RELAYS: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const READY_TIMEOUT: Duration = Duration::from_secs(5);
const BIND_TRIES: usize = 10;

/// # Errors
/// Returns a message naming the next step when the host is not acceptable.
pub fn validate_host(host: &str) -> Result<(), String> {
    let ok = !host.is_empty()
        && !host.starts_with('-')
        && host.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | ':' | '[' | ']' | '-')
        });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "Invalid --host {host:?}: use host, user@host, [ipv6] or an ssh config alias \
             (letters, digits and . _ @ : [ ] -, not starting with '-')."
        ))
    }
}

/// # Errors
/// Returns a message naming the next step when the socket path is not acceptable.
pub fn validate_socket(socket: &str) -> Result<(), String> {
    let problem = if !socket.starts_with('/') {
        Some("must be an absolute path")
    } else if socket.contains([':', '%', '$']) {
        Some("must not contain ':', '%' or '$'")
    } else if socket.chars().any(|c| c.is_whitespace() || c.is_control()) {
        Some("must not contain whitespace or control characters")
    } else if socket.len() > MAX_SOCKET_LEN {
        Some("must be at most 104 bytes")
    } else {
        None
    };
    match problem {
        Some(p) => Err(format!(
            "Invalid --socket {socket:?}: it {p}. Pass the absolute path of the UI socket on the host."
        )),
        None => Ok(()),
    }
}

/// The exact ssh argument vector (without the program name). `local_socket`
/// is the private Unix socket ssh listens on.
///
/// Connection sharing is turned off: with `ControlMaster` and `ControlPath` in the
/// operator's ssh config, ssh hands the forward to a master and exits at once, which
/// would leave this command relaying to a tunnel it does not own.
///
/// `LogLevel=ERROR` drops ssh's informational "channel N: open failed" line for each
/// readiness probe while the UI socket is missing (this command reports that itself),
/// and keeps real errors such as a refused login or a changed host key.
#[must_use]
pub fn ssh_args(host: &str, socket: &str, local_socket: &str) -> Vec<String> {
    vec![
        "-N".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ControlMaster=no".into(),
        "-o".into(),
        "ControlPath=none".into(),
        "-o".into(),
        "LogLevel=ERROR".into(),
        "-L".into(),
        format!("{local_socket}:{socket}"),
        "--".into(),
        host.into(),
    ]
}

#[must_use]
pub fn ui_url(port: u16) -> String {
    format!("http://seraf.localhost:{port}/")
}

const SOCKET_NAME: &str = "ui.sock";

/// A fresh private (0700) directory, removed on drop.
struct PrivateDir(PathBuf);

impl PrivateDir {
    /// Create `<base>/seraf-ui-<random>` with mode 0700; fails if it exists.
    fn create_in(base: &Path) -> io::Result<Self> {
        let r = RandomState::new().build_hasher().finish();
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let path = base.join(format!("seraf-ui-{:x}{:x}{:x}", std::process::id(), t, r));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    /// Use the system temp dir, or `/tmp` when the socket path would be too
    /// long (macOS) or contain ':' (which would break `-L` parsing).
    fn create() -> io::Result<Self> {
        let fits = |base: &Path| {
            let sample = base
                .join("seraf-ui-")
                .join(" ".repeat(40))
                .join(SOCKET_NAME);
            let s = sample.to_string_lossy();
            s.len() <= MAX_SOCKET_LEN && !base.to_string_lossy().contains([':', '%', '$'])
        };
        let tmp = std::env::temp_dir();
        if fits(&tmp) {
            Self::create_in(&tmp)
        } else {
            Self::create_in(Path::new("/tmp"))
        }
    }

    fn socket_path(&self) -> PathBuf {
        self.0.join(SOCKET_NAME)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Kills and reaps the ssh child unless it was already waited on.
struct SshGuard(Child);

impl Drop for SshGuard {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// Counts running relays; the slot is released on drop.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        if counter.fetch_add(1, Ordering::SeqCst) >= max {
            counter.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(Self(Arc::clone(counter)))
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Copy both directions between a local TCP client and the private socket.
fn relay(tcp: TcpStream, unix: UnixStream) -> io::Result<()> {
    tcp.set_read_timeout(Some(IDLE_TIMEOUT))?;
    unix.set_read_timeout(Some(IDLE_TIMEOUT))?;
    tcp.set_write_timeout(Some(IDLE_TIMEOUT))?;
    unix.set_write_timeout(Some(IDLE_TIMEOUT))?;
    let mut tcp_r = tcp.try_clone()?;
    let mut unix_w = unix.try_clone()?;
    let mut unix_r = unix;
    let mut tcp_w = tcp;
    let up = std::thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(Shutdown::Write);
    })?;
    let _ = io::copy(&mut unix_r, &mut tcp_w);
    let _ = tcp_w.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

fn relay_connection(tcp: TcpStream, socket: &Path) {
    // Accepted sockets may inherit the listener's non-blocking mode.
    if tcp.set_nonblocking(false).is_err() {
        return;
    }
    if let Ok(unix) = UnixStream::connect(socket) {
        let _ = relay(tcp, unix);
    }
}

/// True when the private socket answers a minimal HTTP request: ssh accepts
/// locally even when the remote socket is missing, so a connect is not enough.
fn tunnel_ready(socket: &Path) -> bool {
    let Ok(mut c) = UnixStream::connect(socket) else {
        return false;
    };
    if c.set_read_timeout(Some(READY_TIMEOUT)).is_err()
        || c.set_write_timeout(Some(READY_TIMEOUT)).is_err()
    {
        return false;
    }
    if c.write_all(b"HEAD / HTTP/1.0\r\nHost: seraf.localhost\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut b = [0u8; 1];
    matches!(c.read(&mut b), Ok(n) if n >= 1)
}

/// Bind `127.0.0.1:<wanted>`, then `[::1]` on the same port. `Err(AddrInUse)`
/// means the IPv6 side is taken (the caller may retry); other IPv6 failures
/// (such as IPv6 being off) mean IPv4-only.
fn bind_pair(wanted: u16) -> io::Result<(TcpListener, Option<TcpListener>)> {
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, wanted))?;
    let port = v4.local_addr()?.port();
    match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
        Ok(v6) => Ok((v4, Some(v6))),
        // IPv6 loopback is off: nothing can listen on [::1], so nothing to hold.
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
            ) =>
        {
            Ok((v4, None))
        }
        Err(e) => Err(e),
    }
}

fn bind_listeners(wanted: u16) -> Result<(TcpListener, Option<TcpListener>), String> {
    let tries = if wanted == 0 { BIND_TRIES } else { 1 };
    for _ in 0..tries {
        match bind_pair(wanted) {
            Ok(pair) => return Ok(pair),
            Err(e) if e.kind() == ErrorKind::AddrInUse && wanted == 0 => {}
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                return Err(format!(
                    "Local port {wanted} is already in use on 127.0.0.1 or [::1]. \
                     Pick another with --port or omit it."
                ));
            }
            Err(e) => {
                return Err(format!(
                    "Cannot bind local port {wanted} ({e}). Pick another with --port or omit it."
                ));
            }
        }
    }
    Err(
        "Could not find a local port free on both 127.0.0.1 and [::1]. Try again or pass --port."
            .to_string(),
    )
}

/// The failure for an ssh that ended: its own exit code, or 1 when a signal ended it.
/// A failure carrying ssh's own exit code. Always non-zero: ssh ending with 0 before the
/// tunnel was ready, or ending by a signal, is reported as `exit::ERROR`.
fn ssh_failure(status: ExitStatus, message: String) -> Failure {
    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .filter(|&c| c != 0)
        .unwrap_or(exit::ERROR);
    Failure::new(code, message)
}

fn failure_hint(socket: &str) -> String {
    format!("check the ssh target and that the UI socket exists on the host: {socket}")
}

fn open_browser(url: &str, err: &mut dyn Write) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    match Command::new(opener).arg(url).spawn() {
        Ok(mut child) => {
            // Reap it without blocking: xdg-open may stay around.
            let _ = std::thread::Builder::new().spawn(move || {
                let _ = child.wait();
            });
        }
        Err(_) => {
            let _ = writeln!(err, "seraf: open {url} in your browser.");
        }
    }
}

fn usage(message: String) -> Failure {
    Failure::new(exit::USAGE, message)
}

fn fail(message: String) -> Failure {
    Failure::new(exit::ERROR, message)
}

/// Waits until ssh has opened the forward and the UI answers through it.
fn wait_until_ready(
    guard: &mut SshGuard,
    local_socket: &Path,
    socket: &str,
) -> Result<(), Failure> {
    let deadline = Instant::now() + WAIT_LIMIT;
    loop {
        match guard.0.try_wait() {
            Ok(Some(status)) => {
                return Err(ssh_failure(
                    status,
                    format!(
                        "ssh exited before the tunnel was ready ({status}): {}",
                        failure_hint(socket)
                    ),
                ));
            }
            Ok(None) => {}
            Err(e) => {
                return Err(fail(format!(
                    "cannot check ssh ({e}): stop it and try again"
                )));
            }
        }
        if local_socket.exists() && tunnel_ready(local_socket) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "the tunnel did not open within {} seconds; stopping ssh: {}",
                WAIT_LIMIT.as_secs(),
                failure_hint(socket)
            )));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}
/// The message when ssh ends while the tunnel should still be open. `ssh -N` does not
/// end on its own with success, so an exit with 0 means something else took the forward.
fn ssh_ended(status: ExitStatus) -> Failure {
    if status.success() {
        ssh_failure(
            status,
            "ssh ended at once and the tunnel is closed: something in your ssh config made \
             ssh hand the connection to another process (for example `ControlMaster` or \
             `ControlPersist`); check `ssh -G HOST`, then run `seraf ui` again"
                .to_owned(),
        )
    } else {
        ssh_failure(status, format!("ssh exited ({status})"))
    }
}

/// Relays connections until ssh ends. ssh ending is always a failure: the tunnel is gone.
fn serve(guard: &mut SshGuard, bound: &[TcpListener], local_socket: &Path) -> Result<(), Failure> {
    let relays = Arc::new(AtomicUsize::new(0));
    loop {
        match guard.0.try_wait() {
            Ok(Some(status)) => return Err(ssh_ended(status)),
            Ok(None) => {}
            Err(e) => {
                return Err(fail(format!(
                    "lost track of ssh ({e}): check for a leftover ssh process"
                )));
            }
        }
        let mut idle = true;
        for listener in bound {
            match listener.accept() {
                Ok((tcp, _)) => {
                    idle = false;
                    // Over the cap: dropping `tcp` closes it at once.
                    if let Some(slot) = Slot::acquire(&relays, MAX_RELAYS) {
                        let path = local_socket.to_path_buf();
                        // On spawn failure the closure (and the stream) is dropped.
                        let _ = std::thread::Builder::new().spawn(move || {
                            relay_connection(tcp, &path);
                            drop(slot);
                        });
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(fail(format!(
                        "cannot accept local connections ({e}): try again"
                    )));
                }
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Runs `seraf ui`. It needs no credentials and does not contact the server.
///
/// # Errors
///
/// A usage failure for a bad `--host` or `--socket`, and any other failure with the next
/// step to take. When ssh ends, its exit code is the exit code of this command, and 1
/// when ssh ended with 0 (the tunnel closed without an error from ssh).
pub fn run(args: &UiArgs, out: &mut dyn Output, err: &mut dyn Write) -> Result<(), Failure> {
    validate_host(&args.host).map_err(usage)?;
    validate_socket(&args.socket).map_err(usage)?;
    // `--port` is range-checked (1024-65535) by clap.
    let wanted = args.port.unwrap_or(0);
    // Both held for the whole run: nobody else can take this port.
    let (v4, v6) = bind_listeners(wanted).map_err(fail)?;
    let port = v4
        .local_addr()
        .map_err(|e| {
            fail(format!(
                "cannot read the local port ({e}): pass --port <1024-65535>"
            ))
        })?
        .port();
    let bound: Vec<TcpListener> = std::iter::once(v4).chain(v6).collect();
    for l in &bound {
        l.set_nonblocking(true)
            .map_err(|e| fail(format!("cannot configure the local port ({e}): try again")))?;
    }

    // Declared before the ssh guard so ssh is stopped before the dir goes.
    let dir = PrivateDir::create().map_err(|e| {
        fail(format!(
            "cannot create a private temporary directory ({e}): check that /tmp is writable"
        ))
    })?;
    let local_socket = dir.socket_path();
    let local_str = local_socket.to_string_lossy().into_owned();

    let child = Command::new("ssh")
        .args(ssh_args(&args.host, &args.socket, &local_str))
        .spawn()
        .map_err(|e| {
            fail(format!(
                "cannot run ssh ({e}): install an OpenSSH client and make sure `ssh` is on PATH"
            ))
        })?;
    let mut guard = SshGuard(child);

    wait_until_ready(&mut guard, &local_socket, &args.socket)?;

    let url = ui_url(port);
    let mut text = format!(
        "Seraf UI: {url}\nNote: local port {port} is reachable by other users of this machine; \
         the UI sign-in still applies.\n"
    );
    if args.no_browser {
        text.push_str("Press Ctrl-C to close the tunnel.\n");
    }
    out.write_all(text.as_bytes())
        .map_err(|e| fail(format!("cannot write to standard output ({e})")))?;
    if !args.no_browser {
        open_browser(&url, err);
    }

    serve(&mut guard, &bound, &local_socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_status(raw: i32) -> ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(raw)
    }

    #[test]
    fn ssh_failure_passes_through_ssh_exit_codes() {
        // Wait statuses: exit code in the high byte.
        assert_eq!(ssh_failure(wait_status(255 << 8), String::new()).code, 255);
        assert_eq!(ssh_failure(wait_status(1 << 8), String::new()).code, 1);
    }

    #[test]
    fn ssh_failure_is_never_success() {
        // ssh exiting 0 before the tunnel was ready is still a failure.
        assert_eq!(ssh_failure(wait_status(0), String::new()).code, exit::ERROR);
        // Killed by a signal (SIGKILL): no exit code.
        assert_eq!(ssh_failure(wait_status(9), String::new()).code, exit::ERROR);
    }

    #[test]
    fn host_accepts_common_forms() {
        for h in [
            "host",
            "user@host.example.com",
            "my-alias_1",
            "[::1]",
            "u@[fe80::1]",
        ] {
            assert!(validate_host(h).is_ok(), "{h}");
        }
    }

    #[test]
    fn host_rejects_bad_forms() {
        for h in [
            "",
            "-oProxyCommand=x",
            "a b",
            "a;b",
            "$(id)",
            "a`b`",
            "a\nb",
            "a|b",
        ] {
            assert!(validate_host(h).is_err(), "{h:?}");
        }
    }

    #[test]
    fn socket_validation() {
        assert!(validate_socket(DEFAULT_SOCKET).is_ok());
        assert!(validate_socket("run/ui.sock").is_err());
        assert!(validate_socket("/run/a:b.sock").is_err());
        assert!(validate_socket("/run/a b.sock").is_err());
        assert!(validate_socket("/run/%h.sock").is_err());
        assert!(validate_socket("/run/$HOME.sock").is_err());
        assert!(validate_socket("/run/a\nb.sock").is_err());
        assert!(validate_socket(&format!("/{}", "a".repeat(104))).is_err());
        assert!(validate_socket(&format!("/{}", "a".repeat(103))).is_ok());
    }

    #[test]
    fn ssh_ending_is_always_a_failure() {
        // ssh -N ending with 0 means another process took the forward (ControlMaster).
        let clean = ssh_ended(wait_status(0));
        assert_eq!(clean.code, exit::ERROR);
        assert!(clean.message.contains("ControlMaster"), "{}", clean.message);
        assert_eq!(ssh_ended(wait_status(255 << 8)).code, 255);
    }

    #[test]
    fn argv_turns_off_connection_sharing() {
        let args = ssh_args("me@host", "/run/serafd-ui/ui.sock", "/tmp/d/ui.sock");
        let opts: Vec<&str> = args
            .windows(2)
            .filter(|w| w[0] == "-o")
            .map(|w| w[1].as_str())
            .collect();
        assert!(opts.contains(&"ControlMaster=no"));
        assert!(opts.contains(&"ControlPath=none"));
        // Quiet probes, but never QUIET: login and host key errors must still show.
        assert!(opts.contains(&"LogLevel=ERROR"));
        // The options come before `--`, so ssh reads them as options.
        let dashdash = args.iter().position(|a| a == "--").unwrap();
        assert!(args.iter().position(|a| a == "ControlPath=none").unwrap() < dashdash);
    }

    #[test]
    fn argv_is_exact() {
        assert_eq!(
            ssh_args("me@host", "/run/serafd-ui/ui.sock", "/tmp/d/ui.sock"),
            [
                "-N",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                "-o",
                "LogLevel=ERROR",
                "-L",
                "/tmp/d/ui.sock:/run/serafd-ui/ui.sock",
                "--",
                "me@host"
            ]
        );
    }

    #[test]
    fn url_is_built_from_port() {
        assert_eq!(ui_url(4242), "http://seraf.localhost:4242/");
    }

    #[test]
    fn private_dir_is_0700_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let dir = PrivateDir::create().unwrap();
        let path = dir.0.clone();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(dir.socket_path().to_string_lossy().len() <= MAX_SOCKET_LEN);
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn private_dir_creation_fails_if_it_exists() {
        let dir = PrivateDir::create().unwrap();
        assert!(
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir.0)
                .is_err()
        );
    }

    #[test]
    fn listeners_hold_their_port_on_both_loopbacks() {
        let (v4, v6) = bind_listeners(0).unwrap();
        let port = v4.local_addr().unwrap().port();
        assert!(port >= 1024);
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
        // IPv6 may be unavailable on this machine; then there is nothing to hold.
        if let Some(v6) = v6 {
            assert_eq!(v6.local_addr().unwrap().port(), port);
            assert!(TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_err());
        }
    }

    #[test]
    fn a_taken_v6_port_is_reported_for_a_fixed_port() {
        let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) else {
            return; // no IPv6 here
        };
        let port = v6.local_addr().unwrap().port();
        let err = bind_listeners(port).unwrap_err();
        assert!(err.contains("--port"), "{err}");
    }

    #[test]
    fn relay_cap_is_enforced_and_released() {
        let counter = Arc::new(AtomicUsize::new(0));
        let slots: Vec<Slot> = (0..MAX_RELAYS)
            .map(|_| Slot::acquire(&counter, MAX_RELAYS).unwrap())
            .collect();
        assert!(Slot::acquire(&counter, MAX_RELAYS).is_none());
        assert_eq!(counter.load(Ordering::SeqCst), MAX_RELAYS);
        drop(slots);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert!(Slot::acquire(&counter, MAX_RELAYS).is_some());
    }

    #[test]
    fn readiness_needs_an_answer_not_just_a_connect() {
        use std::os::unix::net::UnixListener;
        let dir = PrivateDir::create().unwrap();
        let silent = dir.0.join("silent.sock");
        let l = UnixListener::bind(&silent).unwrap();
        let t = std::thread::spawn(move || drop(l.accept())); // accept, then close
        assert!(!tunnel_ready(&silent));
        t.join().unwrap();
        let live = dir.0.join("live.sock");
        let l = UnixListener::bind(&live).unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        });
        assert!(tunnel_ready(&live));
        t.join().unwrap();
    }

    #[test]
    fn relay_copies_both_ways() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let dir = PrivateDir::create().unwrap();
        let sock = dir.socket_path();
        let unix_l = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = unix_l.accept().unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            s.write_all(b"re:").unwrap();
            s.write_all(&got).unwrap();
        });
        let tcp_l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = tcp_l.local_addr().unwrap();
        let sock2 = sock.clone();
        let relayer = std::thread::spawn(move || {
            let (tcp, _) = tcp_l.accept().unwrap();
            relay_connection(tcp, &sock2);
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"re:hello");
        server.join().unwrap();
        relayer.join().unwrap();
    }
}
