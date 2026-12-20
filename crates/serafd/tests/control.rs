//! In-process server and client over real Unix sockets.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use seraf_core::{EnvironmentName, MAX_VALUE_LEN, RepositorySlug, ValueFormat, VariableName};
use seraf_store::{
    ExpirySpec, KdfParams, LifecycleChange, RecoveryKey, SealState, SecuredChoice, Store, Target,
};
use serafd::control::{
    ClientError, ControlServer, Request, Response, Selector, ServeError, Status, WireRecovery,
    WireState, call,
    protocol::{decode_list, read_response, write_response},
};
use serafd::serve::shutdown;
use tempfile::TempDir;
use zeroize::Zeroizing;

const PW: &[u8] = b"a long enough test passphrase";

/// A short directory: `sun_path` is limited to 104 bytes on macOS.
fn short_dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    // The server insists on a private socket directory.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn secret(b: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b.to_vec())
}

fn key_text(key: &RecoveryKey) -> Zeroizing<Vec<u8>> {
    secret(key.to_text().expose_secret().as_bytes())
}

fn init_req(pw: &[u8], key: &RecoveryKey) -> Request {
    Request::Init {
        passphrase: secret(pw),
        recovery_key: key_text(key),
    }
}

fn new_store() -> Arc<Store> {
    Arc::new(Store::open_in_memory().unwrap())
}

fn bind(socket: &Path, store: &Arc<Store>) -> Result<ControlServer, ServeError> {
    ControlServer::bind(socket, Arc::clone(store), KdfParams::insecure_for_tests())
}

/// Serves `n` connections on a thread.
fn serve_n(server: ControlServer, n: usize) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for _ in 0..n {
            server.serve_one().unwrap();
        }
    })
}

#[test]
fn full_lifecycle_over_the_socket() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let server = bind(&socket, &store).unwrap();
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let handle = serve_n(server, 9);
    let key = RecoveryKey::generate().unwrap();

    let state = |req| {
        let r = call(&socket, &req).unwrap();
        (r.status, r.state)
    };
    assert_eq!(
        state(Request::Status),
        (Status::Ok, WireState::Uninitialized)
    );
    // Too short.
    assert_eq!(
        state(init_req(b"short", &key)),
        (Status::PassphraseRejected, WireState::Uninitialized)
    );
    assert_eq!(state(init_req(PW, &key)), (Status::Ok, WireState::Unsealed));
    // Init twice.
    assert_eq!(
        state(init_req(PW, &key)),
        (Status::InvalidState, WireState::Unsealed)
    );
    assert_eq!(state(Request::Seal), (Status::Ok, WireState::Sealed));
    assert_eq!(store.state(), SealState::Sealed);
    assert_eq!(
        state(Request::Unseal(secret(b"the wrong passphrase!"))),
        (Status::WrongPassphrase, WireState::Sealed)
    );
    assert_eq!(
        state(Request::Unseal(secret(PW))),
        (Status::Ok, WireState::Unsealed)
    );
    assert_eq!(
        state(Request::Unseal(secret(PW))),
        (Status::Ok, WireState::Unsealed)
    );
    assert_eq!(state(Request::Status), (Status::Ok, WireState::Unsealed));
    handle.join().unwrap();
}

#[test]
fn recovery_lifecycle_over_the_socket() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 12);
    let key = RecoveryKey::generate().unwrap();
    let newer = RecoveryKey::generate().unwrap();
    let stranger = RecoveryKey::generate().unwrap();
    let id = |k: &RecoveryKey| WireRecovery::Present(k.id().to_bytes());
    let send = |req: Request| call(&socket, &req).unwrap();

    let r = send(Request::Status);
    assert_eq!(r.recovery, WireRecovery::NotReported);
    let r = send(init_req(PW, &key));
    assert_eq!((r.status, r.recovery), (Status::Ok, id(&key)));
    assert!(r.message.contains(&key.id().to_string()), "{}", r.message);

    // Rotate to a new key (needs the passphrase).
    let r = send(Request::RotateRecovery {
        passphrase: secret(b"the wrong passphrase!"),
        new_recovery_key: key_text(&newer),
    });
    assert_eq!((r.status, r.recovery), (Status::WrongPassphrase, id(&key)));
    let r = send(Request::RotateRecovery {
        passphrase: secret(PW),
        new_recovery_key: key_text(&newer),
    });
    assert_eq!((r.status, r.recovery), (Status::Ok, id(&newer)));

    assert_eq!(send(Request::Seal).state, WireState::Sealed);
    // A stranger's key and the retired key are refused, and the store stays sealed.
    for bad in [&stranger, &key] {
        let r = send(Request::Recover {
            recovery_key: key_text(bad),
            new_passphrase: secret(b"a brand new passphrase"),
        });
        assert_eq!(
            (r.status, r.state),
            (Status::WrongRecoveryKey, WireState::Sealed)
        );
    }
    assert_eq!(store.state(), SealState::Sealed);
    // The current key unseals and replaces the passphrase.
    let r = send(Request::Recover {
        recovery_key: key_text(&newer),
        new_passphrase: secret(b"a brand new passphrase"),
    });
    assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));
    assert_eq!(r.recovery, id(&newer));
    // Change the passphrase once more, then check the old ones are gone.
    let r = send(Request::ChangePassphrase {
        current: secret(b"a brand new passphrase"),
        new: secret(b"yet another passphrase"),
    });
    assert_eq!(r.status, Status::Ok);
    assert_eq!(send(Request::Seal).state, WireState::Sealed);
    assert_eq!(
        send(Request::Unseal(secret(PW))).status,
        Status::WrongPassphrase
    );
    let r = send(Request::Unseal(secret(b"yet another passphrase")));
    assert_eq!((r.status, r.state), (Status::Ok, WireState::Unsealed));
    handle.join().unwrap();
}

#[test]
fn variables_over_the_socket_including_the_largest_value() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 7);
    let key = RecoveryKey::generate().unwrap();
    let send = |req: Request| call(&socket, &req).unwrap();
    assert_eq!(send(init_req(PW, &key)).status, Status::Ok);

    let target = Selector::Environment(
        RepositorySlug::new("myapp").unwrap(),
        EnvironmentName::new("production").unwrap(),
    );
    let name = VariableName::new("BIG").unwrap();
    // 64 KiB, the largest value; a line of text per 64 bytes.
    let value = "0123456789abcdefghijklmnopqrstuvwxyz\n".repeat(MAX_VALUE_LEN / 37 + 1)
        [..MAX_VALUE_LEN]
        .to_owned();
    let r = send(Request::VarSet {
        target: target.clone(),
        name: name.clone(),
        secured: SecuredChoice::Keep,
        create: true,
        lifecycle: LifecycleChange::default(),
        // 64 KiB with line breaks: Multiline, the format that holds them.
        format: ValueFormat::Multiline,
        file_name: None,
        value: secret(value.as_bytes()),
    });
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert_eq!(
        r.message,
        "BIG set in environment myapp/production: version 1 (secured, new, multiline)"
    );
    // The stored value is byte for byte what was sent.
    let repo = store
        .find_repository(&RepositorySlug::new("myapp").unwrap())
        .unwrap()
        .unwrap();
    let env = store
        .find_environment(&repo, &EnvironmentName::new("production").unwrap())
        .unwrap()
        .unwrap();
    let got = store
        .get_variable(&Target::Environment(env), &name, None)
        .unwrap()
        .unwrap();
    // `eq` keeps the secret out of an assertion failure message.
    assert!(got.value.expose_secret().eq(&value));

    let r = send(Request::VarList(Selector::All));
    assert_eq!(r.status, Status::Ok);
    let entries = decode_list(&r.body).unwrap().entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, name);
    assert!(entries[0].secured);
    assert!(!r.message.contains("0123456789"));

    // A set frame past the limit is refused from its header alone.
    let mut raw = UnixStream::connect(&socket).unwrap();
    raw.write_all(b"SRFC\x0a\x09\x00\x02\x00\x00").unwrap();
    let resp = read_response(&mut raw).unwrap();
    assert_eq!(resp.status, Status::BadRequest);
    drop(raw);

    let r = send(Request::VarDelete {
        target: target.clone(),
        name: name.clone(),
    });
    assert_eq!(r.status, Status::Ok);
    let r = send(Request::VarDelete { target, name });
    assert_eq!(r.status, Status::NotFound);
    assert_eq!(send(Request::Seal).state, WireState::Sealed);
    handle.join().unwrap();
}

#[test]
fn a_version_2_client_is_refused() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 1);
    let mut raw = UnixStream::connect(&socket).unwrap();
    raw.write_all(b"SRFC\x02\x01\0\0\0\0").unwrap();
    let resp = read_response(&mut raw).unwrap();
    assert_eq!(resp.status, Status::BadRequest);
    assert!(resp.message.contains("version 2"), "{}", resp.message);
    handle.join().unwrap();
}

#[test]
fn a_version_5_client_is_refused_and_a_version_10_one_is_served() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 2);
    let mut raw = UnixStream::connect(&socket).unwrap();
    raw.write_all(b"SRFC\x05\x01\0\0\0\0").unwrap();
    let resp = read_response(&mut raw).unwrap();
    assert_eq!(resp.status, Status::BadRequest);
    assert!(resp.message.contains("version 5"), "{}", resp.message);
    // The same request in version 10 is a status request.
    let mut raw = UnixStream::connect(&socket).unwrap();
    raw.write_all(b"SRFC\x0a\x01\0\0\0\0").unwrap();
    assert_eq!(read_response(&mut raw).unwrap().status, Status::Ok);
    handle.join().unwrap();
}

// ADR 0023: version 7 added the CA commands (and 8 the variable lifecycle), so a client of version 6 is told to use the
// command of the daemon's version, for the old opcodes and for the new ones alike.
#[test]
fn a_version_6_client_is_refused_with_the_version_message() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 3);
    for frame in [
        &b"SRFC\x06\x01\0\0\0\0"[..],
        b"SRFC\x06\x24\0\0\0\x01\x03",
        b"SRFC\x06\x25\0\0\0\x05\x01\0\0\0\x01",
    ] {
        let mut raw = UnixStream::connect(&socket).unwrap();
        raw.write_all(frame).unwrap();
        let resp = read_response(&mut raw).unwrap();
        assert_eq!(resp.status, Status::BadRequest);
        assert!(resp.message.contains("version 6"), "{}", resp.message);
        assert!(
            resp.message
                .contains("use the `serafd` command of the same version as the daemon"),
            "{}",
            resp.message
        );
    }
    handle.join().unwrap();
}

// ADR 0024: version 8 changed `VAR_SET` and the listing and added the opcodes 40 and 41, so a
// client of version 7 is told to use the command of the daemon's version for all of them.
#[test]
fn a_version_7_client_is_refused_with_the_version_message() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 4);
    for frame in [
        &b"SRFC\x07\x01\0\0\0\0"[..],
        // A version 7 `var set` of K in global, with its flags and value.
        b"SRFC\x07\x09\0\0\0\x07\x01\0\0\x01K\x01v",
        // The opcodes of version 8 in a version 7 frame.
        b"SRFC\x07\x28\0\0\0\x07\x01\0\0\x01K\x01",
        b"SRFC\x07\x29\0\0\0\x06\x01\0\0\x01K\x01",
    ] {
        let mut raw = UnixStream::connect(&socket).unwrap();
        raw.write_all(frame).unwrap();
        let resp = read_response(&mut raw).unwrap();
        assert_eq!(resp.status, Status::BadRequest);
        assert!(resp.message.contains("version 7"), "{}", resp.message);
        assert!(
            resp.message
                .contains("use the `serafd` command of the same version as the daemon"),
            "{}",
            resp.message
        );
    }
    handle.join().unwrap();
}

// ADR 0026: version 9 added the format block of `VAR_SET` and the format and file columns of the
// listing, so a client of version 8 is told to use the command of the daemon's version.
#[test]
fn a_version_8_client_is_refused_with_the_version_message() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 3);
    for frame in [
        &b"SRFC\x08\x01\0\0\0\0"[..],
        // A version 8 `var set` of K in global (no format block), and a listing request.
        b"SRFC\x08\x09\0\0\0\x13\x01\0\0\x01K\x01\0\0\0\0\0\0\0\0\xffv",
        b"SRFC\x08\x08\0\0\0\x03\0\0\0",
    ] {
        let mut raw = UnixStream::connect(&socket).unwrap();
        raw.write_all(frame).unwrap();
        let resp = read_response(&mut raw).unwrap();
        assert_eq!(resp.status, Status::BadRequest);
        assert!(resp.message.contains("version 8"), "{}", resp.message);
        assert!(
            resp.message
                .contains("use the `serafd` command of the same version as the daemon"),
            "{}",
            resp.message
        );
    }
    handle.join().unwrap();
}

/// The lifecycle commands over the real socket, end to end with the store (ADR 0024).
#[test]
fn the_variable_lifecycle_over_the_socket() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 13);
    let key = RecoveryKey::generate().unwrap();
    let send = |req: Request| call(&socket, &req).unwrap();
    assert_eq!(send(init_req(PW, &key)).status, Status::Ok);

    let target = Selector::Repository(RepositorySlug::new("myapp").unwrap());
    let name = VariableName::new("API_KEY").unwrap();
    let set = |lifecycle: LifecycleChange| Request::VarSet {
        target: target.clone(),
        name: name.clone(),
        secured: SecuredChoice::Keep,
        create: true,
        lifecycle,
        format: ValueFormat::Text,
        file_name: None,
        value: secret(b"v1"),
    };
    // A new variable with a 90 day expiry and the default reminders.
    let r = send(set(LifecycleChange {
        enabled: None,
        expiry: ExpirySpec::Days(90),
        reminders: None,
    }));
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert!(r.message.contains("expires "), "{}", r.message);
    assert!(r.message.contains("30, 7, 1 days before"), "{}", r.message);
    let listing = decode_list(&send(Request::VarList(Selector::All)).body).unwrap();
    let lc = listing.entries[0].lifecycle.unwrap();
    assert!(lc.enabled);
    let at = lc.expires_at.unwrap();
    assert!(
        (at - listing.now - 90 * 86_400).abs() < 120,
        "{at} {}",
        listing.now
    );

    // A past time is refused with the daemon's time, and nothing changes.
    let r = send(Request::VarExpire {
        target: target.clone(),
        name: name.clone(),
        change: LifecycleChange {
            enabled: None,
            expiry: ExpirySpec::At(listing.now - 3600),
            reminders: None,
        },
    });
    assert_eq!(r.status, Status::BadRequest);
    assert!(r.message.contains("must be in the future"), "{}", r.message);
    assert!(r.message.contains("--never"), "{}", r.message);

    // Disable, then enable; a second disable changes nothing.
    let switch = |enable| Request::VarEnable {
        target: target.clone(),
        name: name.clone(),
        enable,
    };
    let r = send(switch(false));
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert!(
        r.message.contains("disabled in repository myapp"),
        "{}",
        r.message
    );
    let r = send(switch(false));
    assert!(r.message.contains("already disabled"), "{}", r.message);
    let listing = decode_list(&send(Request::VarList(Selector::All)).body).unwrap();
    assert!(!listing.entries[0].lifecycle.unwrap().enabled);
    let r = send(switch(true));
    assert!(
        r.message.contains("enabled in repository myapp"),
        "{}",
        r.message
    );

    // An unknown variable is not found, with the next step.
    let r = send(Request::VarEnable {
        target: target.clone(),
        name: VariableName::new("NOPE").unwrap(),
        enable: true,
    });
    assert_eq!(r.status, Status::NotFound);
    assert!(r.message.contains("`serafd var ls`"), "{}", r.message);

    // No expiry again.
    let r = send(Request::VarExpire {
        target: target.clone(),
        name: name.clone(),
        change: LifecycleChange {
            enabled: None,
            expiry: ExpirySpec::Never,
            reminders: None,
        },
    });
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert!(r.message.contains("no longer expires"), "{}", r.message);
    let listing = decode_list(&send(Request::VarList(Selector::All)).body).unwrap();
    assert_eq!(listing.entries[0].lifecycle.unwrap().expires_at, None);

    // `status` counts them, and a sealed store says nothing.
    let info = serafd::control::records::StatusInfo::decode(&send(Request::Status).body).unwrap();
    assert_eq!(
        info.variables.map(|v| (v.expiring, v.expired, v.disabled)),
        Some((0, 0, 0))
    );
    assert_eq!(send(Request::Seal).state, WireState::Sealed);
    handle.join().unwrap();
}

#[test]
fn a_version_1_client_is_refused() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 1);
    let mut raw = UnixStream::connect(&socket).unwrap();
    raw.write_all(b"SRFC\x01\x01\0\0\0\0").unwrap();
    let resp = read_response(&mut raw).unwrap();
    assert_eq!(resp.status, Status::BadRequest);
    assert!(resp.message.contains("version 1"), "{}", resp.message);
    handle.join().unwrap();
}

#[test]
fn a_bad_frame_gets_bad_request_and_the_server_carries_on() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 2);

    let mut raw = UnixStream::connect(&socket).unwrap();
    raw.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let resp = read_response(&mut raw).unwrap();
    assert_eq!(resp.status, Status::BadRequest);
    assert_eq!(resp.state, WireState::Unknown);
    drop(raw);

    assert_eq!(call(&socket, &Request::Status).unwrap().status, Status::Ok);
    handle.join().unwrap();
}

#[test]
fn a_connection_that_hangs_up_does_not_stop_the_server() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 2);

    drop(UnixStream::connect(&socket).unwrap());
    assert_eq!(call(&socket, &Request::Status).unwrap().status, Status::Ok);
    handle.join().unwrap();
}

#[test]
fn the_client_refuses_a_malformed_server() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let handle = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 10];
        s.read_exact(&mut buf).unwrap();
        s.write_all(b"not a response at all").unwrap();
    });
    let err = call(&socket, &Request::Status).unwrap_err();
    assert!(matches!(err, ClientError::Protocol(_)), "{err}");
    handle.join().unwrap();
}

#[test]
fn a_missing_socket_means_not_running() {
    let dir = short_dir();
    let err = call(&dir.path().join("none.sock"), &Request::Status).unwrap_err();
    assert!(matches!(err, ClientError::NotRunning(_)), "{err}");
}

#[test]
fn a_dead_socket_file_means_not_running() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let err = call(&socket, &Request::Status).unwrap_err();
    assert!(matches!(err, ClientError::NotRunning(_)), "{err}");
}

#[test]
fn a_socket_directory_open_to_others_is_refused() {
    let dir = short_dir();
    let sub = dir.path().join("open");
    fs::create_dir(&sub).unwrap();
    for mode in [0o755, 0o770, 0o707] {
        fs::set_permissions(&sub, fs::Permissions::from_mode(mode)).unwrap();
        let err = bind(&sub.join("c.sock"), &new_store()).err().unwrap();
        assert!(
            matches!(err, ServeError::InsecureSocketDir(_)),
            "{mode:o}: {err}"
        );
    }
}

#[test]
fn a_symlinked_socket_directory_is_refused() {
    let dir = short_dir();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    let err = bind(&link.join("c.sock"), &new_store()).err().unwrap();
    assert!(matches!(err, ServeError::InsecureSocketDir(_)), "{err}");
}

#[test]
fn a_missing_socket_directory_is_created_with_mode_0700() {
    let dir = short_dir();
    let sub = dir.path().join("run");
    let _server = bind(&sub.join("c.sock"), &new_store()).unwrap();
    assert_eq!(
        fs::metadata(&sub).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn a_stale_socket_is_replaced() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let store = new_store();
    let handle = serve_n(bind(&socket, &store).unwrap(), 1);
    assert_eq!(call(&socket, &Request::Status).unwrap().status, Status::Ok);
    handle.join().unwrap();
}

#[test]
fn a_regular_file_at_the_socket_path_is_refused_and_kept() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    fs::write(&socket, b"precious").unwrap();
    let err = bind(&socket, &new_store()).err().unwrap();
    assert!(matches!(err, ServeError::SocketPathOccupied(_)), "{err}");
    assert_eq!(fs::read(&socket).unwrap(), b"precious");
}

#[test]
fn a_live_socket_is_refused_and_left_alone() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let first = bind(&socket, &new_store()).unwrap();
    let err = bind(&socket, &new_store()).err().unwrap();
    assert!(matches!(err, ServeError::SocketInUse(_)), "{err}");
    // The first server still owns the path.
    let handle = thread::spawn(move || {
        // One probe connection from the second bind, then the real call.
        first.serve_one().unwrap();
        first.serve_one().unwrap();
    });
    assert_eq!(call(&socket, &Request::Status).unwrap().status, Status::Ok);
    handle.join().unwrap();
}

#[test]
fn shutdown_seals_the_store_and_removes_the_socket() {
    let dir = short_dir();
    let socket = dir.path().join("c.sock");
    let store = new_store();
    let _server = bind(&socket, &store).unwrap();
    store
        .initialize(
            &seraf_store::Passphrase::from_bytes(PW).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    assert_eq!(store.state(), SealState::Unsealed);

    shutdown(&store, &socket);
    assert_eq!(store.state(), SealState::Sealed);
    assert!(!socket.exists());
    // Doing it again is harmless.
    shutdown(&store, &socket);
}

#[test]
fn shutdown_does_not_touch_other_files() {
    let dir = short_dir();
    let socket = dir.path().join("gone.sock");
    let other: PathBuf = dir.path().join("keep");
    fs::write(&other, b"x").unwrap();
    shutdown(&new_store(), &socket);
    assert!(other.exists());
}

#[test]
fn response_frames_from_the_server_roundtrip_through_the_public_api() {
    let mut wire = Vec::new();
    let resp = Response::new(Status::Ok, WireState::Sealed, "hi");
    write_response(&mut wire, &resp).unwrap();
    assert_eq!(read_response(&mut &wire[..]).unwrap(), resp);
}
