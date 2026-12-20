//! What a job token may and may not put into the log and the audit log (ADR 0027): never the
//! token or a piece of it, never a character that forges or lengthens a line, and a throttle
//! that says what it left out. The log is the real one (a subscriber that writes to a buffer),
//! the audit rows are the real rows, and the tokens are signed for real.
//!
//! **The greatest line.** A value taken from a token is cut after 64 characters (`short`) and
//! each character is written as at most `\u{10ffff}` (10 characters), so a value takes at most
//! 64 * 10 + 6 (the cut mark `\[cut]`) = 646 characters, 648 with its quotes. The `oidc.denied`
//! detail holds the refusal (at most 1000: a repository id of 19 + 646 + 15, or eight policies
//! of 9 + 36 + 2 + 60), `; `, the token's `issuer NAME` (7 + 64), three fields of 6 + 648
//! (sub, jti, run), `; token ` and 16 hex characters (24), `; peer ` and an address (at most
//! 60), and the count of what was left out (at most 58): 3200 characters. A log line adds
//! `job token refused: ` (19), a closing advice of about 110 and the prefix of the subscriber:
//! 3500 characters.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty,
    clippy::semicolon_if_nothing_returned,
    clippy::many_single_char_names,
    clippy::format_push_string,
    clippy::cast_possible_wrap,
    clippy::format_collect
)]

use std::sync::Mutex;

use aws_lc_rs::digest;
use base64ct::{Base64UrlUnpadded, Encoding};
use proptest::prelude::*;
use seraf_core::OidcIssuerName;
use seraf_oidc::{CUT_MARK, KeySet, UnverifiedToken};

use super::token_testing::{Alg, Claims, GITHUB, jwks, now_u, sign, verify_str, verify_str_at};
use super::token_tests::{
    Tw, audits, c, context, ident, peer, read, refused, repo_rule, sign_in, tw,
};
use super::{IssuerKeys, OidcIssuerSpec, OidcRepositorySpec, PinnedKeys, TokenIssuer};
use crate::access::{AccessError, IdentityStatus, JobTokenRefusal};
use crate::keystore::now;

/// The most characters of an audit detail that a token can cause (see the module text).
const MAX_DETAIL: usize = 3200;
/// The most characters of a log line that a token can cause.
const MAX_LOG_LINE: usize = 3500;

// ---- the log ----

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static LOG_ONCE: std::sync::Once = std::sync::Once::new();

struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        LogWriter
    }
}

/// Starts the one subscriber of this process (the tests run one per process under nextest).
fn start_log() {
    LOG_ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(LogWriter)
                .finish(),
        );
    });
}

/// The lines logged so far.
fn log_lines() -> Vec<String> {
    String::from_utf8_lossy(&LOG.lock().unwrap())
        .lines()
        .map(str::to_owned)
        .collect()
}

fn lines_with(needle: &str) -> usize {
    log_lines().iter().filter(|l| l.contains(needle)).count()
}

const REFUSED_FASTER: &str = "job token refusals of issuer github for the same reason are coming faster than one a minute: some are left out of the audit log and this log";
const RENAMES_FASTER: &str = "job token name changes of issuer github are coming faster than one a minute: some are left out of the audit log";

// ---- a signed token and its parts ----

struct Signed {
    text: String,
}

fn signed(claims: Claims) -> Signed {
    Signed {
        text: sign(Alg::Es256, &claims),
    }
}

fn parts(token: &str) -> [&str; 3] {
    let mut it = token.split('.');
    [it.next().unwrap(), it.next().unwrap(), it.next().unwrap()]
}

fn entry_texts(store: &crate::store::Store) -> Vec<String> {
    store
        .audit_events(10_000)
        .unwrap()
        .into_iter()
        .map(|e| format!("{} {} {} {:?}", e.actor, e.action, e.detail, e))
        .collect()
}

/// Panics if any output holds the token, a part of it, or a run of 16 characters of its header,
/// payload or signature.
fn assert_no_token(outputs: &[String], tokens: &[String]) {
    for token in tokens {
        for part in parts(token) {
            let chars: Vec<char> = part.chars().collect();
            let mut windows: Vec<String> = vec![part.to_owned()];
            windows.extend(chars.windows(16).map(|w| w.iter().collect::<String>()));
            for out in outputs {
                for w in &windows {
                    assert!(!out.contains(w.as_str()), "the output holds {w:?}: {out}");
                }
            }
        }
        for out in outputs {
            assert!(!out.contains(token.as_str()), "{out}");
        }
    }
}

// ---- 1. no token in any output ----

#[test]
fn no_token_or_piece_of_one_is_in_any_output() {
    start_log();
    let w = tw();
    let mut tokens: Vec<String> = Vec::new();
    let mut outputs: Vec<String> = Vec::new();
    let mut keys = std::collections::BTreeSet::new();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now();
    let mut n = 0;
    // One call: signs the claims, remembers the token, keeps every text of the answer.
    let mut go = |w: &Tw, claims: Claims, at: i64| {
        n += 1;
        let s = signed(claims.text("jti", &format!("jti-number-{n}")));
        tokens.push(s.text.clone());
        let token = verify_str(&issuer, &s.text).unwrap();
        outputs.push(format!("{token:?}"));
        let answer = w.store.authenticate_token(&issuer, &token, at, peer());
        match &answer {
            Ok(p) => {
                outputs.push(format!("{p:?}"));
                outputs.push(format!("{:?}", w.store.principal_status(p)));
            }
            Err(e) => {
                outputs.push(format!("{e}"));
                outputs.push(format!("{e:?}"));
                if let AccessError::TokenRefused(r) = e {
                    keys.insert(r.key());
                    outputs.push(format!("{r}"));
                    outputs.push(format!("{r:?}"));
                }
            }
        }
        answer
    };
    // A good sign-in, reads, a rename, the wrong context.
    let p = go(&w, Claims::github(), t0).unwrap();
    let _ = read(&w.store, &p, None);
    let _ = w
        .store
        .read_variable_names(&p, &context(Some("staging")), peer());
    let _ = go(
        &w,
        Claims::github().text("repository", "octo/renamed"),
        t0 + 1,
    );
    // Every refusal at sign-in.
    let _ = go(&w, Claims::github().text("repository_id", "75"), t0 + 2);
    let _ = go(
        &w,
        Claims::github().text("repository_owner_id", "66"),
        t0 + 3,
    );
    let _ = go(&w, Claims::github().text("ref", "refs/heads/other"), t0 + 4);
    // Left out lines.
    for i in 5..9 {
        let _ = go(&w, Claims::github().text("repository_id", "75"), t0 + i);
    }
    let _ = go(&w, Claims::github().text("repository_id", "75"), t0 + 70);
    // A protected environment.
    w.store
        .add_rule_as(
            &c(),
            &ident("web-deploy"),
            &super::token_tests::env_rule("production", true),
        )
        .unwrap();
    w.store
        .set_environment_protected_as(
            &c(),
            &super::token_tests::slug("web"),
            &super::token_tests::envname("production"),
            true,
        )
        .unwrap();
    let _ = go(&w, super::token_tests::production(), t0 + 80);
    // Two identities.
    w.store
        .create_job_identity_as(&c(), &ident("other-job"), None)
        .unwrap();
    let policy = w.policy.id();
    w.store.plant(|d| {
        let mut second = d.trust.get(&policy).unwrap().clone();
        second.id = super::testing::id(0x99);
        second.identity_id = d
            .identities
            .values()
            .find(|i| i.name.as_str() == "other-job")
            .unwrap()
            .id;
        d.trust.insert(second.id, second);
    });
    let _ = go(&w, Claims::github(), t0 + 90);
    w.store.plant(|d| {
        d.trust.remove(&super::testing::id(0x99));
    });
    // A token verified before the issuer changed.
    let old_issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    w.store
        .update_oidc_issuer_as(
            &c(),
            &OidcIssuerName::new("github").unwrap(),
            &super::OidcIssuerChange {
                skew: Some(30),
                ..super::OidcIssuerChange::default()
            },
        )
        .unwrap();
    let s = signed(Claims::github().text("jti", "stale"));
    tokens.push(s.text.clone());
    let token = verify_str(&old_issuer, &s.text).unwrap();
    let e = w
        .store
        .authenticate_token(&old_issuer, &token, t0 + 100, peer())
        .unwrap_err();
    outputs.push(format!("{e} {e:?}"));
    // A read after the policy was removed, and what a token may not do.
    w.store.remove_oidc_trust_as(&c(), w.policy).unwrap();
    for r in [
        read(&w.store, &p, None).map(|_| ()),
        w.store.renewal_cap(&p, now()).map(|_| ()),
        w.store.unenroll(&p, now(), peer()),
        w.store.principal_status(&p).map(|_| ()),
    ] {
        let e = r.unwrap_err();
        outputs.push(format!("{e} {e:?}"));
        if let AccessError::TokenRefused(r) = &e {
            keys.insert(r.key());
        }
    }
    // Everything that was written.
    outputs.extend(entry_texts(&w.store));
    let log = log_lines();
    assert!(log.iter().any(|l| l.contains("job token refused")));
    assert!(
        log.iter()
            .any(|l| l.contains("coming faster than one a minute"))
    );
    outputs.extend(log);
    assert!(keys.len() >= 5, "{keys:?}");
    assert_no_token(&outputs, &tokens);
    // The audit log does hold what it should: the fingerprints, not the tokens.
    let denied = audits(&w.store, "oidc.denied");
    assert!(denied.len() >= 4);
    assert!(denied.iter().all(|e| e.detail.contains("; token ")));
}

#[test]
fn the_fingerprint_is_the_first_8_bytes_of_a_sha256_of_the_header_and_payload() {
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let first = signed(Claims::github());
    let token = verify_str(&issuer, &first.text).unwrap();
    let fp = token.fingerprint().to_owned();
    // 16 lower-case hex characters: 8 bytes.
    assert_eq!(fp.len(), 16);
    assert!(
        fp.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    // Computed from `header.payload`, without the signature.
    let [header, payload, signature] = parts(&first.text);
    let hash = digest::digest(&digest::SHA256, format!("{header}.{payload}").as_bytes());
    let want: String = hash.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(fp, want);
    // Not a piece of the token, in text or in bytes.
    assert!(!first.text.contains(&fp));
    let fp_bytes = hash.as_ref()[..8].to_vec();
    for part in [header, payload, signature] {
        let raw = Base64UrlUnpadded::decode_vec(part).unwrap();
        assert!(!raw.windows(8).any(|w| w == fp_bytes.as_slice()));
    }
    // The signature does not matter (ES256 gives another one each time), the rest does.
    let again = signed(Claims::github());
    assert_ne!(parts(&again.text)[2], signature);
    assert_eq!(verify_str(&issuer, &again.text).unwrap().fingerprint(), fp);
    let changed = signed(Claims::github().text("jti", "jti-2"));
    assert_ne!(
        verify_str(&issuer, &changed.text).unwrap().fingerprint(),
        fp
    );
    // A different token that differs by one character has a different fingerprint, with
    // nothing in common that shows (no common prefix of more than 4 hex characters).
    let common = fp
        .chars()
        .zip(
            verify_str(&issuer, &changed.text)
                .unwrap()
                .fingerprint()
                .chars(),
        )
        .take_while(|(a, b)| a == b)
        .count();
    assert!(common < 6);
    // The parts decode and verify as before: nothing was cut.
    let keys = match issuer.keys() {
        IssuerKeys::Pinned(p) => KeySet::parse(p.as_bytes()).unwrap(),
        IssuerKeys::Fetched { .. } => unreachable!(),
    };
    assert!(
        UnverifiedToken::parse(first.text.as_bytes())
            .unwrap()
            .verify(issuer.rules(), &keys, now_u())
            .is_ok()
    );
}

// ---- 2. nothing from a token forges or lengthens a line ----

/// The value as an independent version of the rules writes it: the first 64 characters, each
/// one as itself when it is printable ASCII and not a quote or a backslash, else as `\u{hex}`;
/// the cut mark if there were more.
fn expected(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars().take(64) {
        if matches!(c, ' '..='~') && c != '\\' && c != '"' {
            out.push(c);
        } else {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        }
    }
    if value.chars().count() > 64 {
        out.push_str(CUT_MARK);
    }
    out
}

/// A hostile value: pieces that forge or lengthen, in any order, up to 1024 bytes.
fn hostile() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("\n".to_owned()),
        Just("\r\n".to_owned()),
        Just("\u{1b}[31m".to_owned()),
        Just("\"".to_owned()),
        Just("\\".to_owned()),
        Just("\\u{22}".to_owned()),
        Just("; ".to_owned()),
        Just("; peer 6.6.6.6".to_owned()),
        Just("\"; sub \"".to_owned()),
        Just("\u{202e}".to_owned()),
        Just("\u{2066}".to_owned()),
        Just("\u{200b}".to_owned()),
        Just("\u{feff}".to_owned()),
        Just("\u{15f}".to_owned()),
        Just("s\u{327}".to_owned()),
        Just("\u{10ffff}".to_owned()),
        Just("\u{0}".to_owned()),
        Just("x".repeat(40)),
        "[ -~]{0,12}",
        any::<char>().prop_map(String::from),
    ];
    prop::collection::vec(piece, 1..40).prop_map(|pieces| {
        let mut text = pieces.concat();
        while text.len() > 1024 {
            text.pop();
        }
        if text.is_empty() {
            text.push('x');
        }
        text
    })
}

/// `2026-12-20T10:00:00.123456Z  WARN target: message`: a year, and a level after it.
fn starts_like_an_event(line: &str) -> bool {
    let b = line.as_bytes();
    b.len() > 30
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && line
            .split_whitespace()
            .nth(1)
            .is_some_and(|level| ["INFO", "WARN", "ERROR", "DEBUG", "TRACE"].contains(&level))
}

fn one_line_of_printable_ascii(text: &str) {
    assert!(
        text.chars().all(|c| matches!(c, ' '..='~')),
        "not printable ASCII on one line: {text:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn a_value_from_a_token_is_one_escaped_cut_piece_of_printable_ascii(
        v in prop::collection::vec(hostile(), 8),
    ) {
        start_log();
        let w = tw();
        let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
        let go = |claims: Claims| {
            let s = sign(Alg::Es256, &claims);
            verify_str(&issuer, &s).ok()
        };
        let t0 = now();
        // A refusal that names the repository id and the token's own fields.
        prop_assume!(v[0] != "74" && v[1] != "65" && v[2] != v[3]);
        let base = Claims::github()
            .text("sub", &v[4])
            .text("jti", &v[5])
            .text("run_id", &v[6]);
        let unmapped = base.clone().text("repository_id", &v[0]);
        let owner = base.clone().text("repository_owner_id", &v[1]);
        let nopolicy = base
            .clone()
            .text("ref", &v[2])
            .text("environment", &v[3])
            .text("job_workflow_ref", &v[7])
            .text("event_name", &v[0]);
        let good_one = base.clone().text("repository", &v[2]);
        let good_two = base.clone().text("repository", &v[3]);
        let mut cases = Vec::new();
        for claims in [unmapped, owner, nopolicy, good_one, good_two] {
            let Some(token) = go(claims) else { return Ok(()) };
            cases.push(token);
        }
        let fields = format!(
            "sub \"{}\"; jti \"{}\"; run \"{}\"; token ",
            expected(&v[4]),
            expected(&v[5]),
            expected(&v[6])
        );
        let first = log_lines().len();
        for (i, token) in cases.iter().enumerate() {
            let _ = w.store.authenticate_token(&issuer, token, t0 + i as i64 * 10, peer());
        }
        // A read, as the second good token, and a read of a variable that is switched off.
        let p = w.store.authenticate_token(&issuer, &cases[4], t0 + 90, peer());
        if let Ok(p) = &p {
            let _ = read(&w.store, p, None);
            let _ = w.store.read_variable_names(p, &context(Some("elsewhere")), peer());
            w.store
                .set_variable_lifecycle_as(
                    &c(),
                    &crate::variables::TargetName::Repository(super::token_tests::slug("web")),
                    &super::token_tests::var("DEPLOY"),
                    &crate::lifecycle::LifecycleChange {
                        enabled: Some(false),
                        ..crate::lifecycle::LifecycleChange::default()
                    },
                )
                .unwrap();
            let _ = read(&w.store, p, None);
            w.store.flush_withheld_final();
        }
        // The audit entries.
        let events = w.store.audit_events(1000).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for e in &events {
            one_line_of_printable_ascii(&e.actor);
            one_line_of_printable_ascii(&e.detail);
            if ["oidc.denied", "variable.read", "access.denied", "oidc.rename-seen"]
                .contains(&e.action.as_str())
            {
                assert!(e.detail.chars().count() <= MAX_DETAIL, "{}", e.detail.len());
                seen.insert(e.action.clone());
            }
        }
        for action in ["oidc.denied", "variable.read", "access.denied"] {
            prop_assert!(seen.contains(action), "{action} {seen:?}");
        }
        // The fields are written as the independent rules write them.
        for e in events.iter().filter(|e| e.action == "oidc.denied") {
            prop_assert!(e.detail.contains(&fields), "{} / {fields}", e.detail);
        }
        let unmapped_entry = events
            .iter()
            .find(|e| e.detail.starts_with("the repository id"))
            .unwrap();
        prop_assert!(
            unmapped_entry
                .detail
                .starts_with(&format!("the repository id \"{}\" is not mapped; ", expected(&v[0]))),
            "{}",
            unmapped_entry.detail
        );
        let owner_entry = events
            .iter()
            .find(|e| e.detail.starts_with("the owner id"))
            .unwrap();
        prop_assert!(
            owner_entry
                .detail
                .starts_with(&format!("the owner id \"{}\" is not the one of the mapping; ", expected(&v[1]))),
            "{}",
            owner_entry.detail
        );
        let withheld = w.store.audit_events(1000).unwrap();
        prop_assert!(withheld.iter().any(|e| e.action == "variable.withheld"));
        for e in withheld.iter().filter(|e| e.action == "variable.withheld") {
            one_line_of_printable_ascii(&e.actor);
            one_line_of_printable_ascii(&e.detail);
            prop_assert!(e.detail.contains(&fields), "{}", e.detail);
            prop_assert!(e.detail.chars().count() <= MAX_DETAIL);
        }
        for e in events.iter().filter(|e| e.action == "variable.read" || e.action == "access.denied") {
            prop_assert!(e.detail.contains(&fields), "{}", e.detail);
        }
        // A rename is written with both names as the rules write them.
        if v[2] != v[3] {
            for e in events.iter().filter(|e| e.action == "oidc.rename-seen") {
                prop_assert!(
                    e.detail.contains(&format!(
                        "name \"{}\" is now \"{}\"",
                        expected(&v[2]),
                        expected(&v[3])
                    )),
                    "{}",
                    e.detail
                );
            }
        }
        // The log: every line after the start is one event (it begins with a timestamp and a
        // level), made of printable ASCII, and not longer than its bound.
        for line in log_lines().iter().skip(first) {
            assert!(starts_like_an_event(line), "{line:?}");
            one_line_of_printable_ascii(line);
            assert!(line.chars().count() <= MAX_LOG_LINE, "{}", line.len());
        }
    }
}

#[test]
fn the_greatest_line_and_entry_are_within_their_bounds() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    // Every value at its worst: 200 characters of the one that is written longest.
    let worst = "\u{10ffff}".repeat(200);
    assert!(worst.len() <= 1024);
    let longest = Claims::github()
        .text("repository_id", &worst)
        .text("sub", &worst)
        .text("jti", &worst)
        .text("run_id", &worst);
    let s = sign(Alg::Es256, &longest);
    let token = verify_str(&issuer, &s).unwrap();
    // Left-out count at its greatest too.
    let t0 = now();
    let e = w
        .store
        .authenticate_token(&issuer, &token, t0, peer())
        .unwrap_err();
    let key = refused(Err::<(), _>(e)).key();
    let _ = w.store.authenticate_token(&issuer, &token, t0 + 1, peer());
    w.store
        .set_left_out_for_tests(issuer.row().id, key, u32::MAX);
    let _ = w.store.authenticate_token(&issuer, &token, t0 + 2, peer());
    let _ = w
        .store
        .authenticate_token(&issuer, &token, t0 + 100, peer());
    let denied = audits(&w.store, "oidc.denied");
    assert_eq!(denied.len(), 2);
    let longest_detail = denied
        .iter()
        .map(|e| e.detail.chars().count())
        .max()
        .unwrap();
    assert!(
        denied[0]
            .detail
            .ends_with("more refusals left out since the entry before")
    );
    assert!(denied[0].detail.contains("4294967295 more refusals"));
    // A read and a denial of the context, with the same worst token.
    let p = w
        .store
        .authenticate_token(
            &issuer,
            &verify_str(
                &issuer,
                &sign(
                    Alg::Es256,
                    &Claims::github()
                        .text("sub", &worst)
                        .text("jti", &worst)
                        .text("run_id", &worst),
                ),
            )
            .unwrap(),
            t0,
            peer(),
        )
        .unwrap();
    let _ = read(&w.store, &p, None);
    let _ = w
        .store
        .read_variable_names(&p, &context(Some("elsewhere")), peer());
    let mut longest_any = longest_detail;
    for action in ["variable.read", "access.denied"] {
        for e in audits(&w.store, action) {
            longest_any = longest_any.max(e.detail.chars().count());
        }
    }
    assert!(longest_any <= MAX_DETAIL, "{longest_any}");
    assert!(
        longest_any > 1500,
        "the worst case should be large: {longest_any}"
    );
    let longest_line = log_lines().iter().map(|l| l.chars().count()).max().unwrap();
    assert!(longest_line <= MAX_LOG_LINE, "{longest_line}");
    println!("greatest audit detail {longest_any}, greatest log line {longest_line}");
    // The values are cut: no entry holds more than 64 of the 200 characters.
    for e in denied {
        assert!(e.detail.contains(CUT_MARK));
        assert!(!e.detail.contains(&"\\u{10ffff}".repeat(65)));
    }
}

// ---- the throttle says what it left out ----

fn second_issuer(w: &Tw) {
    w.store
        .add_oidc_issuer_as(
            &c(),
            &OidcIssuerSpec {
                name: OidcIssuerName::new("other").unwrap(),
                preset: None,
                rules: super::token_tests::rules("https://other.example", "https://seraf.example"),
                keys: IssuerKeys::Pinned(PinnedKeys::new(&jwks(true))),
                triggers: super::testing::triggers(&["push"]),
            },
        )
        .unwrap();
    w.store
        .add_oidc_repository_as(
            &c(),
            &OidcRepositorySpec {
                issuer: OidcIssuerName::new("other").unwrap(),
                external_id: "74".to_owned(),
                owner_id: Some("65".to_owned()),
                repository: super::token_tests::slug("web"),
            },
        )
        .unwrap();
}

fn unmapped(issuer: &TokenIssuer, claims: Claims) -> seraf_oidc::VerifiedToken {
    verify_str(
        issuer,
        &sign(Alg::Es256, &claims.text("repository_id", "75")),
    )
    .unwrap()
}

fn denied_details(w: &Tw) -> Vec<String> {
    let mut found = audits(&w.store, "oidc.denied");
    found.reverse();
    found.into_iter().map(|e| e.detail).collect()
}

#[test]
fn refusals_left_out_are_counted_and_the_next_entry_says_how_many() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let token = unmapped(&issuer, Claims::github());
    let t0 = now();
    let go = |at: i64| {
        w.store
            .authenticate_token(&issuer, &token, at, peer())
            .unwrap_err()
    };
    go(t0);
    for i in 1..=3 {
        go(t0 + i);
    }
    // One line in the log, however many were left out.
    assert_eq!(lines_with(REFUSED_FASTER), 1);
    assert_eq!(denied_details(&w).len(), 1);
    go(t0 + 61);
    let d = denied_details(&w);
    assert_eq!(d.len(), 2);
    assert!(!d[0].contains("left out"), "{}", d[0]);
    assert!(
        d[1].ends_with("; 3 more refusals left out since the entry before"),
        "{}",
        d[1]
    );
    // The count went back to zero; one left out is said in the singular.
    go(t0 + 62);
    assert_eq!(lines_with(REFUSED_FASTER), 2);
    go(t0 + 130);
    let d = denied_details(&w);
    assert!(
        d[2].ends_with("; 1 more refusal left out since the entry before"),
        "{}",
        d[2]
    );
    // Nothing left out: nothing said.
    go(t0 + 200);
    let d = denied_details(&w);
    assert!(!d[3].contains("left out"), "{}", d[3]);
    // One log line for each written entry that follows a left-out one, and one "refused"
    // line for each entry that was written.
    assert_eq!(lines_with(REFUSED_FASTER), 2);
    assert_eq!(
        log_lines()
            .iter()
            .filter(|l| l.contains("job token refused"))
            .count(),
        4
    );
}

#[test]
fn a_clock_that_goes_back_writes_at_once_and_keeps_the_count() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = i64::try_from(now_u()).unwrap();
    let token = unmapped(&issuer, Claims::github().issued_at(t0));
    let go = |at: i64| {
        w.store
            .authenticate_token(&issuer, &token, at, peer())
            .unwrap_err()
    };
    go(t0 + 300);
    go(t0 + 301);
    go(t0 + 302);
    // The clock went back by 200 seconds: written, and the two left out are said.
    go(t0 + 100);
    let d = denied_details(&w);
    assert_eq!(d.len(), 2);
    assert!(
        d[1].ends_with("; 2 more refusals left out since the entry before"),
        "{}",
        d[1]
    );
    // Counted from the new time.
    go(t0 + 101);
    go(t0 + 161);
    let d = denied_details(&w);
    assert_eq!(d.len(), 3);
    assert!(
        d[2].ends_with("; 1 more refusal left out since the entry before"),
        "{}",
        d[2]
    );
}

#[test]
fn the_counts_are_kept_apart_per_issuer_and_per_reason_and_the_map_stays_small() {
    start_log();
    let w = tw();
    second_issuer(&w);
    let github = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let other = w
        .store
        .oidc_issuer_for("https://other.example")
        .unwrap()
        .unwrap();
    let t0 = now();
    let unmapped_github = unmapped(&github, Claims::github());
    let unmapped_other = unmapped(
        &other,
        Claims::github().text("iss", "https://other.example"),
    );
    let no_policy = verify_str(
        &github,
        &sign(
            Alg::Es256,
            &Claims::github().text("ref", "refs/heads/other"),
        ),
    )
    .unwrap();
    let go = |i: &TokenIssuer, t: &seraf_oidc::VerifiedToken, at: i64| {
        w.store.authenticate_token(i, t, at, peer()).unwrap_err()
    };
    go(&github, &unmapped_github, t0);
    go(&github, &unmapped_github, t0 + 1);
    go(&github, &unmapped_github, t0 + 2);
    // Another reason of the same issuer, and the same reason of another issuer: written, and
    // with no count of the others.
    go(&github, &no_policy, t0 + 3);
    go(&other, &unmapped_other, t0 + 4);
    let d = denied_details(&w);
    assert_eq!(d.len(), 3, "{d:?}");
    assert!(d.iter().all(|x| !x.contains("left out")), "{d:?}");
    // Each has its own count.
    go(&github, &no_policy, t0 + 5);
    go(&other, &unmapped_other, t0 + 6);
    go(&other, &unmapped_other, t0 + 7);
    go(&github, &no_policy, t0 + 70);
    go(&other, &unmapped_other, t0 + 71);
    go(&github, &unmapped_github, t0 + 72);
    let d = denied_details(&w);
    assert_eq!(d.len(), 6, "{d:?}");
    assert!(
        d[3].starts_with("no policy")
            && d[3].ends_with("; 1 more refusal left out since the entry before"),
        "{}",
        d[3]
    );
    assert!(
        d[4].contains("issuer other")
            && d[4].ends_with("; 2 more refusals left out since the entry before"),
        "{}",
        d[4]
    );
    assert!(
        d[5].contains("issuer github")
            && d[5].ends_with("; 2 more refusals left out since the entry before"),
        "{}",
        d[5]
    );
    // Many different attacker claims make no key.
    for i in 0..200 {
        let t = verify_str(
            &github,
            &sign(
                Alg::Es256,
                &Claims::github().text("repository_id", &format!("9{i}")),
            ),
        )
        .unwrap();
        go(&github, &t, t0 + 73);
    }
    assert!(w.store.oidc_throttle.lock().unwrap().len() <= 8);
}

#[test]
fn the_counts_saturate() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let token = unmapped(&issuer, Claims::github());
    let t0 = now();
    let e = w
        .store
        .authenticate_token(&issuer, &token, t0, peer())
        .unwrap_err();
    let key = refused(Err::<(), _>(e)).key();
    w.store
        .set_left_out_for_tests(issuer.row().id, key, u32::MAX - 1);
    for i in 1..=3 {
        let _ = w.store.authenticate_token(&issuer, &token, t0 + i, peer());
    }
    let _ = w.store.authenticate_token(&issuer, &token, t0 + 61, peer());
    let d = denied_details(&w);
    assert!(
        d[1].ends_with("; 4294967295 more refusals left out since the entry before"),
        "{}",
        d[1]
    );
}

#[test]
fn name_changes_left_out_are_counted_too() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now();
    let name = |n: u32| {
        let s = sign(
            Alg::Es256,
            &Claims::github().text("repository", &format!("octo/name-{n}")),
        );
        verify_str(&issuer, &s).unwrap()
    };
    let go = |n: u32, at: i64| {
        w.store
            .authenticate_token(&issuer, &name(n), at, peer())
            .unwrap();
    };
    go(0, t0);
    go(1, t0 + 1);
    go(2, t0 + 2);
    go(3, t0 + 3);
    assert_eq!(lines_with(RENAMES_FASTER), 1);
    let entries = |w: &Tw| -> Vec<String> {
        let mut v: Vec<String> = audits(&w.store, "oidc.rename-seen")
            .into_iter()
            .map(|e| e.detail)
            .collect();
        v.reverse();
        v
    };
    assert_eq!(entries(&w).len(), 1);
    assert!(!entries(&w)[0].contains("left out"));
    go(4, t0 + 62);
    let e = entries(&w);
    assert!(
        e[1].ends_with("; 2 more name changes left out since the entry before"),
        "{}",
        e[1]
    );
    go(5, t0 + 63);
    assert_eq!(lines_with(RENAMES_FASTER), 2);
    go(6, t0 + 130);
    let e = entries(&w);
    assert!(
        e[2].ends_with("; 1 more name change left out since the entry before"),
        "{}",
        e[2]
    );
    go(7, t0 + 200);
    assert!(!entries(&w)[3].contains("left out"));
    // The refusals of the same issuer have a count of their own.
    let u = unmapped(&issuer, Claims::github());
    let _ = w.store.authenticate_token(&issuer, &u, t0 + 201, peer());
    assert!(!denied_details(&w)[0].contains("left out"));
}

#[test]
fn a_status_or_a_read_of_a_token_that_lost_its_identity_is_a_plain_refusal() {
    // The status read has no peer: the refusal is still logged and audited without one.
    let w = tw();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    w.store
        .remove_rule_as(&c(), &ident("web-deploy"), &repo_rule("web"))
        .unwrap();
    w.store
        .revoke_identity_as(&c(), &ident("web-deploy"))
        .unwrap();
    assert!(matches!(
        w.store.principal_status(&p),
        Err(AccessError::TokenRefused(_))
    ));
    let denied = audits(&w.store, "oidc.denied");
    assert_eq!(denied.len(), 1);
    assert!(!denied[0].detail.contains("peer"));
    let _ = IdentityStatus::Active;
}

// ---- every reason, through the calls of the store ----

/// One number for each refusal; the match has no wildcard, so a new reason does not compile
/// until it is listed here and given a scenario in [`every_reason`].
fn class(r: &JobTokenRefusal) -> usize {
    use crate::access::IdentityRefusal as I;
    match r {
        JobTokenRefusal::IssuerMismatch => 0,
        JobTokenRefusal::IssuerDisabled => 1,
        JobTokenRefusal::PresetUnknown(_) => 2,
        JobTokenRefusal::IssuerChanged => 3,
        JobTokenRefusal::TokenTooOld => 4,
        JobTokenRefusal::RepositoryNotMapped(_) => 5,
        JobTokenRefusal::OwnerMissing => 6,
        JobTokenRefusal::OwnerMismatch(_) => 7,
        JobTokenRefusal::NoPolicy(_) => 8,
        JobTokenRefusal::Ambiguous(_) => 9,
        JobTokenRefusal::ProtectedEnvironment { .. } => 10,
        JobTokenRefusal::Identity(I::Missing(_)) => 11,
        JobTokenRefusal::Identity(I::NotAJob(_)) => 12,
        JobTokenRefusal::Identity(I::NotActive(_)) => 13,
        JobTokenRefusal::Identity(I::Expired(..)) => 14,
        JobTokenRefusal::ChangedSinceSignIn => 15,
        JobTokenRefusal::ReadOnly => 16,
        JobTokenRefusal::TokenNotYetValid => 17,
    }
}
const CLASSES: usize = 18;

struct Reasons {
    tokens: Vec<String>,
    refusals: Vec<JobTokenRefusal>,
    texts: Vec<String>,
    stores: Vec<Tw>,
}

impl Reasons {
    /// Signs `claims`, verifies against `verify_with`, signs in with `auth_with` at `at`, and
    /// keeps what came of it.
    fn attempt(
        &mut self,
        w: &Tw,
        verify_with: &TokenIssuer,
        auth_with: &TokenIssuer,
        claims: Claims,
        at: i64,
    ) {
        let text = sign(Alg::Es256, &claims);
        let token = verify_str(verify_with, &text).unwrap();
        self.tokens.push(text);
        let e = w
            .store
            .authenticate_token(auth_with, &token, at, peer())
            .unwrap_err();
        self.keep(e);
    }

    fn keep(&mut self, e: AccessError) {
        self.texts.push(format!("{e} {e:?}"));
        let AccessError::TokenRefused(r) = e else {
            panic!("not a refusal: {e:?}")
        };
        self.texts.push(format!("{r} {r:?}"));
        self.refusals.push(r);
    }
}

fn row_issuer(w: &Tw) -> TokenIssuer {
    let snap = w.store.ready().unwrap();
    TokenIssuer::from_row(snap.data.issuers.values().next().unwrap()).unwrap()
}

/// Reaches every refusal of a token with the calls of the store, on a fresh store for each
/// group that needs one.
fn every_reason() -> Reasons {
    let mut out = Reasons {
        tokens: Vec::new(),
        refusals: Vec::new(),
        texts: Vec::new(),
        stores: Vec::new(),
    };
    let t0 = now();
    // One store: most reasons.
    let w = tw();
    second_issuer(&w);
    let github = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let other = w
        .store
        .oidc_issuer_for("https://other.example")
        .unwrap()
        .unwrap();
    out.attempt(&w, &github, &other, Claims::github(), t0);
    out.attempt(
        &w,
        &github,
        &github,
        Claims::github().text("repository_id", "75"),
        t0,
    );
    out.attempt(
        &w,
        &github,
        &github,
        Claims::github().text("repository_owner_id", "66"),
        t0,
    );
    out.attempt(
        &w,
        &github,
        &github,
        Claims::github().text("ref", "refs/heads/other"),
        t0,
    );
    out.attempt(
        &w,
        &github,
        &github,
        Claims::github(),
        i64::try_from(now_u()).unwrap() + 100_000,
    );
    // The token comes from the future of this server's clock.
    out.attempt(&w, &github, &github, Claims::github(), t0 - 100_000);
    // A token that is signed in first, and then read: changed since sign-in, and read only.
    let p = sign_in(&w.store, &Claims::github().text("jti", "reader")).unwrap();
    for r in [
        w.store.renewal_cap(&p, now()).map(|_| ()),
        w.store.unenroll(&p, now(), peer()),
    ] {
        out.keep(r.unwrap_err());
    }
    // A protected environment, and two identities.
    w.store
        .add_rule_as(
            &c(),
            &ident("web-deploy"),
            &super::token_tests::env_rule("production", true),
        )
        .unwrap();
    w.store
        .set_environment_protected_as(
            &c(),
            &super::token_tests::slug("web"),
            &super::token_tests::envname("production"),
            true,
        )
        .unwrap();
    out.attempt(&w, &github, &github, super::token_tests::production(), t0);
    w.store
        .create_job_identity_as(&c(), &ident("other-job"), None)
        .unwrap();
    let policy = w.policy.id();
    w.store.plant(|d| {
        let mut second = d.trust.get(&policy).unwrap().clone();
        second.id = super::testing::id(0x99);
        second.identity_id = d
            .identities
            .values()
            .find(|i| i.name.as_str() == "other-job")
            .unwrap()
            .id;
        d.trust.insert(second.id, second);
    });
    out.attempt(&w, &github, &github, Claims::github(), t0);
    w.store.plant(|d| {
        d.trust.remove(&super::testing::id(0x99));
    });
    // The policy is replaced by another row with the same result: the read of `p` notices.
    w.store.plant(|d| {
        let mut copy = d.trust.get(&policy).unwrap().clone();
        copy.id = super::testing::id(0x98);
        d.trust.insert(copy.id, copy);
        d.trust.remove(&policy);
    });
    out.keep(read(&w.store, &p, None).unwrap_err());
    // The issuer changed after the token was verified.
    w.store
        .update_oidc_issuer_as(
            &c(),
            &OidcIssuerName::new("github").unwrap(),
            &super::OidcIssuerChange {
                skew: Some(30),
                ..super::OidcIssuerChange::default()
            },
        )
        .unwrap();
    out.attempt(&w, &github, &github, Claims::github(), t0);
    out.stores.push(w);

    // The issuer maps the owner but does not require it.
    let w = tw();
    w.store.plant(|d| {
        for row in d.issuers.values_mut() {
            let at = usize::from(super::field_code(seraf_oidc::Field::Owner)) - 1;
            row.claims.0[at].as_mut().unwrap().required = false;
        }
    });
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    out.attempt(
        &w,
        &issuer,
        &issuer,
        Claims::github().without("repository_owner_id"),
        t0,
    );
    out.stores.push(w);

    // The issuer is switched off, or has a preset that this version does not know, in the row
    // that the token is signed in with.
    let w = tw();
    w.store
        .set_oidc_issuer_enabled_as(&c(), &OidcIssuerName::new("github").unwrap(), false)
        .unwrap();
    let issuer = row_issuer(&w);
    out.attempt(&w, &issuer, &issuer, Claims::github(), t0);
    out.stores.push(w);
    let w = tw();
    w.store.plant(|d| {
        for row in d.issuers.values_mut() {
            row.preset = Some(seraf_core::OidcPresetName::new("bitbucket-pipelines").unwrap());
        }
    });
    let issuer = row_issuer(&w);
    out.attempt(&w, &issuer, &issuer, Claims::github(), t0);
    out.stores.push(w);

    // The identity of the policy: gone, not a job, revoked, expired.
    for which in 0..4 {
        let w = tw();
        let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
        match which {
            0 => {
                w.store
                    .with_conn_raw(|c| c.execute_batch("PRAGMA foreign_keys = OFF").unwrap());
                w.store.plant(|d| {
                    d.identities.clear();
                });
            }
            1 => {
                w.store.with_conn_raw(|c| {
                    c.execute_batch("PRAGMA ignore_check_constraints = ON")
                        .unwrap()
                });
                w.store.plant(|d| {
                    for row in d.identities.values_mut() {
                        row.kind = seraf_core::IdentityKind::Runner;
                    }
                });
            }
            2 => w
                .store
                .revoke_identity_as(&c(), &ident("web-deploy"))
                .unwrap(),
            _ => w.store.plant(|d| {
                for row in d.identities.values_mut() {
                    row.expires_at = Some(1);
                }
            }),
        }
        out.attempt(&w, &issuer, &issuer, Claims::github(), t0);
        out.stores.push(w);
    }
    out
}

#[test]
fn every_refusal_reason_is_reached_and_none_is_missing() {
    start_log();
    let r = every_reason();
    let classes: std::collections::BTreeSet<usize> = r.refusals.iter().map(class).collect();
    assert_eq!(classes, (0..CLASSES).collect(), "{:?}", r.refusals);
    // The exact set of keys.
    let keys: std::collections::BTreeSet<&str> =
        r.refusals.iter().map(JobTokenRefusal::key).collect();
    assert_eq!(
        keys.into_iter().collect::<Vec<_>>(),
        [
            "oidc-ambiguous",
            "oidc-changed-since-sign-in",
            "oidc-identity-expired",
            "oidc-identity-missing",
            "oidc-identity-not-a-job",
            "oidc-identity-not-active",
            "oidc-issuer-changed",
            "oidc-issuer-disabled",
            "oidc-issuer-mismatch",
            "oidc-no-policy",
            "oidc-owner-mismatch",
            "oidc-owner-missing",
            "oidc-preset-unknown",
            "oidc-protected-environment",
            "oidc-read-only",
            "oidc-repository-not-mapped",
            "oidc-token-not-yet-valid",
            "oidc-token-too-old",
        ]
    );
    // Each reason was written to the audit log with its exact text, and to the log.
    let rows: Vec<String> = r
        .stores
        .iter()
        .flat_map(|w| audits(&w.store, "oidc.denied"))
        .map(|e| e.detail)
        .collect();
    let log = log_lines();
    for refusal in &r.refusals {
        let text = refusal.to_string();
        assert!(
            rows.iter()
                .any(|d| d.starts_with(&format!("{text}; issuer "))),
            "no audit entry for {text}"
        );
        assert!(
            log.iter()
                .any(|l| l.contains(&format!("job token refused: {text}; issuer "))),
            "no log line for {text}"
        );
    }
    // The caller is told the same for all of them.
    let told: std::collections::BTreeSet<String> = r
        .texts
        .iter()
        .filter(|t| t.ends_with("TokenRefused"))
        .map(|t| t.trim_end_matches(" TokenRefused").to_owned())
        .collect();
    assert_eq!(told.len(), 1, "{told:?}");
}

#[test]
fn no_token_is_in_any_output_for_any_reason() {
    start_log();
    let r = every_reason();
    let mut outputs = r.texts.clone();
    for w in &r.stores {
        outputs.extend(entry_texts(&w.store));
    }
    outputs.extend(log_lines());
    assert_no_token(&outputs, &r.tokens);
}

// ---- the counts that nobody asked for ----

fn other_names(w: &Tw, key: &str) -> Vec<String> {
    let mut v: Vec<String> = audits(&w.store, key)
        .into_iter()
        .map(|e| e.detail)
        .collect();
    v.reverse();
    v
}

#[test]
fn counts_are_written_without_waiting_for_the_next_refusal() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let old = now() - 300;
    let token = unmapped(&issuer, Claims::github().issued_at(old));
    let go = |at: i64| {
        w.store
            .authenticate_token(&issuer, &token, at, peer())
            .unwrap_err()
    };
    go(old);
    for i in 1..=4 {
        go(old + i);
    }
    // Its minute is over: the scheduler's flush writes the count as an entry of its own.
    w.store.flush_withheld();
    let d = other_names(&w, "oidc.denied");
    assert_eq!(d.len(), 2, "{d:?}");
    assert_eq!(
        d[1],
        "issuer github; 4 more refusals left out since the entry before; reason oidc-repository-not-mapped"
    );
    let e = &audits(&w.store, "oidc.denied")[0];
    assert_eq!(
        (e.actor.as_str(), e.outcome),
        ("serafd", crate::audit::AuditOutcome::Denied)
    );
    // Nothing twice.
    w.store.flush_withheld();
    w.store.flush_withheld_final();
    assert_eq!(other_names(&w, "oidc.denied").len(), 2);
    // The next entry of the key has no count of its own to say.
    go(old + 100);
    let d = other_names(&w, "oidc.denied");
    assert_eq!(d.len(), 3);
    assert!(!d[2].contains("left out"), "{}", d[2]);
    // One left out is said in the singular.
    go(old + 101);
    w.store.flush_withheld_final();
    let d = other_names(&w, "oidc.denied");
    assert_eq!(
        d[3],
        "issuer github; 1 more refusal left out since the entry before; reason oidc-repository-not-mapped"
    );
}

#[test]
fn a_mark_whose_minute_is_not_over_waits_for_the_scheduler_but_not_for_shutdown_or_seal() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let token = unmapped(&issuer, Claims::github());
    let t = now();
    for i in 0..3 {
        let _ = w.store.authenticate_token(&issuer, &token, t + i, peer());
    }
    w.store.flush_withheld();
    assert_eq!(other_names(&w, "oidc.denied").len(), 1);
    // Shutdown.
    w.store.flush_withheld_final();
    let d = other_names(&w, "oidc.denied");
    assert_eq!(d.len(), 2);
    assert!(d[1].contains("2 more refusals left out"), "{}", d[1]);
    // Seal.
    for i in 3..6 {
        let _ = w.store.authenticate_token(&issuer, &token, t + i, peer());
    }
    w.store.seal();
    let d = other_names(&w, "oidc.denied");
    assert_eq!(d.len(), 3, "{d:?}");
    assert!(d[2].contains("3 more refusals left out"), "{}", d[2]);
}

#[test]
fn a_failed_write_never_stops_a_seal_and_the_count_is_not_kept() {
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let token = unmapped(&issuer, Claims::github());
    let t = now();
    for i in 0..3 {
        let _ = w.store.authenticate_token(&issuer, &token, t + i, peer());
    }
    w.store.with_conn_raw(|c| {
        c.execute_batch(
            "CREATE TRIGGER no_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'no'); END;",
        )
        .unwrap();
    });
    w.store.seal();
    assert_eq!(w.store.state(), crate::SealState::Sealed);
    assert!(w.store.oidc_throttle.lock().unwrap().is_empty());
}

const NO_AUDIT: &str =
    "CREATE TRIGGER no_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'no'); END;";

fn break_the_audit_log(w: &Tw) {
    w.store
        .with_conn_raw(|c| c.execute_batch(NO_AUDIT).unwrap());
}

fn mend_the_audit_log(w: &Tw) {
    w.store
        .with_conn_raw(|c| c.execute_batch("DROP TRIGGER no_audit;").unwrap());
}

fn write_warnings(prefix: &str) -> Vec<String> {
    log_lines()
        .into_iter()
        .filter(|l| l.contains(&format!("could not write to the audit log that {prefix}")))
        .collect()
}

#[test]
fn a_count_that_cannot_be_written_is_logged_once_kept_and_written_when_the_log_works() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now();
    let token = unmapped(&issuer, Claims::github().issued_at(t0 - 300));
    let go = |at: i64| {
        let _ = w.store.authenticate_token(&issuer, &token, at, peer());
    };
    for i in 0..4 {
        go(t0 + i);
    }
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    // The scheduler's flush fails: said in the log, with the count, and the count is kept.
    w.store.flush_withheld();
    let said = write_warnings(
        "3 more refusals of issuer github were left out (reason oidc-repository-not-mapped): ",
    );
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    assert_eq!(audits(&w.store, "oidc.denied").len(), 1);
    // The next flushes fail the same way: no new line for the same mark.
    w.store.flush_withheld();
    w.store.flush_withheld();
    assert_eq!(write_warnings("3 more refusals").len(), 1);
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    // One more is counted while the log is broken: the count grows, it is not replaced.
    go(t0 - 299);
    assert_eq!(w.store.left_out_for_tests(), vec![4]);
    // The log works again: written at the next flush, once, and the mark is empty.
    mend_the_audit_log(&w);
    w.store.flush_withheld();
    let d = other_names(&w, "oidc.denied");
    assert_eq!(d.len(), 2, "{d:?}");
    assert_eq!(
        d[1],
        "issuer github; 4 more refusals left out since the entry before; reason oidc-repository-not-mapped"
    );
    assert!(w.store.left_out_for_tests().is_empty());
    w.store.flush_withheld();
    assert_eq!(other_names(&w, "oidc.denied").len(), 2);
    // A later failure is said again, and says "was" for one.
    go(t0 - 298);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    w.store.flush_withheld();
    let said = write_warnings(
        "1 more refusal of issuer github was left out (reason oidc-repository-not-mapped): ",
    );
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(w.store.left_out_for_tests(), vec![1]);
}

#[test]
fn a_rename_count_that_cannot_be_written_is_logged_once_and_kept() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now() - 1000;
    let rename = |n: u32, at: i64| {
        let s = sign(
            Alg::Es256,
            &Claims::github()
                .text("repository", &format!("octo/n{n}"))
                .issued_at(t0),
        );
        let token = verify_str_at(&issuer, &s, u64::try_from(t0).unwrap()).unwrap();
        w.store
            .authenticate_token(&issuer, &token, at, peer())
            .unwrap();
    };
    for n in 0..4 {
        rename(n, t0 + i64::from(n));
    }
    assert_eq!(w.store.left_out_for_tests(), vec![2]);
    break_the_audit_log(&w);
    w.store.flush_withheld();
    w.store.flush_withheld();
    let said = write_warnings("2 more name changes of issuer github were left out: ");
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(w.store.left_out_for_tests(), vec![2]);
    mend_the_audit_log(&w);
    w.store.flush_withheld();
    assert!(w.store.left_out_for_tests().is_empty());
    let d = other_names(&w, "oidc.rename-seen");
    assert_eq!(
        d.last().unwrap(),
        "issuer github; 2 more name changes left out since the entry before"
    );
    // One left out, and the write fails again: the singular.
    rename(4, t0 + 10);
    assert_eq!(w.store.left_out_for_tests(), vec![1]);
    break_the_audit_log(&w);
    w.store.flush_withheld();
    assert_eq!(
        write_warnings("1 more name change of issuer github was left out: ").len(),
        1
    );
}

#[test]
fn a_count_of_a_job_identity_that_cannot_be_written_is_logged_once_and_kept() {
    start_log();
    let w = tw();
    w.store
        .add_rule_as(
            &c(),
            &ident("web-deploy"),
            &super::token_tests::env_rule("staging", false),
        )
        .unwrap();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    let ask = || {
        let _ = w
            .store
            .read_variable_names(&p, &context(Some("staging")), peer());
    };
    for _ in 0..4 {
        ask();
    }
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    w.store.flush_withheld();
    w.store.flush_withheld();
    let said = write_warnings(
        "3 more refusals of job identity web-deploy were left out (reason not-the-tokens-context): ",
    );
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    mend_the_audit_log(&w);
    w.store.flush_withheld();
    assert!(w.store.left_out_for_tests().is_empty());
    let d = other_names(&w, "access.denied");
    assert_eq!(
        d.last().unwrap(),
        "job identity web-deploy; 3 more refusals left out since the entry before; reason not-the-tokens-context"
    );
}

#[test]
fn an_entry_that_carries_a_count_and_cannot_be_written_keeps_the_count_for_the_next_one() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now();
    let token = unmapped(&issuer, Claims::github().issued_at(t0 - 300));
    let go = |at: i64| {
        let _ = w.store.authenticate_token(&issuer, &token, at, peer());
    };
    for i in 0..3 {
        go(t0 + i);
    }
    assert_eq!(w.store.left_out_for_tests(), vec![2]);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    // This one would carry the 2: its write fails, the count goes back and the log says so.
    go(t0 + 3);
    assert_eq!(w.store.left_out_for_tests(), vec![2]);
    assert_eq!(
        write_warnings(
            "2 more refusals of issuer github were left out (reason oidc-repository-not-mapped): "
        )
        .len(),
        1
    );
    // One more event is counted, and the next entry that works says all of them, once.
    go(t0 + 4);
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    mend_the_audit_log(&w);
    w.store.age_marks_for_tests(300);
    go(t0 + 5);
    let said: Vec<_> = denied_details(&w)
        .into_iter()
        .filter(|d| d.contains("more refusals"))
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("; 3 more refusals left out since the entry before"));
    assert!(w.store.left_out_for_tests().is_empty());
}

#[test]
fn a_rename_entry_that_cannot_be_written_keeps_the_count_for_the_next_one() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now() - 1000;
    let rename = |n: u32, at: i64| {
        let s = sign(
            Alg::Es256,
            &Claims::github()
                .text("repository", &format!("octo/n{n}"))
                .issued_at(t0),
        );
        let token = verify_str_at(&issuer, &s, u64::try_from(t0).unwrap()).unwrap();
        w.store
            .authenticate_token(&issuer, &token, at, peer())
            .unwrap();
    };
    for n in 0..4 {
        rename(n, t0 + i64::from(n));
    }
    assert_eq!(w.store.left_out_for_tests(), vec![2]);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    rename(4, t0 + 10);
    assert_eq!(w.store.left_out_for_tests(), vec![2]);
    assert_eq!(
        write_warnings("2 more name changes of issuer github were left out: ").len(),
        1
    );
    rename(5, t0 + 11);
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    mend_the_audit_log(&w);
    w.store.age_marks_for_tests(300);
    rename(6, t0 + 12);
    let said: Vec<_> = other_names(&w, "oidc.rename-seen")
        .into_iter()
        .filter(|d| d.contains("name changes left out"))
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].ends_with("; 3 more name changes left out since the entry before"));
    assert!(w.store.left_out_for_tests().is_empty());
}

#[test]
fn a_denied_entry_of_a_job_identity_that_cannot_be_written_keeps_the_count_for_the_next_one() {
    start_log();
    let w = tw();
    w.store
        .add_rule_as(
            &c(),
            &ident("web-deploy"),
            &super::token_tests::env_rule("staging", false),
        )
        .unwrap();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    let ask = || {
        let _ = w
            .store
            .read_variable_names(&p, &context(Some("staging")), peer());
    };
    for _ in 0..4 {
        ask();
    }
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    ask();
    assert_eq!(w.store.left_out_for_tests(), vec![3]);
    assert_eq!(
        write_warnings(
            "3 more refusals of job identity web-deploy were left out (reason not-the-tokens-context): "
        )
        .len(),
        1
    );
    ask();
    assert_eq!(w.store.left_out_for_tests(), vec![4]);
    mend_the_audit_log(&w);
    w.store.age_marks_for_tests(300);
    ask();
    let said: Vec<_> = other_names(&w, "access.denied")
        .into_iter()
        .filter(|d| d.contains("more refusals"))
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].ends_with("; 4 more refusals left out since the entry before"));
    // The log line of the refused context ends with the same words as the entry.
    let lines = log_lines();
    let last = lines
        .iter()
        .rfind(|l| l.contains("denied: identity web-deploy"))
        .unwrap();
    assert!(
        last.ends_with("; 4 more refusals left out since the entry before"),
        "{last}"
    );
    assert!(w.store.left_out_for_tests().is_empty());
}

#[test]
fn at_seal_and_stop_a_count_that_cannot_be_written_is_only_logged() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now();
    let token = unmapped(&issuer, Claims::github().issued_at(t0));
    for i in 0..3 {
        let _ = w.store.authenticate_token(&issuer, &token, t0 + i, peer());
    }
    break_the_audit_log(&w);
    // The shutdown flush logs it every time it is asked, and keeps nothing.
    w.store.flush_withheld_final();
    assert_eq!(
        write_warnings(
            "2 more refusals of issuer github were left out (reason oidc-repository-not-mapped): "
        )
        .len(),
        1
    );
    assert!(w.store.left_out_for_tests().is_empty());
    // The seal does the same for what it finds, and a count that cannot be kept is no reason to
    // stay unsealed.
    let _ = w.store.authenticate_token(&issuer, &token, t0 + 5, peer());
    let _ = w.store.authenticate_token(&issuer, &token, t0 + 6, peer());
    w.store.seal();
    assert_eq!(w.store.state(), crate::SealState::Sealed);
    assert_eq!(
        write_warnings(
            "2 more refusals of issuer github were left out (reason oidc-repository-not-mapped): "
        )
        .len(),
        2
    );
}

#[test]
fn a_count_put_back_is_added_to_what_came_meanwhile_and_saturates() {
    use crate::access::OidcMark;
    let mut mark = OidcMark::counting_for_tests(2);
    assert_eq!(mark.put_back_for_tests(3), 5);
    let mut mark = OidcMark::counting_for_tests(u32::MAX - 1);
    assert_eq!(mark.put_back_for_tests(5), u32::MAX);
}

#[test]
fn a_count_that_cannot_be_written_never_wraps_the_mark() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now();
    let token = unmapped(&issuer, Claims::github().issued_at(t0));
    let _ = w.store.authenticate_token(&issuer, &token, t0, peer());
    let id = issuer.row().id;
    w.store
        .set_left_out_for_tests(id, "oidc-repository-not-mapped", u32::MAX);
    w.store.age_marks_for_tests(300);
    break_the_audit_log(&w);
    w.store.flush_withheld();
    // The count was put back with a saturating add: it did not wrap to a small number.
    assert_eq!(w.store.left_out_for_tests(), vec![u32::MAX]);
}

#[test]
fn rename_counts_are_flushed_with_the_issuers_name_and_the_id_if_the_row_is_gone() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let t0 = now() - 1000;
    for (i, n) in [0_u32, 1, 2, 3].into_iter().enumerate() {
        let s = sign(
            Alg::Es256,
            &Claims::github()
                .text("repository", &format!("octo/n{n}"))
                .issued_at(t0),
        );
        let token = verify_str_at(&issuer, &s, u64::try_from(t0).unwrap()).unwrap();
        w.store
            .authenticate_token(&issuer, &token, t0 + i64::try_from(i).unwrap(), peer())
            .unwrap();
    }
    w.store.flush_withheld();
    let d = other_names(&w, "oidc.rename-seen");
    assert_eq!(d.len(), 2, "{d:?}");
    assert_eq!(
        d[1],
        "issuer github; 2 more name changes left out since the entry before"
    );
    // The row is gone: the id is written.
    for (i, n) in [(1, "octo/n9"), (2, "octo/n10")] {
        let s = sign(
            Alg::Es256,
            &Claims::github().text("repository", n).issued_at(t0),
        );
        let token = verify_str_at(&issuer, &s, u64::try_from(t0).unwrap()).unwrap();
        w.store
            .authenticate_token(&issuer, &token, t0 + 200 + i, peer())
            .unwrap();
    }
    let id = issuer.row().id;
    w.store.plant(|d| {
        d.trust.clear();
        d.repositories.clear();
        d.issuers.clear();
    });
    w.store.flush_withheld_final();
    let d = other_names(&w, "oidc.rename-seen");
    assert_eq!(
        d.last().unwrap(),
        &format!("issuer {id}; 1 more name change left out since the entry before")
    );
}

#[test]
fn a_denied_context_of_a_token_is_throttled_with_its_log_line_and_counted() {
    start_log();
    let w = tw();
    w.store
        .add_rule_as(
            &c(),
            &ident("web-deploy"),
            &super::token_tests::env_rule("staging", false),
        )
        .unwrap();
    let p = sign_in(&w.store, &Claims::github().text("sub", "who-is-asking")).unwrap();
    for _ in 0..4 {
        assert!(matches!(
            w.store
                .read_variable_names(&p, &context(Some("staging")), peer()),
            Err(AccessError::ContextDenied(_))
        ));
    }
    let d = other_names(&w, "access.denied");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("sub \"who-is-asking\""), "{}", d[0]);
    assert_eq!(
        lines_with(
            "refused requests of job identity web-deploy for the same reason are coming faster than one a minute: some are left out of the audit log and this log"
        ),
        1
    );
    let own: Vec<String> = log_lines()
        .into_iter()
        .filter(|l| l.contains("denied: identity web-deploy"))
        .collect();
    assert_eq!(own.len(), 1, "{own:?}");
    assert!(own[0].contains("sub \"who-is-asking\""), "{}", own[0]);
    assert!(own[0].contains("the job must read the context of its own token: remove --repo, --env, SERAF_REPO and SERAF_ENV in the job, or correct them"));
    assert!(!own[0].contains("serafd rule add"));
    w.store.flush_withheld_final();
    let d = other_names(&w, "access.denied");
    assert_eq!(
        d[1],
        "job identity web-deploy; 3 more refusals left out since the entry before; reason not-the-tokens-context"
    );
}

#[test]
fn a_kill_loses_at_most_the_counts_since_the_last_flush_and_nothing_written() {
    start_log();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let w = super::token_tests::tw_in(crate::store::Store::open(&path).unwrap());
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let token = unmapped(&issuer, Claims::github());
    let t = now();
    for i in 0..4 {
        let _ = w.store.authenticate_token(&issuer, &token, t + i, peer());
    }
    let before = entry_texts(&w.store);
    assert_eq!(audits(&w.store, "oidc.denied").len(), 1);
    assert!(lines_with(REFUSED_FASTER) >= 1);
    // The process is killed: no seal, no stop, no flush.
    drop(w);
    let store = crate::store::Store::open(&path).unwrap();
    store
        .unseal(
            &crate::passphrase::Passphrase::from_bytes(b"correct horse battery staple").unwrap(),
        )
        .unwrap();
    // Everything that was written is there; only the pending count of 3 is missing.
    let after = entry_texts(&store);
    assert!(before.iter().all(|e| after.contains(e)));
    let denied: Vec<_> = store
        .audit_events(1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "oidc.denied")
        .collect();
    assert_eq!(denied.len(), 1);
    assert!(!denied[0].detail.contains("left out"));
    assert!(
        store
            .audit_events(1000)
            .unwrap()
            .iter()
            .all(|e| !e.detail.contains("left out"))
    );
    // And the log said before that entries were being left out.
    assert!(lines_with(REFUSED_FASTER) >= 1);
}

#[test]
fn a_token_that_outlived_its_time_is_refused_at_the_next_read() {
    start_log();
    let w = tw();
    let issuer = w.store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let wall = u64::try_from(now()).unwrap();
    // Issued 2000 seconds ago, expired 100 seconds ago: it was good 1900 seconds ago.
    let claims = Claims::github()
        .raw("iat", &(wall - 2000).to_string())
        .raw("exp", &(wall - 100).to_string());
    let text = sign(Alg::Es256, &claims);
    let token = verify_str_at(&issuer, &text, wall - 1900).unwrap();
    assert!(verify_str_at(&issuer, &text, wall).is_err());
    let p = w
        .store
        .authenticate_token(&issuer, &token, i64::try_from(wall).unwrap() - 1900, peer())
        .unwrap();
    // The read decides again, at the time of the read.
    match read(&w.store, &p, None) {
        Err(AccessError::TokenRefused(r)) => assert_eq!(r.key(), "oidc-token-too-old"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        w.store.principal_status(&p),
        Err(AccessError::TokenRefused(_))
    ));
    // Signing in with it now is refused the same way.
    let e = w
        .store
        .authenticate_token(&issuer, &token, i64::try_from(wall).unwrap(), peer())
        .unwrap_err();
    assert!(matches!(
        e,
        AccessError::TokenRefused(JobTokenRefusal::TokenTooOld)
    ));
    assert_eq!(
        JobTokenRefusal::TokenTooOld.to_string(),
        "the token has expired or is older than the issuer allows"
    );
}
