//! The user requests: operator accounts of the admin UI (ADR 0020, "Accounts").
//!
//! Every change goes through [`Authenticator`], which writes its audit entry (actor
//! `container`) in the change's own transaction and ends the user's sessions, so a reset, a
//! role change, a disable or a remove cannot leave a session behind. Nothing here implements
//! account logic.
//!
//! The one secret is the temporary password of `user add` and `user reset`. It travels only
//! in the body of the answer, in zeroizing memory; the message, which the daemon logs, says
//! who was changed and when the password expires, never the password. Errors name the next
//! step, like those of the access requests.

use std::fmt;
use std::sync::Arc;

use seraf_auth::store::{StorageError, UserStore};
use seraf_auth::{AuthError, Authenticator, Role, User, UserState, Username};
use seraf_core::format_utc;
use seraf_store::{SealState, Store};
use tracing::error;
use zeroize::Zeroizing;

use super::protocol::{
    Cursor, MAX_BODY, ProtocolError, Request, Response, Status, WireState, put_lp8, role_code,
    role_from_code,
};

/// What `--expires` accepts, in the words an operator reads. Shared with the parser.
pub const EXPIRES_MESSAGE: &str = "--expires must be between 5m and 24h: for example --expires 2h";

/// The operator accounts of a daemon: the authenticator, which the admin UI shares so that a
/// change here ends the UI's sessions, and the user store it reads.
#[derive(Clone)]
pub struct UserAdmin {
    auth: Arc<Authenticator>,
    users: Arc<dyn UserStore>,
}

impl UserAdmin {
    /// Wraps the authenticator and the store it was built over.
    #[must_use]
    pub fn new(auth: Arc<Authenticator>, users: Arc<dyn UserStore>) -> Self {
        Self { auth, users }
    }
}

impl fmt::Debug for UserAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserAdmin")
    }
}

/// Whether `req` is handled here.
pub(crate) const fn handles(req: &Request) -> bool {
    matches!(
        req,
        Request::UserAdd { .. }
            | Request::UserList
            | Request::UserReset { .. }
            | Request::UserSetRole { .. }
            | Request::UserDisable { .. }
            | Request::UserRemove(_)
    )
}

const UNSEAL_FIRST: &str = "the store is sealed: run `docker exec -it serafd /serafd unseal`, \
     then run this command again";
const INIT_FIRST: &str =
    "the store is not initialized: run `docker exec -it serafd /serafd init` first";
const NO_UI: &str = "this serafd was built without the admin UI, so it has no accounts: use an \
     image or build that has the `ui` feature (the release image, or \
     `cargo build --features ui`)";

/// Applies a user request. `admin` is `None` in a build without the `ui` feature.
pub(crate) fn handle(admin: Option<&UserAdmin>, store: &Store, req: Request) -> Response {
    let state = WireState::from(store.state());
    // Refusals first: a sealed store needs no hash, and nothing is changed.
    match store.state() {
        SealState::Uninitialized => return Response::new(Status::InvalidState, state, INIT_FIRST),
        SealState::Sealed => return Response::new(Status::InvalidState, state, UNSEAL_FIRST),
        SealState::Unsealed => {}
    }
    let Some(admin) = admin else {
        return Response::new(Status::Error, state, NO_UI);
    };
    let outcome = match req {
        Request::UserAdd {
            name,
            role,
            expires_secs,
        } => add(admin, &name, role, expires_secs),
        Request::UserList => list(admin),
        Request::UserReset { name, expires_secs } => reset(admin, &name, expires_secs),
        Request::UserSetRole { name, role } => set_role(admin, &name, role),
        Request::UserDisable { name, disabled } => set_disabled(admin, &name, disabled),
        Request::UserRemove(name) => remove(admin, &name),
        _ => Err(Response::new(
            Status::BadRequest,
            state,
            "not a user request: use the `serafd` command of the same version as the daemon",
        )),
    };
    let mut response = outcome.unwrap_or_else(|refusal| refusal);
    // The store may have been sealed while the request ran.
    response.state = WireState::from(store.state());
    response
}

type Reply = Result<Response, Response>;

fn ok(message: impl Into<String>) -> Response {
    // The state is set by `handle` after the request.
    Response::new(Status::Ok, WireState::Unknown, message)
}

/// Maps a failure to a response that says what to do next. Details go to the log.
fn refuse(err: &AuthError, name: Option<&Username>, adding: bool) -> Response {
    let state = WireState::Unknown;
    let who = name.map(Username::as_str).unwrap_or_default();
    match err {
        AuthError::Sealed | AuthError::Storage(StorageError::Sealed) => {
            Response::new(Status::InvalidState, WireState::Sealed, UNSEAL_FIRST)
        }
        AuthError::Storage(StorageError::NotFound) => Response::new(
            Status::NotFound,
            state,
            format!("no user `{who}`: see `serafd user list`"),
        ),
        AuthError::Storage(StorageError::Conflict) if adding => Response::new(
            Status::Conflict,
            state,
            format!(
                "user `{who}` already exists: `serafd user reset {who}` issues a new temporary \
                 password"
            ),
        ),
        AuthError::Storage(StorageError::Conflict) => Response::new(
            Status::Conflict,
            state,
            format!(
                "user `{who}` was changed while this command ran: check `serafd user list`, then try again"
            ),
        ),
        AuthError::Busy => Response::new(
            Status::Error,
            state,
            "the server is busy hashing another password: try again in a few seconds",
        ),
        AuthError::InvalidArgument(_) => Response::new(Status::BadRequest, state, EXPIRES_MESSAGE),
        other => {
            error!("user command failed: {other}");
            Response::new(
                Status::Error,
                state,
                "the account change failed: see the serafd log, then try again",
            )
        }
    }
}

fn add(admin: &UserAdmin, name: &Username, role: Role, expires_secs: u32) -> Reply {
    let (_, temp, expires_at) = admin
        .auth
        .add_user_expiring(name, role, i64::from(expires_secs))
        .map_err(|e| refuse(&e, Some(name), true))?;
    let reply = TempPasswordReply {
        password: temp.grouped(),
        expires_at,
    };
    Ok(temp_reply(
        &reply,
        format!(
            "user `{name}` created with role {} (temporary password valid until {} UTC)",
            role.as_str(),
            format_utc(expires_at)
        ),
    ))
}

fn reset(admin: &UserAdmin, name: &Username, expires_secs: u32) -> Reply {
    let (temp, expires_at) = admin
        .auth
        .reset_user_expiring(name, i64::from(expires_secs))
        .map_err(|e| refuse(&e, Some(name), false))?;
    let reply = TempPasswordReply {
        password: temp.grouped(),
        expires_at,
    };
    Ok(temp_reply(
        &reply,
        format!(
            "user `{name}` reset: password, authenticator and recovery codes deleted, sessions \
             ended (temporary password valid until {} UTC)",
            format_utc(expires_at)
        ),
    ))
}

fn temp_reply(reply: &TempPasswordReply, message: String) -> Response {
    match reply.encode() {
        Ok(body) => ok(message).with_secret_body(body),
        // Cannot happen: 29 characters. The password was never shown; a reset replaces it.
        Err(_) => Response::new(
            Status::Error,
            WireState::Unknown,
            "the answer could not be built: run `serafd user reset` for this user",
        ),
    }
}

fn set_role(admin: &UserAdmin, name: &Username, role: Role) -> Reply {
    admin
        .auth
        .set_role(name, role)
        .map_err(|e| refuse(&e, Some(name), false))?;
    Ok(with_admin_flag(
        admin,
        ok(format!(
            "user `{name}` is now {}; their sessions were ended",
            role.as_str()
        )),
        role != Role::Admin,
    ))
}

fn set_disabled(admin: &UserAdmin, name: &Username, disabled: bool) -> Reply {
    admin
        .auth
        .set_disabled(name, disabled)
        .map_err(|e| refuse(&e, Some(name), false))?;
    Ok(with_admin_flag(
        admin,
        ok(if disabled {
            format!(
                "user `{name}` disabled; their sessions were ended. A disabled flag is not covered by \
             the credential encryption: if the account may be compromised, run \
             `serafd user reset {name}` or `serafd user remove {name}`"
            )
        } else {
            format!("user `{name}` enabled")
        }),
        disabled,
    ))
}

/// Marks an answer to `remove` or `disable` with a one-byte body: 1 if no enabled admin is
/// left, so the client can warn. The change itself is not refused.
fn with_admin_flag(admin: &UserAdmin, response: Response, check: bool) -> Response {
    if !check {
        return response;
    }
    match admin.users.list() {
        Ok(users) if !users.iter().any(|u| u.role == Role::Admin && !u.disabled) => {
            response.with_body(vec![NO_ADMIN_LEFT])
        }
        _ => response,
    }
}

/// The body of an answer to `remove` or `disable` after which no enabled admin exists.
pub const NO_ADMIN_LEFT: u8 = 1;

fn remove(admin: &UserAdmin, name: &Username) -> Reply {
    let existed = admin
        .auth
        .remove_user(name)
        .map_err(|e| refuse(&e, Some(name), false))?;
    if existed {
        Ok(with_admin_flag(
            admin,
            ok(format!("user `{name}` removed; their sessions were ended")),
            true,
        ))
    } else {
        Err(refuse(
            &AuthError::Storage(StorageError::NotFound),
            Some(name),
            false,
        ))
    }
}

fn list(admin: &UserAdmin) -> Reply {
    let users = admin
        .users
        .list()
        .map_err(|e| refuse(&e.into(), None, false))?;
    let entries: Vec<UserEntry> = users.iter().map(UserEntry::from).collect();
    let body = encode_users(&entries).map_err(|_| {
        Response::new(
            Status::Error,
            WireState::Unknown,
            "too many accounts to list in one answer: remove the ones you no longer need",
        )
    })?;
    Ok(ok(format!("{} user(s)", entries.len())).with_body(body))
}

// ---------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------

fn bad<T>(result: Result<T, ProtocolError>) -> Result<T, ProtocolError> {
    result.map_err(|_| ProtocolError::BadBody)
}

fn get_i64(cursor: &mut Cursor<'_>) -> Result<i64, ProtocolError> {
    Ok(i64::from_be_bytes(cursor.array()?))
}

/// The answer to `user add` and `user reset`. The password is in zeroizing memory and
/// `Debug` hides it.
pub struct TempPasswordReply {
    /// The temporary password in groups of four, as it is printed.
    pub password: Zeroizing<String>,
    /// When it stops working, Unix seconds.
    pub expires_at: i64,
}

impl fmt::Debug for TempPasswordReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempPasswordReply")
            .field("password", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PartialEq for TempPasswordReply {
    fn eq(&self, other: &Self) -> bool {
        self.password.as_str() == other.password.as_str() && self.expires_at == other.expires_at
    }
}

impl TempPasswordReply {
    /// Encodes the reply into a zeroizing buffer of exact size.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadLength`] for a password over 255 bytes.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let mut out = Zeroizing::new(Vec::with_capacity(1 + self.password.len() + 8));
        put_lp8(&mut out, self.password.as_bytes())?;
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    /// Decodes the reply; the password goes straight into a zeroizing string.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything malformed.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut cursor = Cursor { rest: body };
        let password = bad(cursor.lp8())?;
        let password = Zeroizing::new(
            std::str::from_utf8(password)
                .map_err(|_| ProtocolError::BadBody)?
                .to_owned(),
        );
        let expires_at = get_i64(&mut cursor)?;
        bad(cursor.finish())?;
        if password.is_empty() {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            password,
            expires_at,
        })
    }
}

/// One line of `user list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserEntry {
    /// The account's name.
    pub name: Username,
    /// Its role.
    pub role: Role,
    /// Where it is in the first sign-in.
    pub state: UserState,
    /// Disabled accounts cannot sign in.
    pub disabled: bool,
    /// The temporary password was used (the setup may be unfinished).
    pub temp_used: bool,
    /// The last successful sign-in, Unix seconds.
    pub last_login_at: Option<i64>,
    /// When the temporary password expires or expired, Unix seconds.
    pub temp_expires_at: Option<i64>,
}

impl From<&User> for UserEntry {
    fn from(u: &User) -> Self {
        Self {
            name: u.username.clone(),
            role: u.role,
            state: u.state,
            disabled: u.disabled,
            temp_used: u.temp_used_at.is_some(),
            last_login_at: u.last_login_at,
            temp_expires_at: u.temp_expires_at,
        }
    }
}

const FLAG_DISABLED: u8 = 1;
const FLAG_TEMP_USED: u8 = 2;
const FLAG_LAST_LOGIN: u8 = 4;
const FLAG_TEMP_EXPIRES: u8 = 8;
const FLAG_MASK: u8 = 15;
/// The smallest encoded entry: a one-character name, role, state, flags and two times.
const MIN_ENTRY: usize = 2 + 1 + 1 + 1 + 8 + 8;

const fn state_code(state: UserState) -> u8 {
    match state {
        UserState::PendingSetup => 0,
        UserState::RecoveryCodesPending => 1,
        UserState::Active => 2,
    }
}

const fn state_from_code(code: u8) -> Option<UserState> {
    Some(match code {
        0 => UserState::PendingSetup,
        1 => UserState::RecoveryCodesPending,
        2 => UserState::Active,
        _ => return None,
    })
}

/// Encodes a listing: count (u32), then each entry as `lp8(name)`, role (u8), state (u8),
/// flags (u8: 1 disabled, 2 temporary password used, 4 has a last sign-in, 8 has a
/// temporary-password expiry), the last sign-in (i64) and the expiry (i64), both 0 when absent.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] if the list does not fit in one answer.
pub fn encode_users(entries: &[UserEntry]) -> Result<Vec<u8>, ProtocolError> {
    let count = u32::try_from(entries.len()).map_err(|_| ProtocolError::BadBody)?;
    let mut out = Vec::with_capacity(4 + entries.len() * 48);
    out.extend_from_slice(&count.to_be_bytes());
    for e in entries {
        put_lp8(&mut out, e.name.as_str().as_bytes())?;
        out.push(role_code(e.role));
        out.push(state_code(e.state));
        let flags = (if e.disabled { FLAG_DISABLED } else { 0 })
            | (if e.temp_used { FLAG_TEMP_USED } else { 0 })
            | (if e.last_login_at.is_some() {
                FLAG_LAST_LOGIN
            } else {
                0
            })
            | (if e.temp_expires_at.is_some() {
                FLAG_TEMP_EXPIRES
            } else {
                0
            });
        out.push(flags);
        out.extend_from_slice(&e.last_login_at.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&e.temp_expires_at.unwrap_or(0).to_be_bytes());
        if out.len() > MAX_BODY {
            return Err(ProtocolError::BadBody);
        }
    }
    Ok(out)
}

/// Decodes a listing written by [`encode_users`], validating every field.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes.
pub fn decode_users(body: &[u8]) -> Result<Vec<UserEntry>, ProtocolError> {
    let (count, rest) = body
        .split_first_chunk::<4>()
        .ok_or(ProtocolError::BadBody)?;
    let count = usize::try_from(u32::from_be_bytes(*count)).map_err(|_| ProtocolError::BadBody)?;
    // A count the body cannot hold is refused before anything is reserved.
    if count > rest.len() / MIN_ENTRY {
        return Err(ProtocolError::BadBody);
    }
    let mut cursor = Cursor { rest };
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name = bad(cursor.lp8())?;
        let name = std::str::from_utf8(name)
            .ok()
            .and_then(|n| Username::parse(n).ok())
            .ok_or(ProtocolError::BadBody)?;
        let role = role_from_code(bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let state = state_from_code(bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let flags = bad(cursor.u8())?;
        if flags & !FLAG_MASK != 0 {
            return Err(ProtocolError::BadBody);
        }
        // A time without its flag must be 0, as it is written.
        let mut time = |flag: u8| -> Result<Option<i64>, ProtocolError> {
            let value = get_i64(&mut cursor)?;
            match (flags & flag != 0, value) {
                (true, v) => Ok(Some(v)),
                (false, 0) => Ok(None),
                (false, _) => Err(ProtocolError::BadBody),
            }
        };
        let last_login_at = time(FLAG_LAST_LOGIN)?;
        let temp_expires_at = time(FLAG_TEMP_EXPIRES)?;
        out.push(UserEntry {
            name,
            role,
            state,
            disabled: flags & FLAG_DISABLED != 0,
            temp_used: flags & FLAG_TEMP_USED != 0,
            last_login_at,
            temp_expires_at,
        });
    }
    bad(cursor.finish())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> UserEntry {
        UserEntry {
            name: Username::parse(name).unwrap(),
            role: Role::User,
            state: UserState::Active,
            disabled: true,
            temp_used: true,
            last_login_at: Some(1_800_000_000),
            temp_expires_at: None,
        }
    }

    #[test]
    fn the_listing_roundtrips_and_refuses_damage() {
        let entries = vec![
            entry("alice"),
            UserEntry {
                role: Role::Admin,
                state: UserState::PendingSetup,
                disabled: false,
                temp_used: false,
                last_login_at: None,
                temp_expires_at: Some(1_800_086_400),
                ..entry("b")
            },
        ];
        let body = encode_users(&entries).unwrap();
        assert_eq!(decode_users(&body).unwrap(), entries);
        assert_eq!(decode_users(&encode_users(&[]).unwrap()).unwrap(), vec![]);
        assert!(decode_users(&body[..body.len() - 1]).is_err());
        let mut long = body.clone();
        long.push(0);
        assert!(decode_users(&long).is_err(), "trailing bytes");
        // A count the body cannot hold.
        assert!(decode_users(&u32::MAX.to_be_bytes()).is_err());
        // An unknown flag, role or state.
        for at in [10, 11, 12] {
            let mut bad = body.clone();
            bad[at] = 0x80;
            assert!(decode_users(&bad).is_err(), "byte {at}");
        }
    }

    #[test]
    fn a_time_without_its_flag_must_be_zero() {
        let none = UserEntry {
            last_login_at: None,
            temp_expires_at: None,
            ..entry("alice")
        };
        let body = encode_users(std::slice::from_ref(&none)).unwrap();
        assert_eq!(decode_users(&body).unwrap(), [none]);
        // The two times are the last 16 bytes: the sign-in, then the expiry.
        for from_end in [9, 1] {
            let mut bad = body.clone();
            let at = bad.len() - from_end;
            bad[at] = 1;
            assert!(decode_users(&bad).is_err(), "{from_end} from the end");
        }
    }

    #[test]
    fn the_password_reply_roundtrips_and_hides_the_password() {
        let reply = TempPasswordReply {
            password: Zeroizing::new("ABCD-EFGH-JKMN-PQRS-TVWX-YZ01".to_owned()),
            expires_at: 1_800_086_400,
        };
        let body = reply.encode().unwrap();
        assert_eq!(TempPasswordReply::decode(&body).unwrap(), reply);
        assert!(TempPasswordReply::decode(&body[..body.len() - 1]).is_err());
        assert!(TempPasswordReply::decode(&[0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let shown = format!("{reply:?}");
        assert!(!shown.contains("ABCD"), "{shown}");
    }
}
