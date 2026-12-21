//! The control socket framing (version 11).
//!
//! Request: `"SRFC"`, version, opcode, payload length (u32 big-endian), payload.
//! The payload limit is per opcode and checked before anything is allocated.
//!
//! - Opcodes 1 to 7: a payload that carries secrets is a list of fields, each a
//!   u16 big-endian length followed by that many bytes.
//! - Opcodes 8 to 10 (variables): a selector, a name, and for `set` a flags
//!   byte and the value as the rest of the payload (a u16 length cannot carry
//!   a 64 KiB value, and an empty value is legal).
//!
//! Selector: kind (u8), repository, environment; the two names are each a u8
//! length followed by that many bytes. Kind 0 is all (`VAR_LIST` only), 1
//! global, 2 repository, 3 environment.
//!
//! Response: `"SRFC"`, version, status, state, recovery, recovery id (4 bytes),
//! message length (u32 big-endian), body length (u32 big-endian), message, body.
//! The body is empty except for a successful `VAR_LIST`. It is never logged.
//!
//! - Opcodes 11 to 23 (identities, rules, tokens, protected environments and the
//!   access data) use the same `lp8` names as the variable requests; see [`Request`]
//!   for each payload. The rule encoding is kind (u8), flags (u8: 1 any repository,
//!   2 any environment, 4 allow protected), then `lp8(repository)` and `lp8(environment)`.
//! - Opcodes 24 and 25 (`CA_INIT`, `CA_SHOW`) carry no payload. Their answer is
//!   the CA's pin and expiry in the body (see [`crate::control::records::CaInfo`]).
//!
//! - Opcodes 33 and 34 (ADR 0022): `REKEY_PLAN` (no payload; the answer's body is a
//!   [`crate::control::records::RekeyPlanRecord`]) and `REKEY` (three fields: the current
//!   passphrase, the new passphrase, the new recovery key; the answer's body is a
//!   [`crate::control::records::RekeyOutcomeRecord`]). Opcode 32 is reserved.
//! - Opcode 35 (ADR 0022): `BACKUP`, a flags byte (1: a staging file in the data directory,
//!   for the client to stream and delete) and, without that flag, the absolute path of a
//!   directory as the rest of the payload; the answer's body is a
//!   [`crate::control::records::BackupSummaryRecord`].
//! - Opcodes 26 to 31 (operator accounts, ADR 0020): `USER_ADD` (`lp8(name)`, role,
//!   expiry in seconds as u32), `USER_LIST` (no payload), `USER_RESET` (`lp8(name)`, expiry
//!   as u32), `USER_SET_ROLE` (`lp8(name)`, role), `USER_DISABLE` (`lp8(name)`, flag: 1
//!   disable, 0 enable) and `USER_REMOVE` (`lp8(name)`). The role is a u8: 0 user,
//!   2 admin; 1 was the editor and is refused as malformed, never reused (ADR 0025). The answers of `USER_ADD` and `USER_RESET` carry the temporary
//!   password in the body, and `USER_LIST` the accounts; see [`crate::control::users`].
//!
//! - Opcodes 36 to 39 (ADR 0023): `CA_PLAN` (one byte, the action: 1 rotate, 2 activate, 3
//!   replace; the answer's body is a [`crate::control::cas::CaPlanRecord`]), `CA_REPLACE`,
//!   `CA_ROTATE` and `CA_ACTIVATE`. The last three carry the same payload: a count `n` as
//!   u8, 1 to 16, then `n` CA numbers as u32 big-endian, the ones the plan showed (the daemon
//!   computes the pins itself and refuses a mismatch). The answers' bodies are a
//!   [`crate::control::cas::CaReplaceRecord`], a [`crate::control::cas::CaRotateRecord`] and
//!   a [`crate::control::cas::CaActivateRecord`].
//!
//! - Version 8 (ADR 0024, the variable lifecycle). `VAR_SET` (9) carries a lifecycle block
//!   between its flags byte and the value, and the `VAR_LIST` (8) body lists each variable's
//!   lifecycle with the daemon's time. Two new opcodes, after the ones reserved for the CA
//!   rollover (38 and 39): `VAR_EXPIRE` (40: selector, name, a lifecycle block) and
//!   `VAR_ENABLE` (41: selector, name, a flag: 1 enable, 0 disable). The lifecycle block is
//!   11 bytes: the switch (u8: 0 keep, 1 enable, 2 disable), the expiry (u8: 0 keep, 1 never,
//!   2 days from saving, 3 a time) with its argument (`i64`: the preset days, or Unix seconds,
//!   and zero for the others), and the reminders (u8: 255 keep, else a mask of 1, 3, 7, 14 and
//!   30 days as bits 0 to 4). `VAR_EXPIRE` carries no switch change and must change the expiry.
//!
//! - Webhook requests (ADR 0024), opcodes 42 to 47: `WEBHOOK_SHOW` (42), `WEBHOOK_SET` (43: a
//!   flags byte, bit 0 allow internal targets, then the URL as the rest of the payload, 1 to
//!   2048 bytes), `WEBHOOK_ENABLE` (44: a flag, 1 enable, 0 disable), `WEBHOOK_ROTATE` (45),
//!   `WEBHOOK_TEST` (46) and `WEBHOOK_CLEAR` (47); all but 43 and 44 carry no payload. The
//!   URL can hold a token and is held in zeroizing memory. The answers of `SHOW` and the
//!   secret-bearing `SET` and `ROTATE` are described in [`crate::control::webhook`].
//!
//! - Version 9 (ADR 0026, multiline and file variables). `VAR_SET` (9) carries a format block
//!   between its lifecycle block and the value: the format (u8: 1 text, 2 multiline, 3 file;
//!   any other code is malformed) and the file name as `lp8` (length 0: none; at most 255
//!   bytes on the wire, 128 once validated). A File's value travels as its base64 text, which
//!   is at most [`MAX_VALUE_LEN`] bytes, like any other value. The body of a successful
//!   `VAR_SET` is a [`SetSummary`]: the format written, what normalization changed and the
//!   warnings (never content, never a size). Each `VAR_LIST` entry adds the format (u8), the
//!   file name as `lp8` and the size of a File as a `u64`: the size is zero, and the name
//!   empty, for the other formats, and no size or line count of a Text or Multiline value is
//!   ever sent.
//!
//! - Version 10 (ADR 0028, the note of a variable). Opcodes 48 to 63 are reserved for it; 48 to 50
//!   are used: `VAR_NOTE_SHOW` (48) and `VAR_NOTE_CLEAR` (50) carry a selector and a name, like
//!   `VAR_DELETE`; `VAR_NOTE_SET` (49) adds the note as the rest of the payload, 0 to
//!   [`MAX_NOTE_WIRE`] bytes, as typed and not yet checked: the daemon applies
//!   [`seraf_core::Note::new`] itself. The payload limit of 4 KiB is unchanged. The body of a
//!   `VAR_NOTE_SHOW` answer is one byte (0 no note, 1 a note, 2 a damaged note) and, for 1, the
//!   stored text. A message never holds a note, and neither does a log.
//!
//! - Version 11 (ADR 0027, removing job-token rows). Opcodes 64 and 65: `ACCESS_REMOVE_PLAN` and
//!   `ACCESS_REMOVE`. Both start with the kind (u8: 1 named rows, 2 every row in doubt) and a count
//!   (u16): the number of ids that follow, each an `lp8` safe id as `serafd access verify` prints
//!   it (27 to 34 bytes), 1 to [`MAX_REMOVE_IDS`](crate::control::rows_removal::MAX_REMOVE_IDS)
//!   for kind 1 and 0 for kind 2. `ACCESS_REMOVE` ends with the 32-byte SHA-256 digest of the
//!   plan that was shown. The payload limits are per opcode and checked before anything is
//!   allocated. The answer of `ACCESS_REMOVE_PLAN` is a
//!   [`RemovalPlanRecord`](crate::control::rows_removal::RemovalPlanRecord); the answer of
//!   `ACCESS_REMOVE` has no body.
//!
//! Version 10 and older are no longer accepted: client and daemon are always the same binary.
//! The answers of opcodes 12, 16, 18, 20 and the status request carry structured
//! bodies, defined in [`crate::control::records`]. A body is held in zeroizing memory,
//! because the answer to `TOKEN_CREATE` carries the token.

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use seraf_auth::{Role, Username};
use seraf_core::{
    EnvironmentName, FileName, IdentityKind, IdentityName, MAX_ENVIRONMENT_LEN, MAX_NAME_LEN,
    MAX_SLUG_LEN, MAX_VALUE_LEN, Normalized, RepositorySlug, ValueFormat, VariableName, Warning,
};
use seraf_store::{
    ExpirySpec, LifecycleChange, OidcRemoval, Pattern, Rule, SealState, SecuredChoice,
};
use zeroize::Zeroizing;

const MAGIC: [u8; 4] = *b"SRFC";
const VERSION: u8 = 11;
/// Longest payload on the wire (the store enforces its own, lower limits).
pub const MAX_PAYLOAD: usize = 4096;
/// Longest single field of a payload.
pub const MAX_FIELD: usize = 1024;
/// Longest response message; longer ones are truncated when written.
pub const MAX_MESSAGE: usize = 1024;

const OP_STATUS: u8 = 1;
const OP_INIT: u8 = 2;
const OP_UNSEAL: u8 = 3;
const OP_SEAL: u8 = 4;
const OP_RECOVER: u8 = 5;
const OP_CHANGE_PASSPHRASE: u8 = 6;
const OP_ROTATE_RECOVERY: u8 = 7;
const OP_VAR_LIST: u8 = 8;
const OP_VAR_SET: u8 = 9;
const OP_VAR_DELETE: u8 = 10;
const OP_IDENTITY_ADD: u8 = 11;
const OP_IDENTITY_LIST: u8 = 12;
const OP_IDENTITY_REVOKE: u8 = 13;
const OP_IDENTITY_DELETE: u8 = 14;
const OP_RULE_ADD: u8 = 15;
const OP_RULE_LIST: u8 = 16;
const OP_RULE_DELETE: u8 = 17;
const OP_TOKEN_CREATE: u8 = 18;
const OP_ENV_PROTECT: u8 = 19;
const OP_ENV_LIST: u8 = 20;
const OP_ACCESS_VERIFY: u8 = 21;
const OP_ACCESS_ACCEPT: u8 = 22;
const OP_ACCESS_RESET: u8 = 23;
const OP_CA_INIT: u8 = 24;
const OP_CA_SHOW: u8 = 25;
const OP_USER_ADD: u8 = 26;
const OP_USER_LIST: u8 = 27;
const OP_USER_RESET: u8 = 28;
const OP_USER_SET_ROLE: u8 = 29;
const OP_USER_DISABLE: u8 = 30;
const OP_USER_REMOVE: u8 = 31;
// 32 is reserved for `sessions revoke`.
const OP_REKEY_PLAN: u8 = 33;
const OP_REKEY: u8 = 34;
const OP_BACKUP: u8 = 35;
const OP_CA_PLAN: u8 = 36;
const OP_CA_REPLACE: u8 = 37;
const OP_CA_ROTATE: u8 = 38;
const OP_CA_ACTIVATE: u8 = 39;
const OP_VAR_EXPIRE: u8 = 40;
const OP_VAR_ENABLE: u8 = 41;
const OP_WEBHOOK_SHOW: u8 = 42;
const OP_WEBHOOK_SET: u8 = 43;
const OP_WEBHOOK_ENABLE: u8 = 44;
const OP_WEBHOOK_ROTATE: u8 = 45;
const OP_WEBHOOK_TEST: u8 = 46;
const OP_WEBHOOK_CLEAR: u8 = 47;
// 48 to 63 belong to the note of a variable (ADR 0028); 64 and 65 to the removal of job-token
// rows (ADR 0027); 66 and up to other work.
const OP_VAR_NOTE_SHOW: u8 = 48;
const OP_VAR_NOTE_SET: u8 = 49;
const OP_VAR_NOTE_CLEAR: u8 = 50;
/// The longest note a request carries, as typed: room for 500 four-byte characters, a byte
/// order mark, carriage returns and blank space at the ends. The rules, not this, limit a note.
pub const MAX_NOTE_WIRE: usize = 3072;
pub(super) const OP_ACCESS_REMOVE_PLAN: u8 = 64;
pub(super) const OP_ACCESS_REMOVE: u8 = 65;
/// A page of the names the last `access reset` listed.
const OP_ACCESS_RESET_NAMES: u8 = 66;
/// The longest webhook URL (the same limit as the store's).
pub const MAX_WEBHOOK_URL: usize = 2048;

const REQUEST_HEADER: usize = 10;
const RESPONSE_HEADER: usize = 20;
/// Longest response body (the variable listing); never truncated.
pub const MAX_BODY: usize = 1 << 20;

// Names are length-prefixed with one byte.
const _: () = assert!(MAX_NAME_LEN <= 255 && MAX_SLUG_LEN <= 255 && MAX_ENVIRONMENT_LEN <= 255);

/// A selector: kind, then the repository and environment names.
const MIN_SELECTOR: usize = 3;
const MAX_SELECTOR: usize = 1 + (1 + MAX_SLUG_LEN) + (1 + MAX_ENVIRONMENT_LEN);
/// A variable name, length-prefixed.
const MIN_NAME_FIELD: usize = 2;
const MAX_NAME_FIELD: usize = 1 + MAX_NAME_LEN;
/// Per-opcode payload limits of the variable requests.
const MAX_LIST_PAYLOAD: usize = MAX_SELECTOR;
/// The lifecycle block: switch, expiry kind, expiry argument (`i64`), reminders.
const LIFECYCLE_BLOCK: usize = 1 + 1 + 8 + 1;
/// The format block of a set: the format and the file name's length byte, then the name.
const MIN_FORMAT_BLOCK: usize = 1 + 1;
/// The longest file name a request may carry: its length is one byte. A name over 128 bytes is
/// refused by the daemon with the file-name text, not by the framing.
pub const MAX_FILE_NAME_WIRE: usize = 255;
const MAX_FORMAT_BLOCK: usize = 1 + 1 + MAX_FILE_NAME_WIRE;
const MIN_SET_PAYLOAD: usize =
    MIN_SELECTOR + MIN_NAME_FIELD + 1 + LIFECYCLE_BLOCK + MIN_FORMAT_BLOCK;
const MAX_SET_PAYLOAD: usize =
    MAX_SELECTOR + MAX_NAME_FIELD + 1 + LIFECYCLE_BLOCK + MAX_FORMAT_BLOCK + MAX_VALUE_LEN;
const MIN_DELETE_PAYLOAD: usize = MIN_SELECTOR + MIN_NAME_FIELD;
const MAX_DELETE_PAYLOAD: usize = MAX_SELECTOR + MAX_NAME_FIELD;
const MAX_NOTE_PAYLOAD: usize = MAX_DELETE_PAYLOAD + MAX_NOTE_WIRE;
const _: () = assert!(MAX_NOTE_PAYLOAD <= MAX_PAYLOAD);
const MIN_EXPIRE_PAYLOAD: usize = MIN_DELETE_PAYLOAD + LIFECYCLE_BLOCK;
const MAX_EXPIRE_PAYLOAD: usize = MAX_DELETE_PAYLOAD + LIFECYCLE_BLOCK;
const MIN_ENABLE_PAYLOAD: usize = MIN_DELETE_PAYLOAD + 1;
const MAX_ENABLE_PAYLOAD: usize = MAX_DELETE_PAYLOAD + 1;
/// The "keep the reminders" byte of a lifecycle block.
const REMIND_KEEP: u8 = 255;

// An identity name is length-prefixed with one byte.
const _: () = assert!(IdentityName::MAX_LEN <= 255);
/// A name field of an access request: an identity name, or a repository or environment.
const MIN_IDENTITY_FIELD: usize = 2;
const MAX_IDENTITY_FIELD: usize = 1 + IdentityName::MAX_LEN;
/// A rule: kind, flags, then the repository and the environment, each with a length byte.
const MIN_RULE: usize = 4;
const MAX_RULE: usize = 2 + (1 + MAX_SLUG_LEN) + (1 + MAX_ENVIRONMENT_LEN);
/// The longest fingerprint field. The store accepts exactly 32 hex characters, so this
/// leaves room for stray white space and no more.
pub const MAX_FINGERPRINT: usize = 64;

/// The rule flags: any repository, any environment, allow protected.
const RULE_ANY_REPOSITORY: u8 = 1;
const RULE_ANY_ENVIRONMENT: u8 = 2;
const RULE_ALLOW_PROTECTED: u8 = 4;
const RULE_FLAGS_MASK: u8 = 7;

/// Per-opcode payload limits of the access requests (opcodes 11 to 23).
const MIN_IDENTITY_ADD: usize = MIN_IDENTITY_FIELD + 1;
const MAX_IDENTITY_ADD: usize = MAX_IDENTITY_FIELD + 1;
const MIN_RULE_PAYLOAD: usize = MIN_IDENTITY_FIELD + MIN_RULE;
const MAX_RULE_PAYLOAD: usize = MAX_IDENTITY_FIELD + MAX_RULE;
/// An optional identity: an empty `lp8` means all.
const MIN_RULE_LIST: usize = 1;
const MAX_RULE_LIST: usize = MAX_IDENTITY_FIELD;
const MIN_TOKEN_CREATE: usize = MIN_IDENTITY_FIELD + 4;
const MAX_TOKEN_CREATE: usize = MAX_IDENTITY_FIELD + 4;
const MIN_ENV_PROTECT: usize = 1 + MIN_NAME_FIELD + MIN_NAME_FIELD;
const MAX_ENV_PROTECT: usize = 1 + (1 + MAX_SLUG_LEN) + (1 + MAX_ENVIRONMENT_LEN);
const MIN_ACCESS_ACCEPT: usize = 8 + 2;
const MAX_ACCESS_ACCEPT: usize = 8 + 1 + MAX_FINGERPRINT;
/// `access verify` takes no payload, or the start of a page.
const MIN_ACCESS_VERIFY: usize = 0;
const MAX_ACCESS_VERIFY: usize = 4;
const MIN_ACCESS_RESET_NAMES: usize = 4;
const MAX_ACCESS_RESET_NAMES: usize = 4;
const MIN_ACCESS_RESET: usize = 8;
const MAX_ACCESS_RESET: usize = 8;

// A username is length-prefixed with one byte.
const _: () = assert!(Username::MAX_LEN <= 255);
/// A username field: the length byte and 1 to `MAX_LEN` characters.
const MIN_USER_FIELD: usize = 2;
const MAX_USER_FIELD: usize = 1 + Username::MAX_LEN;
/// Per-opcode payload limits of the user requests (opcodes 26 to 31).
const MIN_USER_ADD: usize = MIN_USER_FIELD + 1 + 4;
const MAX_USER_ADD: usize = MAX_USER_FIELD + 1 + 4;
const MIN_USER_RESET: usize = MIN_USER_FIELD + 4;
const MAX_USER_RESET: usize = MAX_USER_FIELD + 4;
const MIN_USER_SET_ROLE: usize = MIN_USER_FIELD + 1;
const MAX_USER_SET_ROLE: usize = MAX_USER_FIELD + 1;
const MIN_USER_DISABLE: usize = MIN_USER_FIELD + 1;
const MAX_USER_DISABLE: usize = MAX_USER_FIELD + 1;

const FLAG_SECURED: u8 = 1;
const FLAG_PLAIN: u8 = 2;
const FLAG_CHOICE_MASK: u8 = 3;
const FLAG_CREATE: u8 = 4;

/// A secret field: zeroized on drop.
pub type Secret = Zeroizing<Vec<u8>>;

/// Which variables a request is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// Everything (`VAR_LIST` only).
    All,
    /// The global variables.
    Global,
    /// A repository's own variables; for a listing, also those of all its environments.
    Repository(RepositorySlug),
    /// One environment of a repository.
    Environment(RepositorySlug, EnvironmentName),
}

impl Selector {
    const fn kind(&self) -> u8 {
        match self {
            Self::All => 0,
            Self::Global => 1,
            Self::Repository(_) => 2,
            Self::Environment(..) => 3,
        }
    }

    fn repository(&self) -> &[u8] {
        match self {
            Self::All | Self::Global => b"",
            Self::Repository(r) | Self::Environment(r, _) => r.as_str().as_bytes(),
        }
    }

    fn environment(&self) -> &[u8] {
        match self {
            Self::Environment(_, e) => e.as_str().as_bytes(),
            _ => b"",
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        // Names are at most 128 and 64 bytes, so the casts cannot truncate.
        out.push(self.kind());
        for name in [self.repository(), self.environment()] {
            out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(name);
        }
    }
}

/// What a webhook request asks for (ADR 0024).
#[derive(Clone, PartialEq, Eq)]
pub enum WebhookRequest {
    /// Show the settings and the last delivery (never the secret or the URL's path).
    Show,
    /// Set the URL; the first call also creates the secret, which the answer carries once.
    Set {
        /// The URL. It can hold a token: zeroized on drop, hidden from `Debug`.
        url: Zeroizing<String>,
        /// Allow private addresses as targets (the socket is the container's).
        allow_internal: bool,
    },
    /// Switch deliveries on (`true`) or off (`false`).
    Enable(bool),
    /// Replace the secret; the answer carries the new one once.
    Rotate,
    /// Send a test message now.
    Test,
    /// Remove the webhook.
    Clear,
}

/// A request. Secret fields are zeroized on drop and hidden from `Debug`.
pub enum Request {
    /// A webhook request (opcodes 42 to 47).
    Webhook(WebhookRequest),
    /// Ask for the seal state (and the recovery state).
    Status,
    /// Create the keystore with this passphrase and recovery key (written form).
    Init {
        /// The new unseal passphrase.
        passphrase: Secret,
        /// The recovery key, as written.
        recovery_key: Secret,
    },
    /// Unseal with this passphrase.
    Unseal(Secret),
    /// Seal the store.
    Seal,
    /// Use the recovery key to set a new passphrase (and unseal a sealed store).
    Recover {
        /// The recovery key, as written.
        recovery_key: Secret,
        /// The new unseal passphrase.
        new_passphrase: Secret,
    },
    /// Replace the passphrase, proving the current one.
    ChangePassphrase {
        /// The current passphrase.
        current: Secret,
        /// The new passphrase.
        new: Secret,
    },
    /// Replace (or create) the recovery key, proving the passphrase.
    RotateRecovery {
        /// The current passphrase.
        passphrase: Secret,
        /// The new recovery key, as written.
        new_recovery_key: Secret,
    },
    /// What a rekey would do and what stops it; carries no secret. The answer's body is a
    /// [`RekeyPlanRecord`](crate::control::records::RekeyPlanRecord).
    RekeyPlan,
    /// Replace the master key (ADR 0022), proving the current passphrase. The new recovery
    /// key was generated by the client and was confirmed by the operator before this is sent.
    Rekey {
        /// The current passphrase.
        passphrase: Secret,
        /// The new passphrase (the current one to keep it).
        new_passphrase: Secret,
        /// The new recovery key, as written.
        new_recovery_key: Secret,
    },
    /// Make a consistent copy of the database (ADR 0022). With `staging` the daemon writes a
    /// staging file in its data directory (`dir` is then `None`) and the answer names it, for
    /// the client to stream and delete. Otherwise `dir` is the absolute path of a directory,
    /// and the daemon writes the final file there. The answer's body is a
    /// [`BackupSummaryRecord`](crate::control::records::BackupSummaryRecord).
    Backup {
        /// The directory for the final file; `None` with `staging`.
        dir: Option<PathBuf>,
        /// Write a staging file for the client to stream.
        staging: bool,
    },
    /// What a CA change would do, without any secret (ADR 0023). The answer's body is a
    /// [`CaPlanRecord`](crate::control::cas::CaPlanRecord).
    CaPlan(CaAction),
    /// Replace every CA after a leak (ADR 0023, section 2). `planned_ids` are the CA numbers
    /// the plan showed; the daemon refuses if the stored ones differ. The answer's body is a
    /// [`CaReplaceRecord`](crate::control::cas::CaReplaceRecord).
    CaReplace {
        /// The CA numbers the plan showed.
        planned_ids: Vec<u32>,
    },
    /// Create the next CA (ADR 0023, section 1). `planned_ids` are the CA numbers the plan
    /// showed. The answer's body is a
    /// [`CaRotateRecord`](crate::control::cas::CaRotateRecord).
    CaRotate {
        /// The CA numbers the plan showed.
        planned_ids: Vec<u32>,
    },
    /// Promote the next CA (ADR 0023, section 1). `planned_ids` are the CA numbers the plan
    /// showed. The answer's body is a
    /// [`CaActivateRecord`](crate::control::cas::CaActivateRecord).
    CaActivate {
        /// The CA numbers the plan showed.
        planned_ids: Vec<u32>,
    },
    /// List variables (names and metadata, never values).
    VarList(Selector),
    /// Write a new version of a variable.
    VarSet {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
        /// What to do with the `secured` flag.
        secured: SecuredChoice,
        /// Create a missing repository or environment first.
        create: bool,
        /// What to change about the switch, the expiry and the reminders (ADR 0024).
        lifecycle: LifecycleChange,
        /// The format the value is entered in (ADR 0026). The daemon enforces its rules.
        format: ValueFormat,
        /// The file name of a File, as given: the daemon validates it. Only with the File format.
        file_name: Option<String>,
        /// The value, UTF-8 not yet checked; for a File, its base64 text.
        value: Secret,
    },
    /// Change a variable's expiry and reminders without a new value (ADR 0024). The change
    /// asks for a new expiry and leaves the switch alone.
    VarExpire {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
        /// The new expiry and, if given, the reminders.
        change: LifecycleChange,
    },
    /// Switch a variable on or off (ADR 0024).
    VarEnable {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
        /// `true` to enable, `false` to disable.
        enable: bool,
    },
    /// Delete a variable and all its versions.
    VarDelete {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
    },
    /// Show, set or clear the note of a variable (ADR 0028).
    VarNote {
        /// Where it lives (global, repository or environment).
        target: Selector,
        /// Its name.
        name: VariableName,
        /// What to do.
        action: NoteAction,
    },
    /// Create the CA of a store from before M2; does nothing if there is one.
    CaInit,
    /// Show the CA's pin and expiry.
    CaShow,
    /// Create an identity (payload: `lp8(name)`, kind).
    IdentityAdd {
        /// Its name.
        name: IdentityName,
        /// Runner or personal.
        kind: IdentityKind,
    },
    /// List the identities.
    IdentityList,
    /// Revoke an identity (payload: `lp8(name)`).
    IdentityRevoke(IdentityName),
    /// Delete an identity with its rules, certificates and token (payload: `lp8(name)`).
    IdentityDelete(IdentityName),
    /// Add a rule (payload: `lp8(identity)`, rule).
    RuleAdd {
        /// The identity the rule is for.
        identity: IdentityName,
        /// The rule.
        rule: Rule,
    },
    /// Remove a rule; its `allow_protected` flag is not part of its identity.
    RuleDelete {
        /// The identity the rule belongs to.
        identity: IdentityName,
        /// The rule.
        rule: Rule,
    },
    /// List the rules of one identity, or of all (payload: `lp8(identity)`, empty for all).
    RuleList(Option<IdentityName>),
    /// Create an enrollment token (payload: `lp8(identity)`, TTL in seconds as u32).
    TokenCreate {
        /// The identity the token enrolls.
        identity: IdentityName,
        /// How long it is valid, in seconds.
        ttl_secs: u32,
    },
    /// Protect or unprotect an environment (payload: on/off, `lp8(repository)`, `lp8(environment)`).
    EnvProtect {
        /// `true` to protect, `false` to unprotect.
        protect: bool,
        /// The repository.
        repository: RepositorySlug,
        /// The environment.
        environment: EnvironmentName,
    },
    /// List the protected environments.
    EnvList,
    /// Check the access data now and report. With a start position (payload: `u32`), the page of
    /// the lists that begins there, which is how a long list is read in parts; without one, the
    /// first rows of every list.
    AccessVerify {
        /// The first entry of the page, or `None` for the plain report.
        start: Option<u32>,
    },
    /// A page of the names the last `access reset` listed, from the line `start` (payload:
    /// `u32`).
    AccessResetNames {
        /// The first line of the page.
        start: u32,
    },
    /// Accept reviewed access data (payload: generation as u64, `lp8(fingerprint)`).
    AccessAccept {
        /// The generation that was reviewed.
        generation: u64,
        /// The fingerprint `access verify` printed.
        fingerprint: String,
    },
    /// Create an operator account with a temporary password (payload: `lp8(name)`, role,
    /// validity in seconds as u32).
    UserAdd {
        /// The account's name.
        name: Username,
        /// Its role.
        role: Role,
        /// How long the temporary password works, in seconds.
        expires_secs: u32,
    },
    /// List the operator accounts.
    UserList,
    /// Issue a new temporary password and delete the password, TOTP key and recovery codes
    /// (payload: `lp8(name)`, validity in seconds as u32).
    UserReset {
        /// The account's name.
        name: Username,
        /// How long the temporary password works, in seconds.
        expires_secs: u32,
    },
    /// Change an account's role (payload: `lp8(name)`, role).
    UserSetRole {
        /// The account's name.
        name: Username,
        /// The new role.
        role: Role,
    },
    /// Disable or enable an account (payload: `lp8(name)`, flag: 1 disable, 0 enable).
    UserDisable {
        /// The account's name.
        name: Username,
        /// `true` to disable, `false` to enable.
        disabled: bool,
    },
    /// Remove an account (payload: `lp8(name)`).
    UserRemove(Username),
    /// Delete all identities, rules, protections, certificates and tokens (payload: the
    /// generation the operator saw, as u64; a stale one is refused).
    AccessReset {
        /// The generation the reset was confirmed for.
        generation: u64,
    },
    /// What removing job-token rows would do (ADR 0027); writes nothing. The answer's body is a
    /// [`RemovalPlanRecord`](crate::control::rows_removal::RemovalPlanRecord).
    AccessRemovePlan(OidcRemoval),
    /// Remove job-token rows after a failed check (ADR 0027). `digest` is the digest of the plan
    /// the operator was shown; the daemon works the plan out again and refuses a different one.
    AccessRemove {
        /// What to remove.
        what: OidcRemoval,
        /// The digest of the plan that was shown.
        digest: [u8; 32],
    },
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Status => "Request::Status",
            // The URL can hold a token: nothing of it is shown.
            Self::Webhook(_) => "Request::Webhook([REDACTED])",
            Self::Init { .. } => "Request::Init([REDACTED])",
            Self::Unseal(_) => "Request::Unseal([REDACTED])",
            Self::Seal => "Request::Seal",
            Self::Recover { .. } => "Request::Recover([REDACTED])",
            Self::ChangePassphrase { .. } => "Request::ChangePassphrase([REDACTED])",
            Self::RotateRecovery { .. } => "Request::RotateRecovery([REDACTED])",
            Self::RekeyPlan => "Request::RekeyPlan",
            Self::Rekey { .. } => "Request::Rekey([REDACTED])",
            Self::Backup { .. } => "Request::Backup",
            Self::CaPlan(_) => "Request::CaPlan",
            Self::CaReplace { .. } => "Request::CaReplace",
            Self::CaRotate { .. } => "Request::CaRotate",
            Self::CaActivate { .. } => "Request::CaActivate",
            Self::VarList(_) => "Request::VarList",
            Self::VarSet { .. } => "Request::VarSet([REDACTED])",
            Self::VarExpire { .. } => "Request::VarExpire",
            Self::VarEnable { .. } => "Request::VarEnable",
            Self::VarDelete { .. } => "Request::VarDelete",
            // A note is not a secret, but it is kept out of every log all the same.
            Self::VarNote { .. } => "Request::VarNote([REDACTED])",
            Self::CaInit => "Request::CaInit",
            Self::CaShow => "Request::CaShow",
            Self::IdentityAdd { .. } => "Request::IdentityAdd",
            Self::IdentityList => "Request::IdentityList",
            Self::IdentityRevoke(_) => "Request::IdentityRevoke",
            Self::IdentityDelete(_) => "Request::IdentityDelete",
            Self::RuleAdd { .. } => "Request::RuleAdd",
            Self::RuleDelete { .. } => "Request::RuleDelete",
            Self::RuleList(_) => "Request::RuleList",
            // Only the identity's name, never the token: a request carries no token.
            Self::TokenCreate { .. } => "Request::TokenCreate",
            Self::EnvProtect { .. } => "Request::EnvProtect",
            Self::EnvList => "Request::EnvList",
            Self::AccessVerify { .. } => "Request::AccessVerify",
            Self::AccessAccept { .. } => "Request::AccessAccept",
            Self::AccessReset { .. } => "Request::AccessReset",
            Self::AccessResetNames { .. } => "Request::AccessResetNames",
            Self::AccessRemovePlan(_) => "Request::AccessRemovePlan",
            Self::AccessRemove { .. } => "Request::AccessRemove",
            // Names only: a temporary password is never part of a request.
            Self::UserAdd { .. } => "Request::UserAdd",
            Self::UserList => "Request::UserList",
            Self::UserReset { .. } => "Request::UserReset",
            Self::UserSetRole { .. } => "Request::UserSetRole",
            Self::UserDisable { .. } => "Request::UserDisable",
            Self::UserRemove(_) => "Request::UserRemove",
        })
    }
}

impl PartialEq for Request {
    #[allow(clippy::too_many_lines)] // one arm per request
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Status, Self::Status)
            | (Self::Seal, Self::Seal)
            | (Self::CaInit, Self::CaInit)
            | (Self::CaShow, Self::CaShow)
            | (Self::IdentityList, Self::IdentityList)
            | (Self::EnvList, Self::EnvList)
            | (Self::RekeyPlan, Self::RekeyPlan)
            | (Self::UserList, Self::UserList) => true,
            (Self::AccessVerify { start: a }, Self::AccessVerify { start: b }) => a == b,
            (
                Self::UserAdd {
                    name: n1,
                    role: r1,
                    expires_secs: e1,
                },
                Self::UserAdd {
                    name: n2,
                    role: r2,
                    expires_secs: e2,
                },
            ) => n1 == n2 && r1 == r2 && e1 == e2,
            (
                Self::UserReset {
                    name: n1,
                    expires_secs: e1,
                },
                Self::UserReset {
                    name: n2,
                    expires_secs: e2,
                },
            ) => n1 == n2 && e1 == e2,
            (
                Self::UserSetRole { name: n1, role: r1 },
                Self::UserSetRole { name: n2, role: r2 },
            ) => n1 == n2 && r1 == r2,
            (
                Self::UserDisable {
                    name: n1,
                    disabled: d1,
                },
                Self::UserDisable {
                    name: n2,
                    disabled: d2,
                },
            ) => n1 == n2 && d1 == d2,
            (Self::UserRemove(a), Self::UserRemove(b)) => a == b,
            (Self::AccessReset { generation: a }, Self::AccessReset { generation: b }) => a == b,
            (Self::AccessResetNames { start: a }, Self::AccessResetNames { start: b }) => a == b,
            (Self::AccessRemovePlan(a), Self::AccessRemovePlan(b)) => a == b,
            (
                Self::AccessRemove {
                    what: w1,
                    digest: d1,
                },
                Self::AccessRemove {
                    what: w2,
                    digest: d2,
                },
            ) => w1 == w2 && d1 == d2,
            (
                Self::IdentityAdd { name: n1, kind: k1 },
                Self::IdentityAdd { name: n2, kind: k2 },
            ) => n1 == n2 && k1 == k2,
            (Self::IdentityRevoke(a), Self::IdentityRevoke(b))
            | (Self::IdentityDelete(a), Self::IdentityDelete(b)) => a == b,
            (
                Self::RuleAdd {
                    identity: i1,
                    rule: r1,
                },
                Self::RuleAdd {
                    identity: i2,
                    rule: r2,
                },
            )
            | (
                Self::RuleDelete {
                    identity: i1,
                    rule: r1,
                },
                Self::RuleDelete {
                    identity: i2,
                    rule: r2,
                },
            ) => i1 == i2 && r1 == r2,
            (Self::RuleList(a), Self::RuleList(b)) => a == b,
            (
                Self::TokenCreate {
                    identity: i1,
                    ttl_secs: t1,
                },
                Self::TokenCreate {
                    identity: i2,
                    ttl_secs: t2,
                },
            ) => i1 == i2 && t1 == t2,
            (
                Self::EnvProtect {
                    protect: p1,
                    repository: r1,
                    environment: e1,
                },
                Self::EnvProtect {
                    protect: p2,
                    repository: r2,
                    environment: e2,
                },
            ) => p1 == p2 && r1 == r2 && e1 == e2,
            (
                Self::AccessAccept {
                    generation: g1,
                    fingerprint: f1,
                },
                Self::AccessAccept {
                    generation: g2,
                    fingerprint: f2,
                },
            ) => g1 == g2 && f1 == f2,
            (Self::Unseal(a), Self::Unseal(b)) => a == b,
            (
                Self::Init {
                    passphrase: a1,
                    recovery_key: a2,
                },
                Self::Init {
                    passphrase: b1,
                    recovery_key: b2,
                },
            )
            | (
                Self::Recover {
                    recovery_key: a1,
                    new_passphrase: a2,
                },
                Self::Recover {
                    recovery_key: b1,
                    new_passphrase: b2,
                },
            )
            | (
                Self::ChangePassphrase {
                    current: a1,
                    new: a2,
                },
                Self::ChangePassphrase {
                    current: b1,
                    new: b2,
                },
            )
            | (
                Self::RotateRecovery {
                    passphrase: a1,
                    new_recovery_key: a2,
                },
                Self::RotateRecovery {
                    passphrase: b1,
                    new_recovery_key: b2,
                },
            ) => a1 == b1 && a2 == b2,
            (
                Self::Rekey {
                    passphrase: a1,
                    new_passphrase: a2,
                    new_recovery_key: a3,
                },
                Self::Rekey {
                    passphrase: b1,
                    new_passphrase: b2,
                    new_recovery_key: b3,
                },
            ) => a1 == b1 && a2 == b2 && a3 == b3,
            (
                Self::Backup {
                    dir: d1,
                    staging: s1,
                },
                Self::Backup {
                    dir: d2,
                    staging: s2,
                },
            ) => d1 == d2 && s1 == s2,
            (Self::Webhook(a), Self::Webhook(b)) => a == b,
            (Self::CaPlan(a), Self::CaPlan(b)) => a == b,
            (Self::CaReplace { planned_ids: a }, Self::CaReplace { planned_ids: b })
            | (Self::CaRotate { planned_ids: a }, Self::CaRotate { planned_ids: b })
            | (Self::CaActivate { planned_ids: a }, Self::CaActivate { planned_ids: b }) => a == b,
            (Self::VarList(a), Self::VarList(b)) => a == b,
            (
                Self::VarSet {
                    target: t1,
                    name: n1,
                    secured: s1,
                    create: c1,
                    lifecycle: l1,
                    format: f1,
                    file_name: m1,
                    value: v1,
                },
                Self::VarSet {
                    target: t2,
                    name: n2,
                    secured: s2,
                    create: c2,
                    lifecycle: l2,
                    format: f2,
                    file_name: m2,
                    value: v2,
                },
            ) => {
                t1 == t2
                    && n1 == n2
                    && s1 == s2
                    && c1 == c2
                    && l1 == l2
                    && f1 == f2
                    && m1 == m2
                    && v1 == v2
            }
            (
                Self::VarExpire {
                    target: t1,
                    name: n1,
                    change: c1,
                },
                Self::VarExpire {
                    target: t2,
                    name: n2,
                    change: c2,
                },
            ) => t1 == t2 && n1 == n2 && c1 == c2,
            (
                Self::VarEnable {
                    target: t1,
                    name: n1,
                    enable: e1,
                },
                Self::VarEnable {
                    target: t2,
                    name: n2,
                    enable: e2,
                },
            ) => t1 == t2 && n1 == n2 && e1 == e2,
            (
                Self::VarDelete {
                    target: t1,
                    name: n1,
                },
                Self::VarDelete {
                    target: t2,
                    name: n2,
                },
            ) => t1 == t2 && n1 == n2,
            (
                Self::VarNote {
                    target: t1,
                    name: n1,
                    action: a1,
                },
                Self::VarNote {
                    target: t2,
                    name: n2,
                    action: a2,
                },
            ) => t1 == t2 && n1 == n2 && a1 == a2,
            _ => false,
        }
    }
}

/// What a [`Request::VarNote`] does.
#[derive(Clone, PartialEq, Eq)]
pub enum NoteAction {
    /// Read the note.
    Show,
    /// Replace the note with this text, as typed and not yet checked.
    Set(Secret),
    /// Remove the note.
    Clear,
}

/// Shows the kind, never the text.
impl fmt::Debug for NoteAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Show => "NoteAction::Show",
            Self::Set(_) => "NoteAction::Set([REDACTED])",
            Self::Clear => "NoteAction::Clear",
        })
    }
}

/// The kind of a `VAR_NOTE_SHOW` answer.
#[derive(Clone, PartialEq, Eq)]
pub enum NoteBody {
    /// The variable has no note.
    None,
    /// The stored text.
    Text(String),
    /// A note is stored, but it is damaged or was changed outside serafd.
    Damaged,
}

/// Shows the kind, never the text.
impl fmt::Debug for NoteBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "NoteBody::None",
            Self::Text(_) => "NoteBody::Text([REDACTED])",
            Self::Damaged => "NoteBody::Damaged",
        })
    }
}

impl NoteBody {
    /// The body of the answer.
    #[must_use]
    pub fn encode(&self) -> Secret {
        let mut out = Zeroizing::new(Vec::new());
        match self {
            Self::None => out.push(0),
            Self::Text(text) => {
                out.push(1);
                out.extend_from_slice(text.as_bytes());
            }
            Self::Damaged => out.push(2),
        }
        out
    }

    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything else than what [`NoteBody::encode`] writes.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        match body.split_first() {
            Some((0, [])) => Ok(Self::None),
            Some((1, text)) if text.len() <= MAX_NOTE_WIRE => Ok(Self::Text(
                std::str::from_utf8(text)
                    .map_err(|_| ProtocolError::BadBody)?
                    .to_owned(),
            )),
            Some((2, [])) => Ok(Self::Damaged),
            _ => Err(ProtocolError::BadBody),
        }
    }
}

/// The outcome of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Done.
    Ok,
    /// The frame was malformed.
    BadRequest,
    /// The peer is not the daemon's own user.
    Forbidden,
    /// The passphrase did not match.
    WrongPassphrase,
    /// The passphrase breaks the rules for passphrases.
    PassphraseRejected,
    /// The request does not fit the seal state.
    InvalidState,
    /// Anything else.
    Error,
    /// The recovery key did not match.
    WrongRecoveryKey,
    /// A repository, environment or variable does not exist.
    NotFound,
    /// The request conflicts with what is stored (a secured variable made plain).
    Conflict,
    /// The access data failed its integrity check; `access verify` shows what to do.
    AccessFailed,
}

impl Status {
    const fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::BadRequest => 1,
            Self::Forbidden => 2,
            Self::WrongPassphrase => 3,
            Self::PassphraseRejected => 4,
            Self::InvalidState => 5,
            Self::Error => 6,
            Self::WrongRecoveryKey => 7,
            Self::NotFound => 8,
            Self::Conflict => 9,
            Self::AccessFailed => 10,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::BadRequest,
            2 => Self::Forbidden,
            3 => Self::WrongPassphrase,
            4 => Self::PassphraseRejected,
            5 => Self::InvalidState,
            6 => Self::Error,
            7 => Self::WrongRecoveryKey,
            8 => Self::NotFound,
            9 => Self::Conflict,
            10 => Self::AccessFailed,
            _ => return None,
        })
    }
}

/// The seal state as reported on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireState {
    /// No keystore yet.
    Uninitialized,
    /// Keystore present, master key not in memory.
    Sealed,
    /// Master key in memory.
    Unsealed,
    /// Not reported (sent with refusals).
    Unknown,
}

impl WireState {
    const fn code(self) -> u8 {
        match self {
            Self::Uninitialized => 0,
            Self::Sealed => 1,
            Self::Unsealed => 2,
            Self::Unknown => 0xFF,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Uninitialized,
            1 => Self::Sealed,
            2 => Self::Unsealed,
            0xFF => Self::Unknown,
            _ => return None,
        })
    }

    /// The word printed by `serafd status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Sealed => "sealed",
            Self::Unsealed => "unsealed",
            Self::Unknown => "unknown",
        }
    }
}

impl From<SealState> for WireState {
    fn from(state: SealState) -> Self {
        match state {
            SealState::Uninitialized => Self::Uninitialized,
            SealState::Sealed => Self::Sealed,
            SealState::Unsealed => Self::Unsealed,
        }
    }
}

/// The recovery key's state as reported on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireRecovery {
    /// Not reported (refusals, or no keystore yet).
    NotReported,
    /// The store has no recovery key.
    Missing,
    /// The store has a recovery key with this id.
    Present([u8; 4]),
    /// The recovery record is damaged.
    Damaged,
}

impl WireRecovery {
    const fn code(self) -> u8 {
        match self {
            Self::NotReported => 0,
            Self::Missing => 1,
            Self::Present(_) => 2,
            Self::Damaged => 3,
        }
    }

    const fn id(self) -> [u8; 4] {
        match self {
            Self::Present(id) => id,
            _ => [0; 4],
        }
    }

    const fn from_wire(code: u8, id: [u8; 4]) -> Option<Self> {
        // The id is all zero unless a key is present.
        let zero = u32::from_be_bytes(id) == 0;
        Some(match code {
            0 if zero => Self::NotReported,
            1 if zero => Self::Missing,
            2 => Self::Present(id),
            3 if zero => Self::Damaged,
            _ => return None,
        })
    }
}

/// A response.
///
/// The body can carry an enrollment token, so it is zeroized on drop and `Debug`
/// shows only its length.
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    /// Outcome.
    pub status: Status,
    /// Seal state after the request.
    pub state: WireState,
    /// Recovery key state after the request.
    pub recovery: WireRecovery,
    /// Human-readable text (never secret).
    pub message: String,
    /// Binary payload of a listing or a record; empty otherwise. Never logged.
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("state", &self.state)
            .field("recovery", &self.recovery)
            .field("message", &self.message)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Response {
    /// A response with a message and no recovery state.
    pub fn new(status: Status, state: WireState, message: impl Into<String>) -> Self {
        Self {
            status,
            state,
            recovery: WireRecovery::NotReported,
            message: message.into(),
            body: Zeroizing::new(Vec::new()),
        }
    }

    /// The same response with a body.
    #[must_use]
    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = Zeroizing::new(body);
        self
    }

    /// The same response with a body that is already in zeroizing memory.
    #[must_use]
    pub fn with_secret_body(mut self, body: Zeroizing<Vec<u8>>) -> Self {
        self.body = body;
        self
    }

    /// The same response with a recovery state.
    #[must_use]
    pub fn with_recovery(mut self, recovery: WireRecovery) -> Self {
        self.recovery = recovery;
        self
    }
}

/// Why a frame was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// The first four bytes are not `SRFC`.
    #[error("bad magic: use the `serafd` command of the same version as the daemon")]
    BadMagic,
    /// A protocol version this build does not speak.
    #[error(
        "unsupported protocol version {0}: use the `serafd` command of the same version as the daemon"
    )]
    BadVersion(u8),
    /// An opcode that does not exist.
    #[error("unknown opcode {0}: use the `serafd` command of the same version as the daemon")]
    BadOpcode(u8),
    /// An unknown status or state code.
    #[error("unknown response code: use the `serafd` command of the same version as the daemon")]
    BadCode,
    /// A payload or message length that is not allowed.
    #[error("bad payload length {0}: use the `serafd` command of the same version as the daemon")]
    BadLength(usize),
    /// The payload's fields are malformed (wrong count, empty, too long or trailing bytes).
    #[error("malformed payload fields: use the `serafd` command of the same version as the daemon")]
    BadFields,
    /// The message is not UTF-8.
    #[error(
        "message is not valid UTF-8: use the `serafd` command of the same version as the daemon"
    )]
    BadMessage,
    /// A response body that does not parse.
    #[error("malformed response body: use the `serafd` command of the same version as the daemon")]
    BadBody,
    /// The peer closed the connection mid-frame.
    #[error("truncated frame: the connection broke; check with `serafd status`")]
    Truncated,
    /// A read or write failed.
    #[error("i/o error: {0}: the connection broke; check with `serafd status`")]
    Io(io::Error),
}

impl From<io::Error> for ProtocolError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(err)
        }
    }
}

impl ProtocolError {
    /// Whether the frame itself was bad (as opposed to the connection failing).
    #[must_use]
    pub const fn is_framing(&self) -> bool {
        !matches!(self, Self::Io(_) | Self::Truncated)
    }
}

/// Writes a request. Secret fields are written straight from their own buffers.
///
/// # Errors
///
/// Fails if a field is empty or over the limit, a variable request names no
/// valid target, or the write fails.
#[allow(clippy::too_many_lines)] // one arm for each request
pub fn write_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let (op, fields): (u8, Vec<&[u8]>) = match req {
        Request::Status => (OP_STATUS, vec![]),
        Request::Seal => (OP_SEAL, vec![]),
        Request::CaInit => (OP_CA_INIT, vec![]),
        Request::CaShow => (OP_CA_SHOW, vec![]),
        Request::Unseal(p) => (OP_UNSEAL, vec![p.as_slice()]),
        Request::Init {
            passphrase,
            recovery_key,
        } => (
            OP_INIT,
            vec![passphrase.as_slice(), recovery_key.as_slice()],
        ),
        Request::Recover {
            recovery_key,
            new_passphrase,
        } => (
            OP_RECOVER,
            vec![recovery_key.as_slice(), new_passphrase.as_slice()],
        ),
        Request::ChangePassphrase { current, new } => (
            OP_CHANGE_PASSPHRASE,
            vec![current.as_slice(), new.as_slice()],
        ),
        Request::RotateRecovery {
            passphrase,
            new_recovery_key,
        } => (
            OP_ROTATE_RECOVERY,
            vec![passphrase.as_slice(), new_recovery_key.as_slice()],
        ),
        Request::RekeyPlan => (OP_REKEY_PLAN, vec![]),
        Request::Rekey {
            passphrase,
            new_passphrase,
            new_recovery_key,
        } => (
            OP_REKEY,
            vec![
                passphrase.as_slice(),
                new_passphrase.as_slice(),
                new_recovery_key.as_slice(),
            ],
        ),
        Request::Backup { dir, staging } => {
            return write_backup_request(w, dir.as_deref(), *staging);
        }
        Request::CaPlan(_)
        | Request::CaReplace { .. }
        | Request::CaRotate { .. }
        | Request::CaActivate { .. } => return write_ca_request(w, req),
        Request::Webhook(webhook) => return write_webhook_request(w, webhook),
        Request::VarList(_)
        | Request::VarSet { .. }
        | Request::VarDelete { .. }
        | Request::VarNote { .. }
        | Request::VarExpire { .. }
        | Request::VarEnable { .. } => {
            return write_var_request(w, req);
        }
        Request::IdentityAdd { .. }
        | Request::IdentityList
        | Request::IdentityRevoke(_)
        | Request::IdentityDelete(_)
        | Request::RuleAdd { .. }
        | Request::RuleDelete { .. }
        | Request::RuleList(_)
        | Request::TokenCreate { .. }
        | Request::EnvProtect { .. }
        | Request::EnvList
        | Request::AccessVerify { .. }
        | Request::AccessAccept { .. }
        | Request::AccessReset { .. }
        | Request::AccessResetNames { .. } => return write_access_request(w, req),
        Request::UserAdd { .. }
        | Request::UserList
        | Request::UserReset { .. }
        | Request::UserSetRole { .. }
        | Request::UserDisable { .. }
        | Request::UserRemove(_) => return write_user_request(w, req),
        Request::AccessRemovePlan(_) | Request::AccessRemove { .. } => {
            return super::rows_removal::write_request(w, req);
        }
    };
    let mut total = 0_usize;
    let mut lengths = Vec::with_capacity(fields.len());
    for field in &fields {
        if !(1..=MAX_FIELD).contains(&field.len()) {
            return Err(ProtocolError::BadLength(field.len()));
        }
        let len = u16::try_from(field.len()).map_err(|_| ProtocolError::BadLength(field.len()))?;
        lengths.push(len);
        total += 2 + field.len();
    }
    write_header(w, op, total)?;
    for (field, field_len) in fields.iter().zip(lengths) {
        w.write_all(&field_len.to_be_bytes())?;
        w.write_all(field)?;
    }
    w.flush()?;
    Ok(())
}

/// The flag of a `BACKUP` request that asks for a staging file.
const BACKUP_STAGING: u8 = 1;
const MIN_BACKUP: usize = 1;
const MAX_BACKUP: usize = 1 + MAX_FIELD;

/// A backup directory as it travels: absolute, not empty, no NUL, at most [`MAX_FIELD`] bytes.
fn backup_dir_ok(dir: &Path) -> bool {
    let bytes = dir.as_os_str().as_bytes();
    dir.is_absolute() && bytes.len() <= MAX_FIELD && !bytes.contains(&0)
}

fn write_backup_request(
    w: &mut impl Write,
    dir: Option<&Path>,
    staging: bool,
) -> Result<(), ProtocolError> {
    let path: &[u8] = match (dir, staging) {
        (None, true) => b"",
        (Some(dir), false) if backup_dir_ok(dir) => dir.as_os_str().as_bytes(),
        (Some(dir), false) if dir.as_os_str().len() > MAX_FIELD => {
            return Err(ProtocolError::BadLength(dir.as_os_str().len()));
        }
        _ => return Err(ProtocolError::BadFields),
    };
    write_header(w, OP_BACKUP, 1 + path.len())?;
    w.write_all(&[if staging { BACKUP_STAGING } else { 0 }])?;
    w.write_all(path)?;
    w.flush()?;
    Ok(())
}

fn read_backup(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_BACKUP..=MAX_BACKUP)?;
    let (flags, path) = payload.split_first().ok_or(ProtocolError::BadFields)?;
    match (*flags, path) {
        (BACKUP_STAGING, []) => Ok(Request::Backup {
            dir: None,
            staging: true,
        }),
        (0, path) => {
            let dir = PathBuf::from(OsStr::from_bytes(path));
            if backup_dir_ok(&dir) {
                Ok(Request::Backup {
                    dir: Some(dir),
                    staging: false,
                })
            } else {
                Err(ProtocolError::BadFields)
            }
        }
        _ => Err(ProtocolError::BadFields),
    }
}

/// What a `CA_PLAN` asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaAction {
    /// `ca rotate`.
    Rotate,
    /// `ca activate`.
    Activate,
    /// `ca replace`.
    Replace,
}

impl CaAction {
    const fn code(self) -> u8 {
        match self {
            Self::Rotate => 1,
            Self::Activate => 2,
            Self::Replace => 3,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Rotate),
            2 => Some(Self::Activate),
            3 => Some(Self::Replace),
            _ => None,
        }
    }
}

/// The most CA numbers a `CA_REPLACE` carries. A healthy store has at most 3 CAs; a
/// damaged one may hold more, and replacing it is how it gets fixed.
pub const MAX_CA_IDS: usize = 16;
const MIN_CA_REPLACE: usize = 1 + 4;
const MAX_CA_REPLACE: usize = 1 + 4 * MAX_CA_IDS;

fn write_ca_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    match req {
        Request::CaPlan(action) => {
            write_header(w, OP_CA_PLAN, 1)?;
            w.write_all(&[action.code()])?;
        }
        Request::CaReplace { planned_ids }
        | Request::CaRotate { planned_ids }
        | Request::CaActivate { planned_ids } => {
            if !(1..=MAX_CA_IDS).contains(&planned_ids.len()) {
                return Err(ProtocolError::BadFields);
            }
            let count = u8::try_from(planned_ids.len()).map_err(|_| ProtocolError::BadFields)?;
            let op = match req {
                Request::CaRotate { .. } => OP_CA_ROTATE,
                Request::CaActivate { .. } => OP_CA_ACTIVATE,
                _ => OP_CA_REPLACE,
            };
            write_header(w, op, 1 + 4 * planned_ids.len())?;
            w.write_all(&[count])?;
            for id in planned_ids {
                w.write_all(&id.to_be_bytes())?;
            }
        }
        _ => return Err(ProtocolError::BadFields),
    }
    w.flush()?;
    Ok(())
}

fn read_ca(r: &mut impl Read, op: u8, len: usize) -> Result<Request, ProtocolError> {
    match op {
        OP_CA_PLAN => {
            let payload = read_payload(r, len, 1..=1)?;
            let action = payload
                .first()
                .and_then(|c| CaAction::from_code(*c))
                .ok_or(ProtocolError::BadFields)?;
            Ok(Request::CaPlan(action))
        }
        OP_CA_REPLACE | OP_CA_ROTATE | OP_CA_ACTIVATE => {
            let payload = read_payload(r, len, MIN_CA_REPLACE..=MAX_CA_REPLACE)?;
            let (count, ids) = payload.split_first().ok_or(ProtocolError::BadFields)?;
            let count = usize::from(*count);
            if count == 0 || ids.len() != count * 4 {
                return Err(ProtocolError::BadFields);
            }
            let (chunks, _) = ids.as_chunks::<4>();
            let planned_ids = chunks.iter().map(|c| u32::from_be_bytes(*c)).collect();
            Ok(match op {
                OP_CA_ROTATE => Request::CaRotate { planned_ids },
                OP_CA_ACTIVATE => Request::CaActivate { planned_ids },
                _ => Request::CaReplace { planned_ids },
            })
        }
        other => Err(ProtocolError::BadOpcode(other)),
    }
}

fn write_webhook_request(w: &mut impl Write, req: &WebhookRequest) -> Result<(), ProtocolError> {
    match req {
        WebhookRequest::Show => write_header(w, OP_WEBHOOK_SHOW, 0)?,
        WebhookRequest::Rotate => write_header(w, OP_WEBHOOK_ROTATE, 0)?,
        WebhookRequest::Test => write_header(w, OP_WEBHOOK_TEST, 0)?,
        WebhookRequest::Clear => write_header(w, OP_WEBHOOK_CLEAR, 0)?,
        WebhookRequest::Enable(on) => {
            write_header(w, OP_WEBHOOK_ENABLE, 1)?;
            w.write_all(&[u8::from(*on)])?;
        }
        WebhookRequest::Set {
            url,
            allow_internal,
        } => {
            if !(1..=MAX_WEBHOOK_URL).contains(&url.len()) {
                return Err(ProtocolError::BadLength(url.len()));
            }
            write_header(w, OP_WEBHOOK_SET, 1 + url.len())?;
            w.write_all(&[u8::from(*allow_internal)])?;
            w.write_all(url.as_bytes())?;
        }
    }
    w.flush()?;
    Ok(())
}

fn read_webhook(r: &mut impl Read, op: u8, len: usize) -> Result<Request, ProtocolError> {
    let webhook = match op {
        OP_WEBHOOK_SET => {
            let payload = read_payload(r, len, 2..=1 + MAX_WEBHOOK_URL)?;
            let (flags, url) = payload.split_first().ok_or(ProtocolError::BadFields)?;
            if *flags > 1 {
                return Err(ProtocolError::BadFields);
            }
            WebhookRequest::Set {
                url: Zeroizing::new(utf8(url)?.to_owned()),
                allow_internal: *flags == 1,
            }
        }
        OP_WEBHOOK_ENABLE => {
            let payload = read_payload(r, len, 1..=1)?;
            match payload.first() {
                Some(0) => WebhookRequest::Enable(false),
                Some(1) => WebhookRequest::Enable(true),
                _ => return Err(ProtocolError::BadFields),
            }
        }
        OP_WEBHOOK_SHOW | OP_WEBHOOK_ROTATE | OP_WEBHOOK_TEST | OP_WEBHOOK_CLEAR => {
            read_payload(r, len, 0..=0)?;
            match op {
                OP_WEBHOOK_SHOW => WebhookRequest::Show,
                OP_WEBHOOK_ROTATE => WebhookRequest::Rotate,
                OP_WEBHOOK_TEST => WebhookRequest::Test,
                _ => WebhookRequest::Clear,
            }
        }
        other => return Err(ProtocolError::BadOpcode(other)),
    };
    Ok(Request::Webhook(webhook))
}

pub(super) fn write_header(
    w: &mut impl Write,
    op: u8,
    payload_len: usize,
) -> Result<(), ProtocolError> {
    let len = u32::try_from(payload_len).map_err(|_| ProtocolError::BadLength(payload_len))?;
    let mut header = [0_u8; REQUEST_HEADER];
    header[..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = op;
    header[6..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&header)?;
    Ok(())
}

/// Writes a variable request. The value, if any, goes out with its own
/// `write_all`, never through a formatter or a copy.
fn write_var_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let mut head = Vec::with_capacity(MAX_SELECTOR + MAX_NAME_FIELD + 1 + MAX_FORMAT_BLOCK);
    let (op, value): (u8, &[u8]) = match req {
        Request::VarList(selector) => {
            selector.write_to(&mut head);
            (OP_VAR_LIST, b"")
        }
        Request::VarSet {
            target,
            name,
            secured,
            create,
            lifecycle,
            format,
            file_name,
            value,
        } => {
            if matches!(target, Selector::All) || (*create && matches!(target, Selector::Global)) {
                return Err(ProtocolError::BadFields);
            }
            if value.len() > MAX_VALUE_LEN {
                return Err(ProtocolError::BadLength(value.len()));
            }
            // A name is 1 to 255 bytes; "none" is the length 0, never an empty name.
            let name_bytes = file_name.as_deref().map(str::as_bytes);
            if name_bytes.is_some_and(|n| n.is_empty() || n.len() > MAX_FILE_NAME_WIRE) {
                return Err(ProtocolError::BadFields);
            }
            target.write_to(&mut head);
            head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name.as_str().as_bytes());
            let choice = match secured {
                SecuredChoice::Keep => 0,
                SecuredChoice::Secured => FLAG_SECURED,
                SecuredChoice::Plain => FLAG_PLAIN,
            };
            head.push(choice | if *create { FLAG_CREATE } else { 0 });
            put_lifecycle(&mut head, lifecycle);
            head.push(format.code());
            let name_bytes = name_bytes.unwrap_or_default();
            head.push(u8::try_from(name_bytes.len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name_bytes);
            (OP_VAR_SET, value.as_slice())
        }
        Request::VarExpire {
            target,
            name,
            change,
        } => {
            if matches!(target, Selector::All)
                || change.enabled.is_some()
                || change.expiry == ExpirySpec::Keep
            {
                return Err(ProtocolError::BadFields);
            }
            target.write_to(&mut head);
            head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name.as_str().as_bytes());
            put_lifecycle(&mut head, change);
            (OP_VAR_EXPIRE, b"")
        }
        Request::VarEnable {
            target,
            name,
            enable,
        } => {
            if matches!(target, Selector::All) {
                return Err(ProtocolError::BadFields);
            }
            target.write_to(&mut head);
            head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name.as_str().as_bytes());
            head.push(u8::from(*enable));
            (OP_VAR_ENABLE, b"")
        }
        Request::VarDelete { target, name } => {
            if matches!(target, Selector::All) {
                return Err(ProtocolError::BadFields);
            }
            target.write_to(&mut head);
            head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
            head.extend_from_slice(name.as_str().as_bytes());
            (OP_VAR_DELETE, b"")
        }
        Request::VarNote {
            target,
            name,
            action,
        } => note_parts(&mut head, target, name, action)?,
        _ => return Err(ProtocolError::BadFields),
    };
    write_header(w, op, head.len() + value.len())?;
    w.write_all(&head)?;
    w.write_all(value)?;
    w.flush()?;
    Ok(())
}

/// The head of a note request, written into `head`, and its opcode and text.
fn note_parts<'a>(
    head: &mut Vec<u8>,
    target: &Selector,
    name: &VariableName,
    action: &'a NoteAction,
) -> Result<(u8, &'a [u8]), ProtocolError> {
    if matches!(target, Selector::All) {
        return Err(ProtocolError::BadFields);
    }
    target.write_to(head);
    head.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
    head.extend_from_slice(name.as_str().as_bytes());
    match action {
        NoteAction::Show => Ok((OP_VAR_NOTE_SHOW, b"")),
        NoteAction::Clear => Ok((OP_VAR_NOTE_CLEAR, b"")),
        NoteAction::Set(text) if text.len() <= MAX_NOTE_WIRE => {
            Ok((OP_VAR_NOTE_SET, text.as_slice()))
        }
        NoteAction::Set(text) => Err(ProtocolError::BadLength(text.len())),
    }
}

/// Appends a lifecycle block (see the module documentation).
fn put_lifecycle(out: &mut Vec<u8>, change: &LifecycleChange) {
    out.push(match change.enabled {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    });
    let (kind, arg): (u8, i64) = match change.expiry {
        ExpirySpec::Keep => (0, 0),
        ExpirySpec::Never => (1, 0),
        ExpirySpec::Days(d) => (2, i64::from(d)),
        ExpirySpec::At(t) => (3, t),
    };
    out.push(kind);
    out.extend_from_slice(&arg.to_be_bytes());
    out.push(
        change
            .reminders
            .map_or(REMIND_KEEP, crate::expiry::reminder_mask),
    );
}

impl Cursor<'_> {
    /// A lifecycle block, as [`put_lifecycle`] writes it. Unknown codes, an argument where the
    /// kind has none, and a preset of zero are refused: every change has one encoding.
    fn lifecycle(&mut self) -> Result<LifecycleChange, ProtocolError> {
        let enabled = match self.u8()? {
            0 => None,
            1 => Some(true),
            2 => Some(false),
            _ => return Err(ProtocolError::BadFields),
        };
        let kind = self.u8()?;
        let arg = i64::from_be_bytes(self.array().map_err(|_| ProtocolError::BadFields)?);
        let expiry = match (kind, arg) {
            (0, 0) => ExpirySpec::Keep,
            (1, 0) => ExpirySpec::Never,
            (2, days) if days > 0 => {
                ExpirySpec::Days(u32::try_from(days).map_err(|_| ProtocolError::BadFields)?)
            }
            (3, at) => ExpirySpec::At(at),
            _ => return Err(ProtocolError::BadFields),
        };
        let reminders = match self.u8()? {
            REMIND_KEEP => None,
            mask => Some(crate::expiry::reminders_from_mask(mask).ok_or(ProtocolError::BadFields)?),
        };
        Ok(LifecycleChange {
            enabled,
            expiry,
            reminders,
        })
    }
}

/// Appends `bytes` with a one-byte length.
pub(super) fn put_lp8(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ProtocolError> {
    out.push(u8::try_from(bytes.len()).map_err(|_| ProtocolError::BadLength(bytes.len()))?);
    out.extend_from_slice(bytes);
    Ok(())
}

fn pattern_bytes<T: AsRef<str>>(pattern: &Pattern<T>) -> &[u8] {
    match pattern {
        Pattern::Any => b"",
        Pattern::Exact(v) => v.as_ref().as_bytes(),
    }
}

/// Appends a rule: kind (1 global, 2 repository, 3 environment), flags, then the
/// repository and the environment, each with a one-byte length (empty for `*` and none).
pub(super) fn put_rule(out: &mut Vec<u8>, rule: &Rule) -> Result<(), ProtocolError> {
    let (kind, flags, repo, env): (u8, u8, &[u8], &[u8]) = match rule {
        Rule::Global => (1, 0, b"", b""),
        Rule::Repository(repo) => (
            2,
            if repo.is_exact() {
                0
            } else {
                RULE_ANY_REPOSITORY
            },
            pattern_bytes(repo),
            b"",
        ),
        Rule::Environment {
            repository,
            environment,
            allow_protected,
        } => (
            3,
            (if repository.is_exact() {
                0
            } else {
                RULE_ANY_REPOSITORY
            }) | (if environment.is_exact() {
                0
            } else {
                RULE_ANY_ENVIRONMENT
            }) | (if *allow_protected {
                RULE_ALLOW_PROTECTED
            } else {
                0
            }),
            pattern_bytes(repository),
            pattern_bytes(environment),
        ),
    };
    out.push(kind);
    out.push(flags);
    put_lp8(out, repo)?;
    put_lp8(out, env)
}

/// Writes an access request (opcodes 11 to 23). Nothing in them is secret.
fn write_access_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let mut payload = Vec::with_capacity(MAX_RULE_PAYLOAD);
    let name = |n: &IdentityName| n.as_str().as_bytes().to_vec();
    let op = match req {
        Request::IdentityAdd { name: n, kind } => {
            put_lp8(&mut payload, &name(n))?;
            payload.push(kind.code());
            OP_IDENTITY_ADD
        }
        Request::IdentityList => OP_IDENTITY_LIST,
        Request::IdentityRevoke(n) => {
            put_lp8(&mut payload, &name(n))?;
            OP_IDENTITY_REVOKE
        }
        Request::IdentityDelete(n) => {
            put_lp8(&mut payload, &name(n))?;
            OP_IDENTITY_DELETE
        }
        Request::RuleAdd { identity, rule } | Request::RuleDelete { identity, rule } => {
            put_lp8(&mut payload, &name(identity))?;
            put_rule(&mut payload, rule)?;
            if matches!(req, Request::RuleAdd { .. }) {
                OP_RULE_ADD
            } else {
                OP_RULE_DELETE
            }
        }
        Request::RuleList(identity) => {
            put_lp8(
                &mut payload,
                &identity.as_ref().map(name).unwrap_or_default(),
            )?;
            OP_RULE_LIST
        }
        Request::TokenCreate { identity, ttl_secs } => {
            put_lp8(&mut payload, &name(identity))?;
            payload.extend_from_slice(&ttl_secs.to_be_bytes());
            OP_TOKEN_CREATE
        }
        Request::EnvProtect {
            protect,
            repository,
            environment,
        } => {
            payload.push(u8::from(*protect));
            put_lp8(&mut payload, repository.as_str().as_bytes())?;
            put_lp8(&mut payload, environment.as_str().as_bytes())?;
            OP_ENV_PROTECT
        }
        Request::EnvList => OP_ENV_LIST,
        Request::AccessVerify { start } => {
            if let Some(start) = start {
                payload.extend_from_slice(&start.to_be_bytes());
            }
            OP_ACCESS_VERIFY
        }
        Request::AccessAccept {
            generation,
            fingerprint,
        } => {
            if !(1..=MAX_FINGERPRINT).contains(&fingerprint.len()) {
                return Err(ProtocolError::BadLength(fingerprint.len()));
            }
            payload.extend_from_slice(&generation.to_be_bytes());
            put_lp8(&mut payload, fingerprint.as_bytes())?;
            OP_ACCESS_ACCEPT
        }
        Request::AccessReset { generation } => {
            payload.extend_from_slice(&generation.to_be_bytes());
            OP_ACCESS_RESET
        }
        Request::AccessResetNames { start } => {
            payload.extend_from_slice(&start.to_be_bytes());
            OP_ACCESS_RESET_NAMES
        }
        _ => return Err(ProtocolError::BadFields),
    };
    write_header(w, op, payload.len())?;
    w.write_all(&payload)?;
    w.flush()?;
    Ok(())
}

/// The wire code of a role: 0 user, 2 admin. Code 1 was the editor (ADR 0025) and is never
/// reused.
pub(super) const fn role_code(role: Role) -> u8 {
    match role {
        Role::User => 0,
        Role::Admin => 2,
    }
}

/// The role of a wire code; `None` for one that does not exist.
pub(super) const fn role_from_code(code: u8) -> Option<Role> {
    Some(match code {
        0 => Role::User,
        2 => Role::Admin,
        _ => return None,
    })
}

/// Writes a user request (opcodes 26 to 31). Nothing in them is secret.
fn write_user_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let mut payload = Vec::with_capacity(MAX_USER_ADD);
    let name = |n: &Username| n.as_str().as_bytes().to_vec();
    let op = match req {
        Request::UserAdd {
            name: n,
            role,
            expires_secs,
        } => {
            put_lp8(&mut payload, &name(n))?;
            payload.push(role_code(*role));
            payload.extend_from_slice(&expires_secs.to_be_bytes());
            OP_USER_ADD
        }
        Request::UserList => OP_USER_LIST,
        Request::UserReset {
            name: n,
            expires_secs,
        } => {
            put_lp8(&mut payload, &name(n))?;
            payload.extend_from_slice(&expires_secs.to_be_bytes());
            OP_USER_RESET
        }
        Request::UserSetRole { name: n, role } => {
            put_lp8(&mut payload, &name(n))?;
            payload.push(role_code(*role));
            OP_USER_SET_ROLE
        }
        Request::UserDisable { name: n, disabled } => {
            put_lp8(&mut payload, &name(n))?;
            payload.push(u8::from(*disabled));
            OP_USER_DISABLE
        }
        Request::UserRemove(n) => {
            put_lp8(&mut payload, &name(n))?;
            OP_USER_REMOVE
        }
        _ => return Err(ProtocolError::BadFields),
    };
    write_header(w, op, payload.len())?;
    w.write_all(&payload)?;
    w.flush()?;
    Ok(())
}

/// Reads the payload of a user request (opcodes 26 to 31, except the one without a payload).
/// The limit of each opcode is checked before the buffer is allocated.
fn read_user(r: &mut impl Read, op: u8, len: usize) -> Result<Request, ProtocolError> {
    let limits = match op {
        OP_USER_ADD => MIN_USER_ADD..=MAX_USER_ADD,
        OP_USER_RESET => MIN_USER_RESET..=MAX_USER_RESET,
        OP_USER_SET_ROLE => MIN_USER_SET_ROLE..=MAX_USER_SET_ROLE,
        OP_USER_DISABLE => MIN_USER_DISABLE..=MAX_USER_DISABLE,
        OP_USER_REMOVE => MIN_USER_FIELD..=MAX_USER_FIELD,
        other => return Err(ProtocolError::BadOpcode(other)),
    };
    let payload = read_payload(r, len, limits)?;
    let mut cursor = Cursor { rest: &payload };
    let name = cursor.username()?;
    let role = |c: &mut Cursor<'_>| role_from_code(c.u8()?).ok_or(ProtocolError::BadFields);
    let seconds = |c: &mut Cursor<'_>| {
        c.array()
            .map(u32::from_be_bytes)
            .map_err(|_| ProtocolError::BadFields)
    };
    let request = match op {
        OP_USER_ADD => {
            let role = role(&mut cursor)?;
            Request::UserAdd {
                name,
                role,
                expires_secs: seconds(&mut cursor)?,
            }
        }
        OP_USER_RESET => Request::UserReset {
            name,
            expires_secs: seconds(&mut cursor)?,
        },
        OP_USER_SET_ROLE => Request::UserSetRole {
            role: role(&mut cursor)?,
            name,
        },
        OP_USER_DISABLE => Request::UserDisable {
            disabled: match cursor.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::BadFields),
            },
            name,
        },
        _ => Request::UserRemove(name),
    };
    cursor.finish()?;
    Ok(request)
}

/// Splits a payload into exactly `N` fields, each in its own zeroized buffer.
fn split_fields<const N: usize>(payload: &[u8]) -> Result<[Secret; N], ProtocolError> {
    let mut fields: Vec<Secret> = Vec::with_capacity(N);
    let mut rest = payload;
    while !rest.is_empty() {
        let Some((prefix, tail)) = rest.split_first_chunk::<2>() else {
            return Err(ProtocolError::BadFields);
        };
        let len = usize::from(u16::from_be_bytes(*prefix));
        if !(1..=MAX_FIELD).contains(&len) || len > tail.len() || fields.len() == N {
            return Err(ProtocolError::BadFields);
        }
        let (bytes, tail) = tail.split_at(len);
        let mut field = Zeroizing::new(Vec::with_capacity(len));
        field.extend_from_slice(bytes);
        fields.push(field);
        rest = tail;
    }
    <[Secret; N]>::try_from(fields).map_err(|_| ProtocolError::BadFields)
}

/// Reads a payload of `len` bytes and splits it into `N` fields.
fn read_fields<const N: usize>(
    r: &mut impl Read,
    len: usize,
) -> Result<[Secret; N], ProtocolError> {
    let payload = read_payload(r, len, 3..=MAX_PAYLOAD)?;
    split_fields(&payload)
}

/// Reads a payload whose length is in `limits`; the buffer is allocated only after the check.
pub(super) fn read_payload(
    r: &mut impl Read,
    len: usize,
    limits: std::ops::RangeInclusive<usize>,
) -> Result<Secret, ProtocolError> {
    if !limits.contains(&len) {
        return Err(ProtocolError::BadLength(len));
    }
    let mut payload = Zeroizing::new(vec![0_u8; len]);
    r.read_exact(&mut payload)?;
    Ok(payload)
}

pub(super) fn utf8(bytes: &[u8]) -> Result<&str, ProtocolError> {
    std::str::from_utf8(bytes).map_err(|_| ProtocolError::BadFields)
}

/// A cursor over a payload or a body.
pub(super) struct Cursor<'a> {
    pub(super) rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(super) fn u8(&mut self) -> Result<u8, ProtocolError> {
        let (first, rest) = self.rest.split_first().ok_or(ProtocolError::BadFields)?;
        self.rest = rest;
        Ok(*first)
    }

    /// A u8 length followed by that many bytes.
    pub(super) fn lp8(&mut self) -> Result<&'a [u8], ProtocolError> {
        let len = usize::from(self.u8()?);
        if len > self.rest.len() {
            return Err(ProtocolError::BadFields);
        }
        let (bytes, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(bytes)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(ProtocolError::BadBody)?;
        self.rest = rest;
        Ok(*head)
    }

    pub(super) fn finish(&self) -> Result<(), ProtocolError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::BadFields)
        }
    }

    /// An identity name with a one-byte length.
    pub(super) fn identity(&mut self) -> Result<IdentityName, ProtocolError> {
        IdentityName::new(utf8(self.lp8()?)?).map_err(|_| ProtocolError::BadFields)
    }

    /// An operator username with a one-byte length.
    pub(super) fn username(&mut self) -> Result<Username, ProtocolError> {
        Username::parse(utf8(self.lp8()?)?).map_err(|_| ProtocolError::BadFields)
    }

    pub(super) fn repository(&mut self) -> Result<RepositorySlug, ProtocolError> {
        RepositorySlug::new(utf8(self.lp8()?)?).map_err(|_| ProtocolError::BadFields)
    }

    pub(super) fn environment(&mut self) -> Result<EnvironmentName, ProtocolError> {
        EnvironmentName::new(utf8(self.lp8()?)?).map_err(|_| ProtocolError::BadFields)
    }

    /// A rule, as [`put_rule`] writes it. The kind, the flags and the two names must
    /// agree: a name where the flags say `*`, or no name where they do not, is refused.
    pub(super) fn rule(&mut self) -> Result<Rule, ProtocolError> {
        let kind = self.u8()?;
        let flags = self.u8()?;
        let repo = self.lp8()?;
        let env = self.lp8()?;
        if flags & !RULE_FLAGS_MASK != 0 {
            return Err(ProtocolError::BadFields);
        }
        let repository = || match (flags & RULE_ANY_REPOSITORY != 0, repo.is_empty()) {
            (true, true) => Ok(Pattern::Any),
            (false, false) => RepositorySlug::new(utf8(repo)?)
                .map(Pattern::Exact)
                .map_err(|_| ProtocolError::BadFields),
            _ => Err(ProtocolError::BadFields),
        };
        let environment = || match (flags & RULE_ANY_ENVIRONMENT != 0, env.is_empty()) {
            (true, true) => Ok(Pattern::Any),
            (false, false) => EnvironmentName::new(utf8(env)?)
                .map(Pattern::Exact)
                .map_err(|_| ProtocolError::BadFields),
            _ => Err(ProtocolError::BadFields),
        };
        match kind {
            1 if flags == 0 && repo.is_empty() && env.is_empty() => Ok(Rule::Global),
            2 if flags & !RULE_ANY_REPOSITORY == 0 && env.is_empty() => {
                Ok(Rule::Repository(repository()?))
            }
            3 => Ok(Rule::Environment {
                repository: repository()?,
                environment: environment()?,
                allow_protected: flags & RULE_ALLOW_PROTECTED != 0,
            }),
            _ => Err(ProtocolError::BadFields),
        }
    }

    fn selector(&mut self, allow_all: bool) -> Result<Selector, ProtocolError> {
        let kind = self.u8()?;
        let repo = self.lp8()?;
        let env = self.lp8()?;
        let slug = |bytes| RepositorySlug::new(utf8(bytes)?).map_err(|_| ProtocolError::BadFields);
        match (kind, repo.is_empty(), env.is_empty()) {
            (0, true, true) if allow_all => Ok(Selector::All),
            (1, true, true) => Ok(Selector::Global),
            (2, false, true) => Ok(Selector::Repository(slug(repo)?)),
            (3, false, false) => {
                let env = EnvironmentName::new(utf8(env)?).map_err(|_| ProtocolError::BadFields)?;
                Ok(Selector::Environment(slug(repo)?, env))
            }
            _ => Err(ProtocolError::BadFields),
        }
    }

    fn name(&mut self) -> Result<VariableName, ProtocolError> {
        VariableName::new(utf8(self.lp8()?)?).map_err(|_| ProtocolError::BadFields)
    }
}

fn read_var_list(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_SELECTOR..=MAX_LIST_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let selector = cursor.selector(true)?;
    cursor.finish()?;
    Ok(Request::VarList(selector))
}

fn read_var_set(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_SET_PAYLOAD..=MAX_SET_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    let flags = cursor.u8()?;
    let secured = match flags & FLAG_CHOICE_MASK {
        0 => SecuredChoice::Keep,
        FLAG_SECURED => SecuredChoice::Secured,
        FLAG_PLAIN => SecuredChoice::Plain,
        _ => return Err(ProtocolError::BadFields),
    };
    let create = flags & FLAG_CREATE != 0;
    if flags & !(FLAG_CHOICE_MASK | FLAG_CREATE) != 0
        || (create && matches!(target, Selector::Global))
    {
        return Err(ProtocolError::BadFields);
    }
    let lifecycle = cursor.lifecycle()?;
    // An unknown format code is malformed, never read as Text.
    let format = ValueFormat::from_code(cursor.u8()?).ok_or(ProtocolError::BadFields)?;
    let file_name = match cursor.lp8()? {
        [] => None,
        bytes => Some(utf8(bytes)?.to_owned()),
    };
    // The value is the rest of the payload, copied into a buffer of its exact size.
    let mut value = Zeroizing::new(Vec::with_capacity(cursor.rest.len()));
    value.extend_from_slice(cursor.rest);
    Ok(Request::VarSet {
        target,
        name,
        secured,
        create,
        lifecycle,
        format,
        file_name,
        value,
    })
}

fn read_var_expire(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_EXPIRE_PAYLOAD..=MAX_EXPIRE_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    let change = cursor.lifecycle()?;
    cursor.finish()?;
    if change.enabled.is_some() || change.expiry == ExpirySpec::Keep {
        return Err(ProtocolError::BadFields);
    }
    Ok(Request::VarExpire {
        target,
        name,
        change,
    })
}

fn read_var_enable(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_ENABLE_PAYLOAD..=MAX_ENABLE_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    let enable = match cursor.u8()? {
        0 => false,
        1 => true,
        _ => return Err(ProtocolError::BadFields),
    };
    cursor.finish()?;
    Ok(Request::VarEnable {
        target,
        name,
        enable,
    })
}

fn read_var_delete(r: &mut impl Read, len: usize) -> Result<Request, ProtocolError> {
    let payload = read_payload(r, len, MIN_DELETE_PAYLOAD..=MAX_DELETE_PAYLOAD)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    cursor.finish()?;
    Ok(Request::VarDelete { target, name })
}

fn read_var_note(r: &mut impl Read, op: u8, len: usize) -> Result<Request, ProtocolError> {
    let max = if op == OP_VAR_NOTE_SET {
        MAX_NOTE_PAYLOAD
    } else {
        MAX_DELETE_PAYLOAD
    };
    let payload = read_payload(r, len, MIN_DELETE_PAYLOAD..=max)?;
    let mut cursor = Cursor { rest: &payload };
    let target = cursor.selector(false)?;
    let name = cursor.name()?;
    let action = match op {
        OP_VAR_NOTE_SET => {
            // The text is the rest of the payload, copied into a buffer of its exact size.
            let mut text = Zeroizing::new(Vec::with_capacity(cursor.rest.len()));
            text.extend_from_slice(cursor.rest);
            cursor.rest = &[];
            NoteAction::Set(text)
        }
        OP_VAR_NOTE_SHOW => NoteAction::Show,
        _ => NoteAction::Clear,
    };
    cursor.finish()?;
    Ok(Request::VarNote {
        target,
        name,
        action,
    })
}

/// Reads the payload of an access request (opcodes 11 to 23, except the ones without one).
/// The limit of each opcode is checked before the buffer is allocated.
fn read_access(r: &mut impl Read, op: u8, len: usize) -> Result<Request, ProtocolError> {
    let limits = match op {
        OP_IDENTITY_ADD => MIN_IDENTITY_ADD..=MAX_IDENTITY_ADD,
        OP_IDENTITY_REVOKE | OP_IDENTITY_DELETE => MIN_IDENTITY_FIELD..=MAX_IDENTITY_FIELD,
        OP_RULE_ADD | OP_RULE_DELETE => MIN_RULE_PAYLOAD..=MAX_RULE_PAYLOAD,
        OP_RULE_LIST => MIN_RULE_LIST..=MAX_RULE_LIST,
        OP_TOKEN_CREATE => MIN_TOKEN_CREATE..=MAX_TOKEN_CREATE,
        OP_ENV_PROTECT => MIN_ENV_PROTECT..=MAX_ENV_PROTECT,
        OP_ACCESS_ACCEPT => MIN_ACCESS_ACCEPT..=MAX_ACCESS_ACCEPT,
        OP_ACCESS_RESET => MIN_ACCESS_RESET..=MAX_ACCESS_RESET,
        OP_ACCESS_VERIFY => MIN_ACCESS_VERIFY..=MAX_ACCESS_VERIFY,
        OP_ACCESS_RESET_NAMES => MIN_ACCESS_RESET_NAMES..=MAX_ACCESS_RESET_NAMES,
        other => return Err(ProtocolError::BadOpcode(other)),
    };
    let payload = read_payload(r, len, limits)?;
    let mut cursor = Cursor { rest: &payload };
    let request = match op {
        OP_IDENTITY_ADD => Request::IdentityAdd {
            name: cursor.identity()?,
            kind: IdentityKind::from_code(cursor.u8()?).ok_or(ProtocolError::BadFields)?,
        },
        OP_IDENTITY_REVOKE => Request::IdentityRevoke(cursor.identity()?),
        OP_IDENTITY_DELETE => Request::IdentityDelete(cursor.identity()?),
        OP_RULE_ADD => Request::RuleAdd {
            identity: cursor.identity()?,
            rule: cursor.rule()?,
        },
        OP_RULE_DELETE => Request::RuleDelete {
            identity: cursor.identity()?,
            rule: cursor.rule()?,
        },
        OP_RULE_LIST => Request::RuleList(match cursor.lp8()? {
            [] => None,
            bytes => Some(IdentityName::new(utf8(bytes)?).map_err(|_| ProtocolError::BadFields)?),
        }),
        OP_TOKEN_CREATE => Request::TokenCreate {
            identity: cursor.identity()?,
            ttl_secs: u32::from_be_bytes(cursor.array().map_err(|_| ProtocolError::BadFields)?),
        },
        OP_ENV_PROTECT => Request::EnvProtect {
            protect: match cursor.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::BadFields),
            },
            repository: cursor.repository()?,
            environment: cursor.environment()?,
        },
        OP_ACCESS_RESET => Request::AccessReset {
            generation: u64::from_be_bytes(cursor.array().map_err(|_| ProtocolError::BadFields)?),
        },
        OP_ACCESS_RESET_NAMES => Request::AccessResetNames {
            start: u32::from_be_bytes(cursor.array().map_err(|_| ProtocolError::BadFields)?),
        },
        // Four bytes are the start of a page; none, the plain report. Two or three are neither.
        OP_ACCESS_VERIFY => Request::AccessVerify {
            start: match payload.len() {
                0 => None,
                4 => Some(u32::from_be_bytes(
                    cursor.array().map_err(|_| ProtocolError::BadFields)?,
                )),
                _ => return Err(ProtocolError::BadFields),
            },
        },
        _ => {
            let generation =
                u64::from_be_bytes(cursor.array().map_err(|_| ProtocolError::BadFields)?);
            let fingerprint = cursor.lp8()?;
            if fingerprint.is_empty() {
                return Err(ProtocolError::BadFields);
            }
            Request::AccessAccept {
                generation,
                fingerprint: utf8(fingerprint)?.to_owned(),
            }
        }
    };
    cursor.finish()?;
    Ok(request)
}

/// Reads and validates a request.
///
/// The payload buffer is allocated only after its length is validated against
/// the limit of its opcode.
///
/// # Errors
///
/// Any framing violation, or an I/O failure.
pub fn read_request(r: &mut impl Read) -> Result<Request, ProtocolError> {
    let mut header = [0_u8; REQUEST_HEADER];
    r.read_exact(&mut header)?;
    if header[..4] != MAGIC {
        return Err(ProtocolError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(ProtocolError::BadVersion(header[4]));
    }
    let op = header[5];
    let len = usize::try_from(u32::from_be_bytes([
        header[6], header[7], header[8], header[9],
    ]))
    .map_err(|_| ProtocolError::BadLength(usize::MAX))?;
    match op {
        OP_STATUS | OP_SEAL | OP_CA_INIT | OP_CA_SHOW | OP_IDENTITY_LIST | OP_ENV_LIST
        | OP_USER_LIST | OP_REKEY_PLAN => {
            if len != 0 {
                return Err(ProtocolError::BadLength(len));
            }
            Ok(match op {
                OP_STATUS => Request::Status,
                OP_SEAL => Request::Seal,
                OP_CA_INIT => Request::CaInit,
                OP_CA_SHOW => Request::CaShow,
                OP_IDENTITY_LIST => Request::IdentityList,
                OP_ENV_LIST => Request::EnvList,
                OP_USER_LIST => Request::UserList,
                OP_REKEY_PLAN => Request::RekeyPlan,
                other => return Err(ProtocolError::BadOpcode(other)),
            })
        }
        OP_IDENTITY_ADD
        | OP_IDENTITY_REVOKE
        | OP_IDENTITY_DELETE
        | OP_RULE_ADD
        | OP_RULE_LIST
        | OP_RULE_DELETE
        | OP_TOKEN_CREATE
        | OP_ENV_PROTECT
        | OP_ACCESS_ACCEPT
        | OP_ACCESS_RESET
        | OP_ACCESS_VERIFY
        | OP_ACCESS_RESET_NAMES => read_access(r, op, len),
        OP_USER_ADD | OP_USER_RESET | OP_USER_SET_ROLE | OP_USER_DISABLE | OP_USER_REMOVE => {
            read_user(r, op, len)
        }
        OP_ACCESS_REMOVE_PLAN | OP_ACCESS_REMOVE => super::rows_removal::read_request(r, op, len),
        OP_UNSEAL => {
            let [passphrase] = read_fields::<1>(r, len)?;
            Ok(Request::Unseal(passphrase))
        }
        OP_INIT => {
            let [passphrase, recovery_key] = read_fields::<2>(r, len)?;
            Ok(Request::Init {
                passphrase,
                recovery_key,
            })
        }
        OP_RECOVER => {
            let [recovery_key, new_passphrase] = read_fields::<2>(r, len)?;
            Ok(Request::Recover {
                recovery_key,
                new_passphrase,
            })
        }
        OP_CHANGE_PASSPHRASE => {
            let [current, new] = read_fields::<2>(r, len)?;
            Ok(Request::ChangePassphrase { current, new })
        }
        OP_ROTATE_RECOVERY => {
            let [passphrase, new_recovery_key] = read_fields::<2>(r, len)?;
            Ok(Request::RotateRecovery {
                passphrase,
                new_recovery_key,
            })
        }
        OP_REKEY => {
            let [passphrase, new_passphrase, new_recovery_key] = read_fields::<3>(r, len)?;
            Ok(Request::Rekey {
                passphrase,
                new_passphrase,
                new_recovery_key,
            })
        }
        OP_BACKUP => read_backup(r, len),
        OP_CA_PLAN | OP_CA_REPLACE | OP_CA_ROTATE | OP_CA_ACTIVATE => read_ca(r, op, len),
        OP_WEBHOOK_SHOW..=OP_WEBHOOK_CLEAR => read_webhook(r, op, len),
        OP_VAR_LIST => read_var_list(r, len),
        OP_VAR_SET => read_var_set(r, len),
        OP_VAR_DELETE => read_var_delete(r, len),
        OP_VAR_EXPIRE => read_var_expire(r, len),
        OP_VAR_ENABLE => read_var_enable(r, len),
        OP_VAR_NOTE_SHOW..=OP_VAR_NOTE_CLEAR => read_var_note(r, op, len),
        other => Err(ProtocolError::BadOpcode(other)),
    }
}

/// Writes a response, truncating an over-long message at a character boundary.
///
/// # Errors
///
/// Fails if the body is over [`MAX_BODY`] (nothing is written then), or the write fails.
pub fn write_response(w: &mut impl Write, resp: &Response) -> Result<(), ProtocolError> {
    if resp.body.len() > MAX_BODY {
        return Err(ProtocolError::BadLength(resp.body.len()));
    }
    let mut end = resp.message.len().min(MAX_MESSAGE);
    while !resp.message.is_char_boundary(end) {
        end -= 1;
    }
    let message = &resp.message.as_bytes()[..end];
    let len = u32::try_from(message.len()).map_err(|_| ProtocolError::BadLength(message.len()))?;
    let body_len =
        u32::try_from(resp.body.len()).map_err(|_| ProtocolError::BadLength(resp.body.len()))?;
    // The frame holds a copy of the body, which can carry a token: it is zeroized too.
    let mut frame = Zeroizing::new(Vec::with_capacity(
        RESPONSE_HEADER + message.len() + resp.body.len(),
    ));
    frame.extend_from_slice(&MAGIC);
    frame.push(VERSION);
    frame.push(resp.status.code());
    frame.push(resp.state.code());
    frame.push(resp.recovery.code());
    frame.extend_from_slice(&resp.recovery.id());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body_len.to_be_bytes());
    frame.extend_from_slice(message);
    frame.extend_from_slice(&resp.body);
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// Reads and validates a response.
///
/// # Errors
///
/// Any framing violation, or an I/O failure.
pub fn read_response(r: &mut impl Read) -> Result<Response, ProtocolError> {
    let mut header = [0_u8; RESPONSE_HEADER];
    r.read_exact(&mut header)?;
    if header[..4] != MAGIC {
        return Err(ProtocolError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(ProtocolError::BadVersion(header[4]));
    }
    let status = Status::from_code(header[5]).ok_or(ProtocolError::BadCode)?;
    let state = WireState::from_code(header[6]).ok_or(ProtocolError::BadCode)?;
    let recovery =
        WireRecovery::from_wire(header[7], [header[8], header[9], header[10], header[11]])
            .ok_or(ProtocolError::BadCode)?;
    let len = usize::try_from(u32::from_be_bytes([
        header[12], header[13], header[14], header[15],
    ]))
    .map_err(|_| ProtocolError::BadLength(usize::MAX))?;
    let body_len = usize::try_from(u32::from_be_bytes([
        header[16], header[17], header[18], header[19],
    ]))
    .map_err(|_| ProtocolError::BadLength(usize::MAX))?;
    if len > MAX_MESSAGE {
        return Err(ProtocolError::BadLength(len));
    }
    if body_len > MAX_BODY {
        return Err(ProtocolError::BadLength(body_len));
    }
    let mut message = vec![0_u8; len];
    r.read_exact(&mut message)?;
    let message = String::from_utf8(message).map_err(|_| ProtocolError::BadMessage)?;
    let mut body = Zeroizing::new(vec![0_u8; body_len]);
    r.read_exact(&mut body)?;
    Ok(Response {
        status,
        state,
        recovery,
        message,
        body,
    })
}

/// What the listing says about a variable's lifecycle (ADR 0024): the switch and the expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VarLifecycle {
    /// Whether the variable is switched on.
    pub enabled: bool,
    /// When it expires, Unix seconds (UTC); `None` if never.
    pub expires_at: Option<i64>,
}

/// One line of a variable listing: where a variable lives and its metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarEntry {
    /// The repository; `None` for a global variable.
    pub repository: Option<RepositorySlug>,
    /// The environment; `None` for global and repository variables.
    pub environment: Option<EnvironmentName>,
    /// The variable's name.
    pub name: VariableName,
    /// Whether it is secured.
    pub secured: bool,
    /// The newest version.
    pub version: u32,
    /// When the newest version was written, Unix seconds (UTC).
    pub updated_at: i64,
    /// The format of the newest version (ADR 0026).
    pub format: ValueFormat,
    /// The file name of a File, if it has one; `None` for the other formats.
    pub file_name: Option<FileName>,
    /// The size of a File in bytes, from the stored blob's length (up to 2 bytes above the
    /// file's size). `None` for Text and Multiline, whatever their size: the size or line count
    /// of a secured Text value is never sent, shown or logged.
    pub file_size: Option<u64>,
    /// Its lifecycle; `None` while the access data failed its check, so the lifecycle is not
    /// trusted and is not shown.
    pub lifecycle: Option<VarLifecycle>,
}

/// A decoded listing: the daemon's time and the variables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarListing {
    /// The daemon's clock when the listing was made, Unix seconds. Expiry is always judged
    /// by this clock.
    pub now: i64,
    /// The variables.
    pub entries: Vec<VarEntry>,
}

/// The smallest encoded entry: kind, three empty lp8 names, flag, version, time, the format
/// block (format, an empty lp8 file name, size), and the lifecycle (known, enabled, expiry
/// flag, expiry).
const MIN_ENTRY: usize = 1 + 3 + 1 + 4 + 8 + (1 + 1 + 8) + (3 + 8);
/// The count and the daemon's time at the start of a listing.
const LIST_HEADER: usize = 4 + 8;

/// Encodes a listing: count (u32), the daemon's time `now` (`i64`), then each entry as kind
/// (1 global, 2 repository, 3 environment), repository, environment, name (each a u8 length
/// and bytes), secured (u8), version (u32), updated (`i64`), the format block (format code
/// (u8), file name (u8 length and bytes) and file size (u64); the name is empty and the size
/// zero unless the format is File) and the lifecycle: known (u8:
/// 0 when the access data is not trusted), enabled (u8), expiry flag (u8) and expiry (`i64`,
/// zero without the flag). The lifecycle fields are zero when it is not known.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for an entry that has an environment but no repository.
pub fn encode_list(entries: &[VarEntry], now: i64) -> Result<Vec<u8>, ProtocolError> {
    let count = u32::try_from(entries.len()).map_err(|_| ProtocolError::BadBody)?;
    let mut out = Vec::with_capacity(LIST_HEADER + entries.len() * 60);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&now.to_be_bytes());
    for e in entries {
        let selector = match (&e.repository, &e.environment) {
            (None, None) => Selector::Global,
            (Some(r), None) => Selector::Repository(r.clone()),
            (Some(r), Some(env)) => Selector::Environment(r.clone(), env.clone()),
            (None, Some(_)) => return Err(ProtocolError::BadBody),
        };
        selector.write_to(&mut out);
        out.push(u8::try_from(e.name.as_str().len()).unwrap_or(u8::MAX));
        out.extend_from_slice(e.name.as_str().as_bytes());
        out.push(u8::from(e.secured));
        out.extend_from_slice(&e.version.to_be_bytes());
        out.extend_from_slice(&e.updated_at.to_be_bytes());
        // Only a File has a name and a size on the wire.
        let (file_name, file_size) = match (e.format, &e.file_name, e.file_size) {
            (ValueFormat::File, name, Some(size)) => (name.as_ref(), size),
            (ValueFormat::File, ..) | (_, Some(_), _) | (_, _, Some(_)) => {
                return Err(ProtocolError::BadBody);
            }
            (_, None, None) => (None, 0),
        };
        out.push(e.format.code());
        let name = file_name.map_or("", FileName::as_str);
        out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&file_size.to_be_bytes());
        match e.lifecycle {
            None => out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Some(lc) => {
                out.push(1);
                out.push(u8::from(lc.enabled));
                out.push(u8::from(lc.expires_at.is_some()));
                out.extend_from_slice(&lc.expires_at.unwrap_or(0).to_be_bytes());
            }
        }
    }
    Ok(out)
}

/// Decodes a listing written by [`encode_list`], validating every name.
///
/// # Errors
///
/// [`ProtocolError::BadBody`] for anything malformed, including trailing bytes, an unknown
/// flag value, and lifecycle fields that do not fit their flags.
pub fn decode_list(body: &[u8]) -> Result<VarListing, ProtocolError> {
    let bad = |_| ProtocolError::BadBody;
    let (head, rest) = body
        .split_first_chunk::<4>()
        .ok_or(ProtocolError::BadBody)?;
    let count = usize::try_from(u32::from_be_bytes(*head)).map_err(bad)?;
    let mut cursor = Cursor { rest };
    let now = i64::from_be_bytes(cursor.array()?);
    // A count the body cannot hold is refused before anything is reserved.
    if count > cursor.rest.len() / MIN_ENTRY {
        return Err(ProtocolError::BadBody);
    }
    let flag = |cursor: &mut Cursor<'_>| match cursor.u8() {
        Ok(0) => Ok(false),
        Ok(1) => Ok(true),
        _ => Err(ProtocolError::BadBody),
    };
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let selector = cursor.selector(false).map_err(|_| ProtocolError::BadBody)?;
        let (repository, environment) = match selector {
            Selector::Global => (None, None),
            Selector::Repository(r) => (Some(r), None),
            Selector::Environment(r, e) => (Some(r), Some(e)),
            Selector::All => return Err(ProtocolError::BadBody),
        };
        let name = cursor.name().map_err(|_| ProtocolError::BadBody)?;
        let secured = flag(&mut cursor)?;
        let version = u32::from_be_bytes(cursor.array()?);
        let updated_at = i64::from_be_bytes(cursor.array()?);
        let format =
            ValueFormat::from_code(cursor.u8().map_err(bad_body)?).ok_or(ProtocolError::BadBody)?;
        let raw_name = cursor.lp8().map_err(bad_body)?;
        let size = u64::from_be_bytes(cursor.array()?);
        let (file_name, file_size) = match (format, raw_name.is_empty(), size) {
            (ValueFormat::File, true, size) => (None, Some(size)),
            (ValueFormat::File, false, size) => {
                let name = std::str::from_utf8(raw_name)
                    .ok()
                    .and_then(|n| FileName::from_stored(n).ok())
                    .ok_or(ProtocolError::BadBody)?;
                (Some(name), Some(size))
            }
            // The other formats have neither a name nor a size.
            (_, true, 0) => (None, None),
            _ => return Err(ProtocolError::BadBody),
        };
        let known = flag(&mut cursor)?;
        let enabled = flag(&mut cursor)?;
        let has_expiry = flag(&mut cursor)?;
        let expires = i64::from_be_bytes(cursor.array()?);
        let lifecycle = match (known, enabled, has_expiry, expires) {
            (false, false, false, 0) => None,
            (true, enabled, true, expires_at) => Some(VarLifecycle {
                enabled,
                expires_at: Some(expires_at),
            }),
            (true, enabled, false, 0) => Some(VarLifecycle {
                enabled,
                expires_at: None,
            }),
            _ => return Err(ProtocolError::BadBody),
        };
        out.push(VarEntry {
            repository,
            environment,
            name,
            secured,
            version,
            updated_at,
            format,
            file_name,
            file_size,
            lifecycle,
        });
    }
    cursor.finish().map_err(|_| ProtocolError::BadBody)?;
    Ok(VarListing { now, entries: out })
}

fn bad_body(_: ProtocolError) -> ProtocolError {
    ProtocolError::BadBody
}

/// What a successful `VAR_SET` reports back (ADR 0026): the format written, what
/// normalization changed and the warnings of the checks. It names no content, and no size or
/// line count: those of a secured Text value are never sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetSummary {
    /// The format of the version just written.
    pub format: ValueFormat,
    /// What normalization of a new Multiline value changed.
    pub normalized: Normalized,
    /// The warnings of the checks, in the order of [`Warning::ALL`].
    pub warnings: Vec<Warning>,
}

const NORMALIZED_CRLF: u8 = 1;
const NORMALIZED_BOM: u8 = 2;

impl SetSummary {
    /// The body of the answer: the format code, the normalization bits (1 CRLF, 2 byte order
    /// mark) and the warning bits (bit `i` is `Warning::ALL[i]`), one byte each.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let normalized = (u8::from(self.normalized.crlf) * NORMALIZED_CRLF)
            | (u8::from(self.normalized.bom) * NORMALIZED_BOM);
        let warnings = Warning::ALL
            .iter()
            .enumerate()
            .filter(|(_, w)| self.warnings.contains(w))
            .fold(0_u8, |bits, (i, _)| bits | (1 << i));
        vec![self.format.code(), normalized, warnings]
    }

    /// Decodes [`SetSummary::encode`]'s output.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for a wrong length, an unknown format code or an unknown bit.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let [format, normalized, warnings] = *body else {
            return Err(ProtocolError::BadBody);
        };
        let known_warnings = (1_u8 << Warning::ALL.len()) - 1;
        if normalized & !(NORMALIZED_CRLF | NORMALIZED_BOM) != 0 || warnings & !known_warnings != 0
        {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            format: ValueFormat::from_code(format).ok_or(ProtocolError::BadBody)?,
            normalized: Normalized {
                crlf: normalized & NORMALIZED_CRLF != 0,
                bom: normalized & NORMALIZED_BOM != 0,
            },
            warnings: Warning::ALL
                .iter()
                .enumerate()
                .filter(|(i, _)| warnings & (1 << i) != 0)
                .map(|(_, w)| *w)
                .collect(),
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use proptest::prelude::*;

    use seraf_store::Reminders;

    use super::*;

    fn secret(bytes: &[u8]) -> Secret {
        Zeroizing::new(bytes.to_vec())
    }

    /// A frame with a raw payload.
    fn frame(version: u8, op: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = b"SRFC".to_vec();
        f.push(version);
        f.push(op);
        f.extend_from_slice(&len.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// A frame whose payload is the given fields, correctly prefixed.
    fn fields_frame(op: u8, fields: &[&[u8]]) -> Vec<u8> {
        let mut payload = Vec::new();
        for f in fields {
            payload.extend_from_slice(&u16::try_from(f.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(f);
        }
        frame(VERSION, op, u32::try_from(payload.len()).unwrap(), &payload)
    }

    fn read(bytes: &[u8]) -> Result<Request, ProtocolError> {
        read_request(&mut &bytes[..])
    }

    fn all_requests() -> Vec<Request> {
        vec![
            Request::Status,
            Request::Seal,
            Request::CaInit,
            Request::CaShow,
            Request::Unseal(secret("şifre".as_bytes())),
            Request::Unseal(secret(&vec![b'a'; MAX_FIELD])),
            Request::Init {
                passphrase: secret(b"correct horse battery staple"),
                recovery_key: secret(b"recovery text stand-in"),
            },
            Request::Recover {
                recovery_key: secret(b"k"),
                new_passphrase: secret(&vec![b'p'; MAX_FIELD]),
            },
            Request::ChangePassphrase {
                current: secret(b"current stand-in"),
                new: secret(b"new stand-in"),
            },
            Request::RotateRecovery {
                passphrase: secret(b"pass stand-in"),
                new_recovery_key: secret(b"key stand-in"),
            },
            Request::RekeyPlan,
            Request::CaPlan(CaAction::Replace),
            Request::CaReplace {
                planned_ids: vec![1],
            },
            Request::CaReplace {
                planned_ids: vec![1, 2, 3],
            },
            Request::CaPlan(CaAction::Rotate),
            Request::CaPlan(CaAction::Activate),
            Request::CaRotate {
                planned_ids: vec![1],
            },
            Request::CaActivate {
                planned_ids: vec![1, 2],
            },
            Request::Rekey {
                passphrase: secret(b"pass stand-in"),
                new_passphrase: secret(b"new pass stand-in"),
                new_recovery_key: secret(b"key stand-in"),
            },
            Request::Backup {
                dir: None,
                staging: true,
            },
            Request::Backup {
                dir: Some(PathBuf::from("/backup")),
                staging: false,
            },
            Request::VarList(Selector::All),
            Request::VarList(Selector::Repository(RepositorySlug::new("myapp").unwrap())),
            Request::VarSet {
                target: Selector::Environment(
                    RepositorySlug::new("myapp").unwrap(),
                    EnvironmentName::new("production").unwrap(),
                ),
                name: VariableName::new("DB_PASSWORD").unwrap(),
                secured: SecuredChoice::Secured,
                create: true,
                lifecycle: LifecycleChange::default(),
                format: ValueFormat::Text,
                file_name: None,
                value: secret(b"value stand-in"),
            },
            Request::VarSet {
                target: Selector::Global,
                name: VariableName::new("DB_PASSWORD").unwrap(),
                secured: SecuredChoice::Keep,
                create: false,
                lifecycle: LifecycleChange {
                    enabled: Some(false),
                    expiry: ExpirySpec::At(1_805_378_400),
                    reminders: Some(Reminders::DEFAULT),
                },
                format: ValueFormat::Text,
                file_name: None,
                value: secret(b"value stand-in"),
            },
            Request::VarDelete {
                target: Selector::Global,
                name: VariableName::new("DB_PASSWORD").unwrap(),
            },
            Request::VarExpire {
                target: Selector::Repository(RepositorySlug::new("myapp").unwrap()),
                name: VariableName::new("DB_PASSWORD").unwrap(),
                change: LifecycleChange {
                    enabled: None,
                    expiry: ExpirySpec::Days(90),
                    reminders: None,
                },
            },
            Request::VarEnable {
                target: Selector::Global,
                name: VariableName::new("DB_PASSWORD").unwrap(),
                enable: false,
            },
            Request::Webhook(WebhookRequest::Show),
            Request::Webhook(WebhookRequest::Set {
                url: Zeroizing::new("https://hooks.example.com/stand-in-token".to_owned()),
                allow_internal: false,
            }),
            Request::Webhook(WebhookRequest::Set {
                url: Zeroizing::new("http://10.0.4.7:8080/x".to_owned()),
                allow_internal: true,
            }),
            Request::Webhook(WebhookRequest::Enable(true)),
            Request::Webhook(WebhookRequest::Enable(false)),
            Request::Webhook(WebhookRequest::Rotate),
            Request::Webhook(WebhookRequest::Test),
            Request::Webhook(WebhookRequest::Clear),
        ]
    }

    #[test]
    fn requests_roundtrip() {
        for req in all_requests() {
            let mut wire = Vec::new();
            write_request(&mut wire, &req).unwrap();
            assert_eq!(read(&wire).unwrap(), req);
        }
    }

    #[test]
    fn different_requests_are_not_equal() {
        let reqs = all_requests();
        for (i, a) in reqs.iter().enumerate() {
            for (j, b) in reqs.iter().enumerate() {
                assert_eq!(a == b, i == j, "{a:?} vs {b:?}");
            }
        }
        // Same variant, swapped fields.
        let a = Request::ChangePassphrase {
            current: secret(b"x"),
            new: secret(b"y"),
        };
        let b = Request::ChangePassphrase {
            current: secret(b"y"),
            new: secret(b"x"),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn the_wire_layout_is_what_the_docs_say() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::Recover {
                recovery_key: secret(b"ab"),
                new_passphrase: secret(b"c"),
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x0b\x05\x00\x00\x00\x07\x00\x02ab\x00\x01c");
    }

    #[test]
    fn writing_rejects_empty_and_over_long_fields() {
        let mut wire = Vec::new();
        for bad in [secret(b""), secret(&vec![0; MAX_FIELD + 1])] {
            let req = Request::Unseal(bad);
            assert!(matches!(
                write_request(&mut wire, &req),
                Err(ProtocolError::BadLength(_))
            ));
        }
        assert!(wire.is_empty(), "nothing is written for a bad request");
    }

    #[test]
    fn responses_roundtrip() {
        for status in [
            Status::Ok,
            Status::BadRequest,
            Status::Forbidden,
            Status::WrongPassphrase,
            Status::PassphraseRejected,
            Status::InvalidState,
            Status::Error,
            Status::WrongRecoveryKey,
            Status::NotFound,
            Status::Conflict,
        ] {
            for state in [
                WireState::Uninitialized,
                WireState::Sealed,
                WireState::Unsealed,
                WireState::Unknown,
            ] {
                for recovery in [
                    WireRecovery::NotReported,
                    WireRecovery::Missing,
                    WireRecovery::Present([0x18, 0xf6, 0x58, 0xb3]),
                    WireRecovery::Present([0; 4]),
                    WireRecovery::Damaged,
                ] {
                    let resp = Response::new(status, state, "mesaj").with_recovery(recovery);
                    let mut wire = Vec::new();
                    write_response(&mut wire, &resp).unwrap();
                    assert_eq!(wire.len(), RESPONSE_HEADER + "mesaj".len());
                    assert_eq!(read_response(&mut &wire[..]).unwrap(), resp);
                }
            }
        }
    }

    #[test]
    fn long_messages_are_truncated_on_a_character_boundary() {
        let resp = Response::new(Status::Error, WireState::Sealed, "ş".repeat(MAX_MESSAGE));
        let mut wire = Vec::new();
        write_response(&mut wire, &resp).unwrap();
        let back = read_response(&mut &wire[..]).unwrap();
        assert_eq!(back.message.len(), MAX_MESSAGE);
        assert!(back.message.chars().all(|c| c == 'ş'));
    }

    #[test]
    fn rejects_bad_magic_version_and_opcode() {
        assert!(matches!(
            read(b"XRFC\x05\x01\0\0\0\0"),
            Err(ProtocolError::BadMagic)
        ));
        assert!(matches!(
            read(&frame(1, 1, 0, b"")),
            Err(ProtocolError::BadVersion(1))
        ));
        assert!(matches!(
            read(&frame(2, 1, 0, b"")),
            Err(ProtocolError::BadVersion(2))
        ));
        // Versions 3 to 10 are no longer spoken, nor is one that does not exist yet.
        for old in [3, 4, 5, 6, 7, 8, 9, 10, 12] {
            assert!(matches!(
                read(&frame(old, 1, 0, b"")),
                Err(ProtocolError::BadVersion(v)) if v == old
            ));
        }
        for op in [0, 32, 51, 63, 67, 255] {
            assert!(matches!(
                read(&frame(VERSION, op, 0, b"")),
                Err(ProtocolError::BadOpcode(o)) if o == op
            ));
        }
    }

    #[test]
    fn a_version_1_response_is_refused() {
        let mut f = b"SRFC\x01".to_vec();
        // A version 1 header (11 bytes) padded to the v2 length, so the version is what fails.
        f.extend_from_slice(&[0, 2, 0, 0, 0, 0]);
        f.resize(RESPONSE_HEADER, 0);
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadVersion(1))
        ));
    }

    #[test]
    fn rejects_bad_lengths_without_reading_the_payload() {
        // STATUS, SEAL, CA_INIT and CA_SHOW take no payload.
        for op in [1, 4, 24, 25] {
            assert!(matches!(
                read(&frame(VERSION, op, 1, b"x")),
                Err(ProtocolError::BadLength(1))
            ));
        }
        // Everything else needs 3..=4096 bytes; nothing follows the header here,
        // so a read of the claimed payload would report Truncated instead.
        for op in [2, 3, 5, 6, 7] {
            for len in [0, 1, 2, u32::try_from(MAX_PAYLOAD + 1).unwrap(), u32::MAX] {
                assert!(
                    matches!(
                        read(&frame(VERSION, op, len, b"")),
                        Err(ProtocolError::BadLength(_))
                    ),
                    "op {op} len {len}"
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_fields() {
        let max = vec![b'a'; MAX_FIELD];
        let over = vec![b'a'; MAX_FIELD + 1];
        let bad_frames: Vec<(&str, Vec<u8>)> = vec![
            ("too few (init)", fields_frame(2, &[b"onlyone"])),
            ("too many (init)", fields_frame(2, &[b"a", b"b", b"c"])),
            ("too few (recover)", fields_frame(5, &[b"onlyone"])),
            ("too many (unseal)", fields_frame(3, &[b"a", b"b"])),
            ("zero length field", fields_frame(3, &[b"", b"abc"])),
            ("zero length second", fields_frame(2, &[b"abc", b""])),
            ("field over the limit", fields_frame(3, &[&over])),
            (
                "length claims more than is there",
                frame(VERSION, 3, 5, b"\x00\x09abc"),
            ),
            (
                "trailing bytes after the fields",
                frame(VERSION, 3, 6, b"\x00\x01a\xff\xff\xff"),
            ),
            ("one trailing byte", frame(VERSION, 3, 4, b"\x00\x01a\x00")),
            ("a lone length prefix", frame(VERSION, 2, 3, b"\x00\x01a")),
        ];
        for (what, wire) in bad_frames {
            assert!(
                matches!(read(&wire), Err(ProtocolError::BadFields)),
                "{what}"
            );
        }
        // The largest field is fine.
        assert!(read(&fields_frame(3, &[&max])).is_ok());
        assert!(ProtocolError::BadFields.is_framing());
    }

    #[test]
    fn rejects_truncated_frames() {
        assert!(matches!(read(b""), Err(ProtocolError::Truncated)));
        assert!(matches!(read(b"SRFC\x0b"), Err(ProtocolError::Truncated)));
        assert!(matches!(
            read(&frame(VERSION, 3, 10, b"short")),
            Err(ProtocolError::Truncated)
        ));
        assert!(!ProtocolError::Truncated.is_framing());
        assert!(ProtocolError::BadMagic.is_framing());
    }

    #[test]
    fn rejects_malformed_responses() {
        let build = |status: u8, state: u8, rec: u8, id: [u8; 4], len: u32, msg: &[u8]| {
            let mut f = b"SRFC\x0b".to_vec();
            f.extend_from_slice(&[status, state, rec]);
            f.extend_from_slice(&id);
            f.extend_from_slice(&len.to_be_bytes());
            f.extend_from_slice(&0_u32.to_be_bytes());
            f.extend_from_slice(msg);
            read_response(&mut &f[..])
        };
        let zero = [0; 4];
        assert!(build(0, 2, 0, zero, 2, b"hi").is_ok());
        assert!(build(7, 2, 1, zero, 0, b"").is_ok());
        assert!(build(8, 2, 0, zero, 0, b"").is_ok());
        assert!(build(9, 2, 0, zero, 0, b"").is_ok());
        assert!(matches!(
            build(11, 2, 0, zero, 0, b""),
            Err(ProtocolError::BadCode)
        ));
        assert!(matches!(
            build(0, 3, 0, zero, 0, b""),
            Err(ProtocolError::BadCode)
        ));
        // Recovery code 4 is unknown.
        assert!(matches!(
            build(0, 2, 4, zero, 0, b""),
            Err(ProtocolError::BadCode)
        ));
        // A nonzero id with a code other than 2.
        for code in [0, 1, 3] {
            assert!(matches!(
                build(0, 2, code, [0, 0, 0, 1], 0, b""),
                Err(ProtocolError::BadCode)
            ));
        }
        assert!(matches!(
            build(0, 2, 0, zero, 1025, b""),
            Err(ProtocolError::BadLength(1025))
        ));
        assert!(matches!(
            build(0, 2, 0, zero, 1, &[0xff]),
            Err(ProtocolError::BadMessage)
        ));
        assert!(matches!(
            build(0, 2, 0, zero, 5, b"ab"),
            Err(ProtocolError::Truncated)
        ));
    }

    #[test]
    fn a_response_body_roundtrips_and_has_a_limit() {
        let body = vec![7_u8; 1000];
        let resp = Response::new(Status::Ok, WireState::Unsealed, "2 variables")
            .with_body(body.clone())
            .with_recovery(WireRecovery::Missing);
        let mut wire = Vec::new();
        write_response(&mut wire, &resp).unwrap();
        assert_eq!(wire.len(), RESPONSE_HEADER + "2 variables".len() + 1000);
        let back = read_response(&mut &wire[..]).unwrap();
        assert_eq!(back, resp);
        assert!(back.body.as_slice() == body.as_slice());

        // The largest body is fine; one byte more is refused when writing, and nothing is written.
        let max = Response::new(Status::Ok, WireState::Unsealed, "").with_body(vec![1; MAX_BODY]);
        let mut wire = Vec::new();
        write_response(&mut wire, &max).unwrap();
        assert_eq!(read_response(&mut &wire[..]).unwrap().body.len(), MAX_BODY);
        let over =
            Response::new(Status::Ok, WireState::Unsealed, "").with_body(vec![1; MAX_BODY + 1]);
        let mut sink = Vec::new();
        assert!(matches!(
            write_response(&mut sink, &over),
            Err(ProtocolError::BadLength(_))
        ));
        assert!(sink.is_empty());

        // A header that claims too much is refused before anything is allocated or read.
        let mut f = b"SRFC\x0b\x00\x02\x00\0\0\0\0\0\0\0\0".to_vec();
        f.extend_from_slice(&u32::try_from(MAX_BODY + 1).unwrap().to_be_bytes());
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadLength(n)) if n == MAX_BODY + 1
        ));
        // A body shorter than it claims is a truncated frame.
        let f = b"SRFC\x0b\x00\x02\x00\0\0\0\0\0\0\0\0\0\0\0\x05ab".to_vec();
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::Truncated)
        ));
    }

    #[test]
    fn a_version_2_response_is_refused() {
        let mut f = b"SRFC\x02\x00\x02\x00\0\0\0\0\0\0\0\0".to_vec();
        f.resize(RESPONSE_HEADER, 0);
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadVersion(2))
        ));
    }

    #[test]
    fn the_rekey_requests_have_their_own_opcodes_and_layout() {
        let mut wire = Vec::new();
        write_request(&mut wire, &Request::RekeyPlan).unwrap();
        assert_eq!(wire, b"SRFC\x0b\x21\x00\x00\x00\x00");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::Rekey {
                passphrase: secret(b"ab"),
                new_passphrase: secret(b"c"),
                new_recovery_key: secret(b"de"),
            },
        )
        .unwrap();
        assert_eq!(
            wire,
            b"SRFC\x0b\x22\x00\x00\x00\x0b\x00\x02ab\x00\x01c\x00\x02de"
        );
        // 32 is reserved for another request: it is not a rekey and not served here.
        assert!(matches!(
            read(&frame(VERSION, 32, 0, b"")),
            Err(ProtocolError::BadOpcode(32))
        ));
        assert!(matches!(
            read(&frame(5, OP_REKEY_PLAN, 0, b"")),
            Err(ProtocolError::BadVersion(5))
        ));
    }

    #[test]
    fn malformed_rekey_requests_are_refused() {
        // A plan takes no payload.
        assert!(matches!(
            read(&frame(VERSION, OP_REKEY_PLAN, 1, b"x")),
            Err(ProtocolError::BadLength(1))
        ));
        // Two fields, an empty field and a trailing byte are not a rekey.
        for payload in [
            &b"\x00\x01a\x00\x01b"[..],
            b"\x00\x01a\x00\x00\x00\x01c",
            b"\x00\x01a\x00\x01b\x00\x01cX",
            b"\x00\x01a\x00\x01b\x00\x09c",
        ] {
            let len = u32::try_from(payload.len()).unwrap();
            assert!(
                read(&frame(VERSION, OP_REKEY, len, payload)).is_err(),
                "{payload:?}"
            );
        }
        let len = u32::try_from(MAX_PAYLOAD + 1).unwrap();
        assert!(matches!(
            read(&frame(VERSION, OP_REKEY, len, b"")),
            Err(ProtocolError::BadLength(_))
        ));
    }

    #[test]
    fn the_backup_request_has_its_own_opcode_and_layout() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::Backup {
                dir: None,
                staging: true,
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x0b\x23\x00\x00\x00\x01\x01");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::Backup {
                dir: Some(PathBuf::from("/backup")),
                staging: false,
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x0b\x23\x00\x00\x00\x08\x00/backup");
        let longest = PathBuf::from(format!("/{}", "d".repeat(MAX_FIELD - 1)));
        let req = Request::Backup {
            dir: Some(longest),
            staging: false,
        };
        let mut wire = Vec::new();
        write_request(&mut wire, &req).unwrap();
        assert_eq!(read(&wire).unwrap(), req);
    }

    #[test]
    fn malformed_backup_requests_are_refused() {
        // Nothing is written for a request that cannot be valid.
        for req in [
            Request::Backup {
                dir: None,
                staging: false,
            },
            Request::Backup {
                dir: Some(PathBuf::from("/backup")),
                staging: true,
            },
            Request::Backup {
                dir: Some(PathBuf::from("relative")),
                staging: false,
            },
            Request::Backup {
                dir: Some(PathBuf::from("")),
                staging: false,
            },
            Request::Backup {
                dir: Some(PathBuf::from("/a\0b")),
                staging: false,
            },
        ] {
            let mut wire = Vec::new();
            assert!(write_request(&mut wire, &req).is_err(), "{req:?}");
            assert!(wire.is_empty());
        }
        let mut wire = Vec::new();
        let long = PathBuf::from(format!("/{}", "d".repeat(MAX_FIELD)));
        assert!(matches!(
            write_request(
                &mut wire,
                &Request::Backup {
                    dir: Some(long),
                    staging: false
                }
            ),
            Err(ProtocolError::BadLength(_))
        ));
        // On the wire: no payload, an unknown flag, staging with a path, a path with no
        // flag cleared, a relative path, a NUL, and an oversized payload.
        for payload in [
            &b""[..],
            b"\x02",
            b"\x03/x",
            b"\x01/x",
            b"\x00",
            b"\x00relative",
            b"\x00/a\0b",
        ] {
            let len = u32::try_from(payload.len()).unwrap();
            assert!(
                read(&frame(VERSION, OP_BACKUP, len, payload)).is_err(),
                "{payload:?}"
            );
        }
        let len = u32::try_from(MAX_BACKUP + 1).unwrap();
        assert!(matches!(
            read(&frame(VERSION, OP_BACKUP, len, b"")),
            Err(ProtocolError::BadLength(_))
        ));
    }

    #[test]
    fn the_webhook_requests_have_their_own_opcodes_and_layout() {
        let wire = |req: &WebhookRequest| {
            let mut wire = Vec::new();
            write_request(&mut wire, &Request::Webhook(req.clone())).unwrap();
            wire
        };
        assert_eq!(wire(&WebhookRequest::Show), b"SRFC\x0b\x2a\x00\x00\x00\x00");
        assert_eq!(
            wire(&WebhookRequest::Set {
                url: Zeroizing::new("https://a.b/c".to_owned()),
                allow_internal: true,
            }),
            b"SRFC\x0b\x2b\x00\x00\x00\x0e\x01https://a.b/c"
        );
        assert_eq!(
            wire(&WebhookRequest::Enable(true)),
            b"SRFC\x0b\x2c\x00\x00\x00\x01\x01"
        );
        assert_eq!(
            wire(&WebhookRequest::Rotate),
            b"SRFC\x0b\x2d\x00\x00\x00\x00"
        );
        assert_eq!(wire(&WebhookRequest::Test), b"SRFC\x0b\x2e\x00\x00\x00\x00");
        assert_eq!(
            wire(&WebhookRequest::Clear),
            b"SRFC\x0b\x2f\x00\x00\x00\x00"
        );
        // 51 is not served.
        assert!(matches!(
            read(&frame(VERSION, 51, 0, b"")),
            Err(ProtocolError::BadOpcode(51))
        ));
        // Payload rules: no payload where none is defined, a flag of 0 or 1, 1 to 2048 bytes
        // of URL, valid UTF-8.
        for (op, payload) in [
            (OP_WEBHOOK_SHOW, &b"x"[..]),
            (OP_WEBHOOK_ROTATE, b"x"),
            (OP_WEBHOOK_TEST, b"x"),
            (OP_WEBHOOK_CLEAR, b"x"),
            (OP_WEBHOOK_ENABLE, b""),
            (OP_WEBHOOK_ENABLE, b"\x02"),
            (OP_WEBHOOK_ENABLE, b"\x01\x01"),
            (OP_WEBHOOK_SET, b""),
            (OP_WEBHOOK_SET, b"\x00"),
            (OP_WEBHOOK_SET, b"\x02https://a.b/"),
            (OP_WEBHOOK_SET, b"\x00\xff\xfe"),
        ] {
            assert!(
                read(&frame(
                    VERSION,
                    op,
                    u32::try_from(payload.len()).unwrap(),
                    payload
                ))
                .is_err(),
                "{op} {payload:?}"
            );
        }
        let long = Zeroizing::new(format!("https://a.b/{}", "a".repeat(2048)));
        assert!(matches!(
            write_request(
                &mut Vec::new(),
                &Request::Webhook(WebhookRequest::Set {
                    url: long,
                    allow_internal: false
                })
            ),
            Err(ProtocolError::BadLength(_))
        ));
        let mut max = vec![0_u8];
        max.extend(std::iter::repeat_n(b'a', 2048));
        assert!(
            read(&frame(
                VERSION,
                OP_WEBHOOK_SET,
                u32::try_from(max.len()).unwrap(),
                &max
            ))
            .is_ok()
        );
        max.push(b'a');
        assert!(
            read(&frame(
                VERSION,
                OP_WEBHOOK_SET,
                u32::try_from(max.len()).unwrap(),
                &max
            ))
            .is_err()
        );
        // The URL is never shown by `Debug`.
        let text = format!(
            "{:?}",
            Request::Webhook(WebhookRequest::Set {
                url: Zeroizing::new("https://a.b/stand-in-token".to_owned()),
                allow_internal: false,
            })
        );
        assert_eq!(text, "Request::Webhook([REDACTED])");
    }

    #[test]
    fn the_ca_requests_have_their_own_opcodes_and_layout() {
        // Opcodes 36 to 39 (ADR 0023); 32 stays reserved.
        let mut wire = Vec::new();
        write_request(&mut wire, &Request::CaPlan(CaAction::Replace)).unwrap();
        assert_eq!(wire, b"SRFC\x0b\x24\x00\x00\x00\x01\x03");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::CaReplace {
                planned_ids: vec![1, 258],
            },
        )
        .unwrap();
        assert_eq!(
            wire,
            b"SRFC\x0b\x25\x00\x00\x00\x09\x02\x00\x00\x00\x01\x00\x00\x01\x02"
        );
        // The rollover: the same payload as the replace, its own opcodes, and the plan
        // actions 1 (rotate) and 2 (activate).
        let mut wire = Vec::new();
        write_request(&mut wire, &Request::CaPlan(CaAction::Rotate)).unwrap();
        assert_eq!(wire, b"SRFC\x0b\x24\x00\x00\x00\x01\x01");
        let mut wire = Vec::new();
        write_request(&mut wire, &Request::CaPlan(CaAction::Activate)).unwrap();
        assert_eq!(wire, b"SRFC\x0b\x24\x00\x00\x00\x01\x02");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::CaRotate {
                planned_ids: vec![1],
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x0b\x26\x00\x00\x00\x05\x01\x00\x00\x00\x01");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::CaActivate {
                planned_ids: vec![1, 2],
            },
        )
        .unwrap();
        assert_eq!(
            wire,
            b"SRFC\x0b\x27\x00\x00\x00\x09\x02\x00\x00\x00\x01\x00\x00\x00\x02"
        );
        assert_eq!(
            read(&wire).unwrap(),
            Request::CaActivate {
                planned_ids: vec![1, 2]
            }
        );
        assert_ne!(
            Request::CaRotate {
                planned_ids: vec![1]
            },
            Request::CaActivate {
                planned_ids: vec![1]
            }
        );
        assert!(matches!(
            read(&frame(VERSION, 32, 0, b"")),
            Err(ProtocolError::BadOpcode(32))
        ));
        for op in [OP_CA_ROTATE, OP_CA_ACTIVATE] {
            assert!(matches!(
                read(&frame(7, op, 5, b"\x01\0\0\0\x01")),
                Err(ProtocolError::BadVersion(7))
            ));
        }
        // A version 7 client (the control protocol before the variable lifecycle) is refused
        // with the version, so its command prints the "use the same version" advice.
        assert!(matches!(
            read(&frame(7, OP_CA_PLAN, 1, b"\x03")),
            Err(ProtocolError::BadVersion(7))
        ));
        assert!(matches!(
            read(&frame(7, OP_CA_REPLACE, 5, b"\x01\0\0\0\x01")),
            Err(ProtocolError::BadVersion(7))
        ));
    }

    #[test]
    fn malformed_ca_requests_are_refused() {
        // CA_PLAN: 1, 2 and 3 are the actions and every other byte is refused; no payload and
        // a long payload are length errors.
        for payload in [&b"\x00"[..], b"\x04", b"\xff"] {
            assert!(matches!(
                read(&frame(VERSION, OP_CA_PLAN, 1, payload)),
                Err(ProtocolError::BadFields)
            ));
        }
        for (len, payload) in [(0_u32, &b""[..]), (2, b"\x03\x03")] {
            assert!(matches!(
                read(&frame(VERSION, OP_CA_PLAN, len, payload)),
                Err(ProtocolError::BadLength(_))
            ));
        }
        // CA_REPLACE, CA_ROTATE and CA_ACTIVATE: a count of zero, a count that does not
        // match the bytes, trailing bytes, a short id, and too many ids.
        let mut seventeen = vec![17_u8];
        seventeen.extend_from_slice(&[0, 0, 0, 1].repeat(17));
        for op in [OP_CA_REPLACE, OP_CA_ROTATE, OP_CA_ACTIVATE] {
            for payload in [
                &b"\x00\0\0\0\x01"[..],
                b"\x02\0\0\0\x01",
                b"\x01\0\0\0\x01\0",
                b"\x01\0\0\x01",
                &seventeen,
            ] {
                let len = u32::try_from(payload.len()).unwrap();
                assert!(
                    read(&frame(VERSION, op, len, payload)).is_err(),
                    "{op} {payload:?}"
                );
            }
            for len in [0_u32, 4, u32::try_from(MAX_CA_REPLACE + 1).unwrap()] {
                assert!(matches!(
                    read(&frame(VERSION, op, len, b"")),
                    Err(ProtocolError::BadLength(_))
                ));
            }
        }
        // The writer refuses what the reader would.
        let makers: [fn(Vec<u32>) -> Request; 3] = [
            |planned_ids| Request::CaReplace { planned_ids },
            |planned_ids| Request::CaRotate { planned_ids },
            |planned_ids| Request::CaActivate { planned_ids },
        ];
        for make in makers {
            for ids in [vec![], (1..=17).collect::<Vec<u32>>()] {
                let mut wire = Vec::new();
                assert!(matches!(
                    write_request(&mut wire, &make(ids)),
                    Err(ProtocolError::BadFields)
                ));
                assert!(wire.is_empty());
            }
            // 16 ids are the most.
            let max: Vec<u32> = (1..=16).collect();
            let mut wire = Vec::new();
            write_request(&mut wire, &make(max.clone())).unwrap();
            assert_eq!(read(&wire).unwrap(), make(max));
        }
    }

    #[test]
    fn request_debug_is_redacted() {
        for req in all_requests() {
            let text = format!("{req:?}");
            assert!(!text.contains("stand-in"), "{text}");
            assert!(!text.contains("correct horse"), "{text}");
            assert!(!text.contains("104"), "{text}");
            if !matches!(
                req,
                Request::Status
                    | Request::Seal
                    | Request::CaInit
                    | Request::CaShow
                    | Request::RekeyPlan
                    | Request::CaPlan(_)
                    | Request::CaReplace { .. }
                    | Request::CaRotate { .. }
                    | Request::CaActivate { .. }
                    | Request::Backup { .. }
                    | Request::VarList(_)
                    | Request::VarDelete { .. }
                    | Request::VarExpire { .. }
                    | Request::VarEnable { .. }
            ) {
                assert!(text.contains("REDACTED"), "{text}");
            }
        }
    }

    // ---- Variable requests (opcodes 8 to 10) ----

    fn slug(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn env(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn vname(s: &str) -> VariableName {
        VariableName::new(s).unwrap()
    }

    /// A lifecycle block that changes nothing: no switch, no expiry, the reminders kept.
    const KEEP: &[u8] = b"\x00\x00\0\0\0\0\0\0\0\0\xff";
    /// The format block of a Text value without a file name.
    const TEXT_BLOCK: &[u8] = b"\x01\x00";

    fn all_selectors() -> Vec<Selector> {
        vec![
            Selector::All,
            Selector::Global,
            Selector::Repository(slug("myapp")),
            Selector::Environment(slug("myapp"), env("production")),
            Selector::Environment(
                slug(&"r".repeat(MAX_SLUG_LEN)),
                env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
            ),
        ]
    }

    fn set_req(target: Selector, secured: SecuredChoice, create: bool, value: &[u8]) -> Request {
        Request::VarSet {
            target,
            name: vname("DB_PASSWORD"),
            secured,
            create,
            lifecycle: LifecycleChange::default(),
            format: ValueFormat::Text,
            file_name: None,
            value: secret(value),
        }
    }

    fn roundtrip(req: &Request) -> Request {
        let mut wire = Vec::new();
        write_request(&mut wire, req).unwrap();
        read(&wire).unwrap()
    }

    #[test]
    fn variable_requests_roundtrip_for_every_selector_and_flag() {
        for selector in all_selectors() {
            let req = Request::VarList(selector.clone());
            assert_eq!(roundtrip(&req), req);
            if selector == Selector::All {
                continue;
            }
            let req = Request::VarDelete {
                target: selector.clone(),
                name: vname(&"N".repeat(MAX_NAME_LEN)),
            };
            assert_eq!(roundtrip(&req), req);
            for secured in [
                SecuredChoice::Keep,
                SecuredChoice::Secured,
                SecuredChoice::Plain,
            ] {
                for create in [false, true] {
                    if create && selector == Selector::Global {
                        continue;
                    }
                    for value in [&b""[..], b"x", "şifre\n🔑".as_bytes()] {
                        let req = set_req(selector.clone(), secured, create, value);
                        assert_eq!(roundtrip(&req), req);
                    }
                }
            }
        }
    }

    #[test]
    fn the_largest_and_the_empty_value_roundtrip() {
        for len in [0, MAX_VALUE_LEN] {
            let req = set_req(
                Selector::Environment(
                    slug(&"r".repeat(MAX_SLUG_LEN)),
                    env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
                ),
                SecuredChoice::Keep,
                true,
                &vec![b'v'; len],
            );
            let Request::VarSet { name, .. } = &req else {
                unreachable!()
            };
            assert_eq!(name.as_str(), "DB_PASSWORD");
            assert_eq!(roundtrip(&req), req);
        }
        // Names at their maximum length, with the largest value: the largest frame.
        let req = Request::VarSet {
            target: Selector::Environment(
                slug(&"r".repeat(MAX_SLUG_LEN)),
                env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
            ),
            name: vname(&"N".repeat(MAX_NAME_LEN)),
            secured: SecuredChoice::Plain,
            create: true,
            lifecycle: LifecycleChange::default(),
            format: ValueFormat::File,
            // The longest name the framing carries; the daemon refuses one over 128 bytes.
            file_name: Some("f".repeat(MAX_FILE_NAME_WIRE)),
            value: secret(&vec![b'v'; MAX_VALUE_LEN]),
        };
        let mut wire = Vec::new();
        write_request(&mut wire, &req).unwrap();
        assert_eq!(wire.len(), REQUEST_HEADER + MAX_SET_PAYLOAD);
        assert_eq!(MAX_SET_PAYLOAD, 66_129);
        assert_eq!(read(&wire).unwrap(), req);
    }

    #[test]
    fn a_set_frame_is_byte_exact() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::VarSet {
                target: Selector::Environment(slug("app"), env("prod")),
                name: vname("KEY"),
                secured: SecuredChoice::Secured,
                create: true,
                lifecycle: LifecycleChange {
                    enabled: Some(false),
                    expiry: ExpirySpec::At(0x0102_0304_0506_0708),
                    reminders: Some(Reminders::DEFAULT),
                },
                format: ValueFormat::Text,
                file_name: None,
                value: secret(b"abc"),
            },
        )
        .unwrap();
        let mut want = b"SRFC\x0b\x09".to_vec();
        // kind 3, repo "app", env "prod", name "KEY", flags secured|create, then the lifecycle
        // block (disable, a time, the time, reminders 30, 7 and 1), then the format block (Text,
        // no file name), then the value.
        let payload =
            b"\x03\x03app\x04prod\x03KEY\x05\x02\x03\x01\x02\x03\x04\x05\x06\x07\x08\x15\x01\x00abc";
        want.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        want.extend_from_slice(payload);
        assert_eq!(wire, want);

        let mut wire = Vec::new();
        write_request(&mut wire, &Request::VarList(Selector::All)).unwrap();
        assert_eq!(wire, b"SRFC\x0b\x08\x00\x00\x00\x03\x00\x00\x00");
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::VarDelete {
                target: Selector::Global,
                name: vname("K"),
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x0b\x0a\x00\x00\x00\x05\x01\x00\x00\x01K");
    }

    #[test]
    fn variable_payload_limits_are_per_opcode_and_checked_before_reading() {
        let too_big = |op: u8, max: usize| {
            for len in [0_usize, 1, 2, max + 1, MAX_SET_PAYLOAD * 2] {
                let len = u32::try_from(len).unwrap();
                let ok = match op {
                    OP_VAR_LIST => (3..=MAX_LIST_PAYLOAD).contains(&usize::try_from(len).unwrap()),
                    OP_VAR_SET => {
                        (MIN_SET_PAYLOAD..=MAX_SET_PAYLOAD).contains(&usize::try_from(len).unwrap())
                    }
                    OP_VAR_EXPIRE => (MIN_EXPIRE_PAYLOAD..=MAX_EXPIRE_PAYLOAD)
                        .contains(&usize::try_from(len).unwrap()),
                    OP_VAR_ENABLE => (MIN_ENABLE_PAYLOAD..=MAX_ENABLE_PAYLOAD)
                        .contains(&usize::try_from(len).unwrap()),
                    _ => (MIN_DELETE_PAYLOAD..=MAX_DELETE_PAYLOAD)
                        .contains(&usize::try_from(len).unwrap()),
                };
                if ok {
                    continue;
                }
                // Nothing follows the header, so reading the payload would say Truncated.
                assert!(
                    matches!(
                        read(&frame(VERSION, op, len, b"")),
                        Err(ProtocolError::BadLength(_))
                    ),
                    "op {op} len {len}"
                );
            }
        };
        too_big(OP_VAR_LIST, MAX_LIST_PAYLOAD);
        too_big(OP_VAR_SET, MAX_SET_PAYLOAD);
        too_big(OP_VAR_DELETE, MAX_DELETE_PAYLOAD);
        too_big(OP_VAR_EXPIRE, MAX_EXPIRE_PAYLOAD);
        too_big(OP_VAR_ENABLE, MAX_ENABLE_PAYLOAD);
        assert_eq!(MAX_LIST_PAYLOAD, 195);
        assert_eq!(MAX_DELETE_PAYLOAD, 324);
        assert_eq!(MAX_EXPIRE_PAYLOAD, 335);
        assert_eq!(MAX_ENABLE_PAYLOAD, 325);
        // The old opcodes keep their small limit: a set-sized payload is refused for them.
        let len = u32::try_from(MAX_PAYLOAD + 1).unwrap();
        for op in [2, 3, 5, 6, 7] {
            assert!(matches!(
                read(&frame(VERSION, op, len, b"")),
                Err(ProtocolError::BadLength(_))
            ));
        }
    }

    #[test]
    fn malformed_variable_payloads_are_refused() {
        let mut ok_set = b"\x01\x00\x00\x01K\x01".to_vec();
        ok_set.extend_from_slice(KEEP);
        ok_set.extend_from_slice(TEXT_BLOCK);
        ok_set.push(b'v');
        assert!(
            read(&frame(
                VERSION,
                OP_VAR_SET,
                u32::try_from(ok_set.len()).unwrap(),
                &ok_set
            ))
            .is_ok()
        );
        let mut long_name = vec![1_u8, 0, 0, 129];
        long_name.extend_from_slice(&[b'N'; 129]);
        long_name.push(0);
        let cases: Vec<(&str, u8, Vec<u8>)> = vec![
            (
                "set with kind 0",
                OP_VAR_SET,
                b"\x00\x00\x00\x01K\x01v".to_vec(),
            ),
            (
                "set with kind 4",
                OP_VAR_SET,
                b"\x04\x00\x00\x01K\x01v".to_vec(),
            ),
            (
                "delete with kind 0",
                OP_VAR_DELETE,
                b"\x00\x00\x00\x01K".to_vec(),
            ),
            (
                "global naming a repository",
                OP_VAR_SET,
                b"\x01\x01r\x00\x01K\x01v".to_vec(),
            ),
            (
                "global naming an environment",
                OP_VAR_SET,
                b"\x01\x00\x01e\x01K\x01v".to_vec(),
            ),
            (
                "list all naming a repository",
                OP_VAR_LIST,
                b"\x00\x01r\x00".to_vec(),
            ),
            (
                "repository without a name",
                OP_VAR_SET,
                b"\x02\x00\x00\x01K\x01v".to_vec(),
            ),
            (
                "repository naming an environment",
                OP_VAR_SET,
                b"\x02\x01r\x01e\x01K\x01v".to_vec(),
            ),
            (
                "environment without an environment",
                OP_VAR_SET,
                b"\x03\x01r\x00\x01K\x01v".to_vec(),
            ),
            (
                "environment without a repository",
                OP_VAR_SET,
                b"\x03\x00\x01e\x01K\x01v".to_vec(),
            ),
            (
                "lp8 past the end",
                OP_VAR_SET,
                b"\x01\x00\x00\x09K\x01v".to_vec(),
            ),
            (
                "lp8 past the end (selector)",
                OP_VAR_LIST,
                b"\x02\x09r\x00".to_vec(),
            ),
            (
                "invalid repository",
                OP_VAR_LIST,
                b"\x02\x02-r\x00".to_vec(),
            ),
            (
                "invalid environment",
                OP_VAR_LIST,
                b"\x03\x01r\x02a!".to_vec(),
            ),
            (
                "invalid name",
                OP_VAR_SET,
                b"\x01\x00\x00\x021K\x00".to_vec(),
            ),
            ("empty name", OP_VAR_DELETE, b"\x01\x00\x00\x00x".to_vec()),
            (
                "non-UTF-8 name",
                OP_VAR_DELETE,
                b"\x01\x00\x00\x02\xff\xfe".to_vec(),
            ),
            (
                "unknown flag bit",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K\x08v".to_vec(),
            ),
            (
                "both choice bits",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K\x03v".to_vec(),
            ),
            (
                "create with global",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K\x04v".to_vec(),
            ),
            (
                "set without flags",
                OP_VAR_SET,
                b"\x01\x00\x00\x01K".to_vec(),
            ),
            (
                "trailing bytes (list)",
                OP_VAR_LIST,
                b"\x01\x00\x00\x00".to_vec(),
            ),
            (
                "trailing bytes (delete)",
                OP_VAR_DELETE,
                b"\x01\x00\x00\x01K\x00".to_vec(),
            ),
            ("name over the limit", OP_VAR_SET, long_name),
        ];
        for (what, op, mut payload) in cases {
            // The cases are written without the lifecycle block, which sits between the
            // flags and the one-byte value `v`.
            if op == OP_VAR_SET && payload.last() == Some(&b'v') {
                payload.pop();
                payload.extend_from_slice(KEEP);
                payload.extend_from_slice(TEXT_BLOCK);
                payload.push(b'v');
            }
            let wire = frame(VERSION, op, u32::try_from(payload.len()).unwrap(), &payload);
            let err = read(&wire).unwrap_err();
            assert!(
                matches!(err, ProtocolError::BadFields | ProtocolError::BadLength(_)),
                "{what}: {err:?}"
            );
            assert!(err.is_framing(), "{what}");
        }
    }

    #[test]
    fn writing_refuses_what_the_reader_would() {
        let mut sink = Vec::new();
        for req in [
            set_req(Selector::All, SecuredChoice::Keep, false, b"v"),
            set_req(Selector::Global, SecuredChoice::Keep, true, b"v"),
            Request::VarDelete {
                target: Selector::All,
                name: vname("K"),
            },
            set_req(
                Selector::Global,
                SecuredChoice::Keep,
                false,
                &vec![b'v'; MAX_VALUE_LEN + 1],
            ),
        ] {
            assert!(write_request(&mut sink, &req).is_err());
        }
        assert!(sink.is_empty());
    }

    #[test]
    fn a_value_is_never_in_debug_output() {
        let marker = "zq-marker-91c4e7";
        let req = set_req(
            Selector::Global,
            SecuredChoice::Keep,
            false,
            marker.as_bytes(),
        );
        let text = format!("{req:?}");
        assert!(!text.contains(marker) && !text.contains("zq"));
        assert!(text.contains("REDACTED"));
        // A frame with the value does not show it in the error of a bad frame either.
        let err = read(&frame(VERSION, OP_VAR_SET, 4, b"\x09\x00\x00\x00")).unwrap_err();
        assert!(!err.to_string().contains(marker));
    }

    #[test]
    fn different_variable_requests_are_not_equal() {
        let a = set_req(Selector::Global, SecuredChoice::Keep, false, b"v");
        for b in [
            set_req(Selector::Global, SecuredChoice::Secured, false, b"v"),
            set_req(Selector::Global, SecuredChoice::Keep, false, b"w"),
            set_req(
                Selector::Repository(slug("r")),
                SecuredChoice::Keep,
                false,
                b"v",
            ),
            set_req(
                Selector::Repository(slug("r")),
                SecuredChoice::Keep,
                true,
                b"v",
            ),
            Request::VarList(Selector::Global),
            Request::VarDelete {
                target: Selector::Global,
                name: vname("DB_PASSWORD"),
            },
            Request::Status,
        ] {
            assert_ne!(a, b);
        }
        assert_ne!(
            Request::VarList(Selector::Global),
            Request::VarList(Selector::All)
        );
    }

    fn entry(repo: Option<&str>, env_name: Option<&str>, name: &str) -> VarEntry {
        VarEntry {
            repository: repo.map(slug),
            environment: env_name.map(env),
            name: vname(name),
            secured: name.len().is_multiple_of(2),
            version: 7,
            updated_at: 1_797_424_496,
            format: ValueFormat::Text,
            file_name: None,
            file_size: None,
            lifecycle: Some(VarLifecycle {
                enabled: true,
                expires_at: None,
            }),
        }
    }

    #[test]
    fn the_listing_codec_roundtrips() {
        let entries = vec![
            entry(None, None, "G"),
            entry(Some("myapp"), None, "AB"),
            entry(Some("myapp"), Some("production"), "ABC"),
            VarEntry {
                version: u32::MAX,
                updated_at: -5,
                ..entry(
                    Some(&"r".repeat(MAX_SLUG_LEN)),
                    None,
                    &"N".repeat(MAX_NAME_LEN),
                )
            },
        ];
        let body = encode_list(&entries, 1_797_424_496).unwrap();
        let listing = decode_list(&body).unwrap();
        assert_eq!(listing.entries, entries);
        assert_eq!(listing.now, 1_797_424_496);
        let empty = decode_list(&encode_list(&[], -3).unwrap()).unwrap();
        assert_eq!((empty.now, empty.entries), (-3, vec![]));
        // An environment without a repository cannot be encoded.
        let bad = VarEntry {
            repository: None,
            ..entry(None, Some("e"), "K")
        };
        assert!(matches!(
            encode_list(&[bad], 0),
            Err(ProtocolError::BadBody)
        ));
    }

    #[test]
    fn malformed_listings_are_refused() {
        let good = encode_list(&[entry(Some("r"), Some("e"), "KEY")], 5).unwrap();
        assert!(decode_list(&good).is_ok());
        // The count and the daemon's time come first, so the first entry starts at 12.
        const AT: usize = 12;
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("short count", vec![0, 0]),
            ("no time", vec![0, 0, 0, 0, 0, 0]),
            ("trailing byte", [good.clone(), vec![0]].concat()),
            ("truncated", good[..good.len() - 1].to_vec()),
            (
                "count too large for the body",
                [
                    &[0, 0, 0, 2][..],
                    &[0; 8],
                    &[1, 0, 0, 1, b'K', 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                ]
                .concat(),
            ),
            ("huge count", vec![0xff, 0xff, 0xff, 0xff]),
        ];
        let mut e = good.clone();
        // Secured byte 2: after the header, kind (1), r (2), e (2) and the name (4).
        e[AT + 1 + 2 + 2 + 4] = 2;
        cases.push(("secured byte 2", e));
        let mut e = good.clone();
        e[AT] = 0; // kind 0 is not an entry kind
        cases.push(("kind 0", e));
        let mut e = good.clone();
        e[AT] = 4;
        cases.push(("kind 4", e));
        let mut e = good.clone();
        e[AT + 2] = b'!'; // an invalid repository
        cases.push(("invalid repository", e));
        // The lifecycle is the last 11 bytes: known, enabled, expiry flag, expiry.
        let tail = good.len() - 11;
        for (what, at, value) in [
            ("known byte 2", tail, 2),
            ("enabled byte 2", tail + 1, 2),
            ("expiry flag 2", tail + 2, 2),
            // Fields set although the lifecycle is not known.
            ("unknown with enabled", tail, 0),
            // An expiry time without its flag.
            ("expiry without flag", tail + 10, 1),
        ] {
            let mut e = good.clone();
            e[at] = value;
            cases.push((what, e));
        }
        for (what, body) in cases {
            assert!(
                matches!(decode_list(&body), Err(ProtocolError::BadBody)),
                "{what}"
            );
        }
        assert!(!ProtocolError::BadBody.is_framing() || ProtocolError::BadBody.is_framing());
    }

    #[test]
    fn a_listing_without_a_trusted_lifecycle_roundtrips() {
        let entries = vec![
            VarEntry {
                lifecycle: None,
                ..entry(Some("r"), None, "A")
            },
            VarEntry {
                lifecycle: Some(VarLifecycle {
                    enabled: false,
                    expires_at: Some(1_805_378_400),
                }),
                ..entry(None, None, "B")
            },
            VarEntry {
                lifecycle: Some(VarLifecycle {
                    enabled: true,
                    expires_at: Some(-1),
                }),
                ..entry(None, None, "C")
            },
        ];
        let listing = decode_list(&encode_list(&entries, 9).unwrap()).unwrap();
        assert_eq!(listing.entries, entries);
        // An unknown lifecycle is eleven zero bytes, so there is one encoding of it.
        let body = encode_list(&entries[..1], 9).unwrap();
        assert_eq!(&body[body.len() - 11..], &[0; 11]);
    }

    // ---- Formats and file names (ADR 0026, protocol version 9) ----

    fn format_req(format: ValueFormat, file_name: Option<&str>, value: &[u8]) -> Request {
        Request::VarSet {
            target: Selector::Repository(slug("myapp")),
            name: vname("KEYSTORE"),
            secured: SecuredChoice::Keep,
            create: false,
            lifecycle: LifecycleChange::default(),
            format,
            file_name: file_name.map(str::to_owned),
            value: secret(value),
        }
    }

    #[test]
    fn every_format_and_file_name_roundtrips() {
        for format in [ValueFormat::Text, ValueFormat::Multiline, ValueFormat::File] {
            for name in [None, Some("release.jks"), Some("ünï code.p12"), Some("a")] {
                for value in [&b""[..], b"x", b"line 1\nline 2\n"] {
                    let req = format_req(format, name, value);
                    assert_eq!(roundtrip(&req), req);
                }
            }
        }
        // The format and the name are part of the request's identity.
        assert_ne!(
            format_req(ValueFormat::Text, None, b"v"),
            format_req(ValueFormat::Multiline, None, b"v")
        );
        assert_ne!(
            format_req(ValueFormat::File, Some("a"), b"v"),
            format_req(ValueFormat::File, Some("b"), b"v")
        );
        assert_ne!(
            format_req(ValueFormat::File, None, b"v"),
            format_req(ValueFormat::File, Some("a"), b"v")
        );
    }

    #[test]
    fn a_file_set_frame_is_byte_exact() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &format_req(ValueFormat::File, Some("k.p12"), b"AAEC"),
        )
        .unwrap();
        let mut want = b"SRFC\x0b\x09".to_vec();
        // kind 2, repo "myapp", no environment, name "KEYSTORE", flags 0, the lifecycle block
        // that keeps everything, the format block (3, "k.p12"), then the value.
        let payload = [
            &b"\x02\x05myapp\x00\x08KEYSTORE\x00"[..],
            KEEP,
            b"\x03\x05k.p12AAEC",
        ]
        .concat();
        want.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        want.extend_from_slice(&payload);
        assert_eq!(wire, want);
    }

    #[test]
    fn the_largest_file_frame_fits_the_set_limit() {
        // The framing's limit holds the largest value (a file's base64) and the longest name
        // the daemon accepts, with the longest scope and variable names.
        let longest_valid = REQUEST_HEADER
            + MAX_SELECTOR
            + MAX_NAME_FIELD
            + 1
            + LIFECYCLE_BLOCK
            + 1
            + (1 + seraf_core::MAX_FILE_NAME_LEN)
            + MAX_VALUE_LEN;
        assert!(longest_valid <= REQUEST_HEADER + MAX_SET_PAYLOAD);
        assert_eq!(seraf_core::MAX_FILE_BYTES / 3 * 4, MAX_VALUE_LEN);
        let req = Request::VarSet {
            target: Selector::Environment(
                slug(&"r".repeat(MAX_SLUG_LEN)),
                env(&"e".repeat(MAX_ENVIRONMENT_LEN)),
            ),
            name: vname(&"N".repeat(MAX_NAME_LEN)),
            secured: SecuredChoice::Secured,
            create: true,
            lifecycle: LifecycleChange::default(),
            format: ValueFormat::File,
            file_name: Some("f".repeat(seraf_core::MAX_FILE_NAME_LEN)),
            value: secret(&vec![b'A'; MAX_VALUE_LEN]),
        };
        let mut wire = Vec::new();
        write_request(&mut wire, &req).unwrap();
        assert_eq!(wire.len(), longest_valid);
        assert_eq!(read(&wire).unwrap(), req);
    }

    #[test]
    fn an_unknown_format_code_is_malformed_never_read_as_text() {
        let mut good = Vec::new();
        write_request(&mut good, &format_req(ValueFormat::Text, None, b"v")).unwrap();
        // The format byte sits before the empty name's length byte and the one-byte value.
        let at = good.len() - 3;
        assert_eq!(good[at], 1);
        for code in [0_u8, 4, 5, 255] {
            let mut bad = good.clone();
            bad[at] = code;
            assert!(
                matches!(read(&bad), Err(ProtocolError::BadFields)),
                "format code {code}"
            );
        }
        for code in [1_u8, 2, 3] {
            let mut ok = good.clone();
            ok[at] = code;
            assert!(read(&ok).is_ok(), "format code {code}");
        }
    }

    #[test]
    fn a_malformed_file_name_field_is_refused() {
        let head = [&b"\x02\x05myapp\x00\x08KEYSTORE\x00"[..], KEEP].concat();
        let set = |block: &[u8], value: &[u8]| {
            let payload = [&head[..], block, value].concat();
            read(&frame(
                VERSION,
                OP_VAR_SET,
                u32::try_from(payload.len()).unwrap(),
                &payload,
            ))
        };
        assert!(set(b"\x03\x01a", b"v").is_ok());
        // A length past the end of the payload.
        assert!(matches!(
            set(b"\x03\x09ab", b""),
            Err(ProtocolError::BadFields)
        ));
        // A name that is not UTF-8.
        assert!(matches!(
            set(b"\x03\x02\xff\xfe", b"v"),
            Err(ProtocolError::BadFields)
        ));
        // No format block at all.
        assert!(matches!(
            set(b"", b""),
            Err(ProtocolError::BadFields | ProtocolError::BadLength(_))
        ));
        assert!(matches!(set(b"\x03", b""), Err(ProtocolError::BadFields)));
        // The longest length byte is carried; the daemon judges the name.
        let long = [&b"\x03\xff"[..], &[b'a'; 255]].concat();
        assert!(set(&long, b"v").is_ok());
    }

    #[test]
    fn a_truncated_or_oversized_set_frame_is_refused() {
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &format_req(ValueFormat::File, Some("a"), b"AAEC"),
        )
        .unwrap();
        for cut in [REQUEST_HEADER - 1, REQUEST_HEADER, wire.len() - 1] {
            assert!(
                matches!(read(&wire[..cut]), Err(ProtocolError::Truncated)),
                "cut at {cut}"
            );
        }
        // Past the limit, from the header alone.
        let len = u32::try_from(MAX_SET_PAYLOAD + 1).unwrap();
        assert!(matches!(
            read(&frame(VERSION, OP_VAR_SET, len, b"")),
            Err(ProtocolError::BadLength(_))
        ));
    }

    #[test]
    fn a_version_8_set_frame_is_refused() {
        // A version 8 set has no format block: it is refused for its version, never read.
        let payload = [&b"\x01\x00\x00\x01K\x01"[..], KEEP, b"v"].concat();
        assert!(matches!(
            read(&frame(
                8,
                OP_VAR_SET,
                u32::try_from(payload.len()).unwrap(),
                &payload
            )),
            Err(ProtocolError::BadVersion(8))
        ));
        assert!(matches!(
            read_response(&mut &b"SRFC\x08\x00\x02\x00\0\0\0\0\0\0\0\0\0\0\0\0"[..]),
            Err(ProtocolError::BadVersion(8))
        ));
    }

    #[test]
    fn writing_refuses_a_file_name_the_reader_would() {
        let mut sink = Vec::new();
        assert!(matches!(
            write_request(&mut sink, &format_req(ValueFormat::File, Some(""), b"v")),
            Err(ProtocolError::BadFields)
        ));
        assert!(matches!(
            write_request(
                &mut sink,
                &format_req(
                    ValueFormat::File,
                    Some(&"a".repeat(MAX_FILE_NAME_WIRE + 1)),
                    b"v"
                )
            ),
            Err(ProtocolError::BadFields)
        ));
        assert!(sink.is_empty());
    }

    #[test]
    fn a_value_and_its_file_name_are_not_in_debug_output() {
        let req = format_req(ValueFormat::File, Some("marker-name.p12"), b"marker-value");
        let shown = format!("{req:?}");
        assert!(!shown.contains("marker"), "{shown}");
    }

    #[test]
    fn the_set_summary_roundtrips_and_has_one_encoding() {
        for format in [ValueFormat::Text, ValueFormat::Multiline, ValueFormat::File] {
            for crlf in [false, true] {
                for bom in [false, true] {
                    for warnings in [
                        vec![],
                        vec![Warning::PrivateKey],
                        vec![Warning::NoFinalNewline],
                        vec![Warning::PemInvalid],
                        vec![Warning::PrivateKey, Warning::PemInvalid],
                        Warning::ALL.to_vec(),
                    ] {
                        let summary = SetSummary {
                            format,
                            normalized: Normalized { crlf, bom },
                            warnings,
                        };
                        let body = summary.encode();
                        assert_eq!(body.len(), 3);
                        assert_eq!(SetSummary::decode(&body).unwrap(), summary);
                    }
                }
            }
        }
        assert_eq!(
            SetSummary {
                format: ValueFormat::Multiline,
                normalized: Normalized {
                    crlf: true,
                    bom: false
                },
                warnings: vec![Warning::NoFinalNewline],
            }
            .encode(),
            [2, 1, 2]
        );
        for bad in [
            &[][..],
            &[1, 0],
            &[1, 0, 0, 0],
            &[0, 0, 0],
            &[4, 0, 0],
            &[1, 4, 0],
            &[1, 0, 8],
            &[1, 0, 255],
        ] {
            assert!(
                matches!(SetSummary::decode(bad), Err(ProtocolError::BadBody)),
                "{bad:?}"
            );
        }
    }

    fn file_entry(name: Option<&str>, size: u64) -> VarEntry {
        VarEntry {
            format: ValueFormat::File,
            file_name: name.map(|n| FileName::new(n).unwrap()),
            file_size: Some(size),
            ..entry(Some("myapp"), None, "KEYSTORE")
        }
    }

    #[test]
    fn the_listing_carries_the_format_and_a_files_name_and_size() {
        let entries = vec![
            entry(None, None, "T"),
            VarEntry {
                format: ValueFormat::Multiline,
                ..entry(None, None, "M")
            },
            file_entry(Some("release.jks"), 49_152),
            file_entry(None, 1),
            file_entry(Some(&"n".repeat(seraf_core::MAX_FILE_NAME_LEN)), 0),
        ];
        let listing = decode_list(&encode_list(&entries, 5).unwrap()).unwrap();
        assert_eq!(listing.entries, entries);
        // No size or line count of a Text or Multiline value is on the wire.
        assert_eq!(listing.entries[0].file_size, None);
        assert_eq!(listing.entries[1].file_size, None);
        // A name and a size without the File format cannot be encoded.
        for bad in [
            VarEntry {
                file_name: Some(FileName::new("a").unwrap()),
                ..entry(None, None, "K")
            },
            VarEntry {
                file_size: Some(3),
                ..entry(None, None, "K")
            },
            VarEntry {
                file_size: None,
                ..file_entry(Some("a"), 1)
            },
        ] {
            assert!(matches!(
                encode_list(&[bad], 0),
                Err(ProtocolError::BadBody)
            ));
        }
    }

    #[test]
    fn malformed_format_blocks_in_a_listing_are_refused() {
        // After the header (12 bytes): kind, repository "r" (2), no environment (1), name "KEY"
        // (4), secured, version (4), updated (8); then the format block.
        let text = encode_list(&[entry(Some("r"), None, "KEY")], 5).unwrap();
        let at = 12 + 1 + 2 + 1 + 4 + 1 + 4 + 8;
        assert_eq!(text[at], 1);
        assert!(decode_list(&text).is_ok());
        let patch = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut body = text.clone();
            edit(&mut body);
            decode_list(&body)
        };
        for code in [0_u8, 4, 255] {
            assert!(
                matches!(patch(&|b| b[at] = code), Err(ProtocolError::BadBody)),
                "format {code}"
            );
        }
        // A size on a Text entry.
        assert!(matches!(
            patch(&|b| b[at + 2 + 7] = 1),
            Err(ProtocolError::BadBody)
        ));
        // A name on a Text entry (the length byte and a name byte, then the size).
        assert!(matches!(
            patch(&|b| {
                b[at + 1] = 1;
                b.insert(at + 2, b'a');
            }),
            Err(ProtocolError::BadBody)
        ));
        // A File entry: a name with a path in it, or that is not UTF-8, or not canonical.
        for bad_name in [&b"/etc/x"[..], b"a\xffb", b"\x01", b" "] {
            let mut body = encode_list(&[file_entry(Some("a"), 9)], 5).unwrap();
            // Find the name: the lp8 "a" before the 8-byte size and the 11-byte lifecycle.
            let name_at = body.len() - 11 - 8 - 2;
            assert_eq!(&body[name_at..name_at + 2], b"\x01a");
            body.splice(
                name_at..name_at + 2,
                [&[u8::try_from(bad_name.len()).unwrap()][..], bad_name].concat(),
            );
            assert!(
                matches!(decode_list(&body), Err(ProtocolError::BadBody)),
                "{bad_name:?}"
            );
        }
    }

    // ---- The lifecycle block and the opcodes 40 and 41 (ADR 0024) ----

    fn changes() -> Vec<LifecycleChange> {
        let mut out = Vec::new();
        for enabled in [None, Some(true), Some(false)] {
            for expiry in [
                ExpirySpec::Keep,
                ExpirySpec::Never,
                ExpirySpec::Days(30),
                ExpirySpec::Days(365),
                ExpirySpec::At(0),
                ExpirySpec::At(1_805_378_400),
                ExpirySpec::At(-5),
                ExpirySpec::At(i64::MAX),
            ] {
                for reminders in [
                    None,
                    Some(Reminders::NONE),
                    Some(Reminders::DEFAULT),
                    Some(Reminders::from_days(&[30, 14, 7, 3, 1]).unwrap()),
                ] {
                    out.push(LifecycleChange {
                        enabled,
                        expiry,
                        reminders,
                    });
                }
            }
        }
        out
    }

    #[test]
    fn every_lifecycle_change_roundtrips_in_set_and_expire() {
        for change in changes() {
            let req = Request::VarSet {
                target: Selector::Repository(slug("myapp")),
                name: vname("K"),
                secured: SecuredChoice::Keep,
                create: false,
                lifecycle: change,
                format: ValueFormat::Text,
                file_name: None,
                value: secret(b"v"),
            };
            assert_eq!(roundtrip(&req), req);
            if change.enabled.is_none() && change.expiry != ExpirySpec::Keep {
                let req = Request::VarExpire {
                    target: Selector::Environment(slug("myapp"), env("production")),
                    name: vname("K"),
                    change,
                };
                assert_eq!(roundtrip(&req), req);
            }
        }
        for enable in [true, false] {
            for selector in all_selectors() {
                if selector == Selector::All {
                    continue;
                }
                let req = Request::VarEnable {
                    target: selector,
                    name: vname("K"),
                    enable,
                };
                assert_eq!(roundtrip(&req), req);
            }
        }
    }

    #[test]
    fn the_new_opcodes_have_their_own_layout() {
        // Opcodes 40 and 41, after the two reserved for the CA rollover.
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::VarExpire {
                target: Selector::Global,
                name: vname("K"),
                change: LifecycleChange {
                    enabled: None,
                    expiry: ExpirySpec::Days(90),
                    reminders: Some(Reminders::from_days(&[14, 3]).unwrap()),
                },
            },
        )
        .unwrap();
        // Global, name "K", no switch change, kind 2 with 90, reminders 14 and 3.
        assert_eq!(
            wire,
            b"SRFC\x0b\x28\x00\x00\x00\x10\x01\x00\x00\x01K\x00\x02\0\0\0\0\0\0\0\x5a\x0a"
        );
        let mut wire = Vec::new();
        write_request(
            &mut wire,
            &Request::VarEnable {
                target: Selector::Repository(slug("r")),
                name: vname("K"),
                enable: true,
            },
        )
        .unwrap();
        assert_eq!(wire, b"SRFC\x0b\x29\x00\x00\x00\x07\x02\x01r\x00\x01K\x01");
        // A version 7 client, which had neither, is refused with the version.
        assert!(matches!(
            read(&frame(7, OP_VAR_ENABLE, 7, b"\x02\x01r\x00\x01K\x01")),
            Err(ProtocolError::BadVersion(7))
        ));
        assert!(matches!(
            read(&frame(7, OP_VAR_EXPIRE, 16, &[0; 16])),
            Err(ProtocolError::BadVersion(7))
        ));
    }

    #[test]
    fn malformed_lifecycle_blocks_are_refused() {
        let expire = |block: &[u8]| {
            let mut payload = b"\x01\x00\x00\x01K".to_vec();
            payload.extend_from_slice(block);
            let len = u32::try_from(payload.len()).unwrap();
            read(&frame(VERSION, OP_VAR_EXPIRE, len, &payload))
        };
        // A good block first: never, no reminder change.
        assert!(expire(b"\x00\x01\0\0\0\0\0\0\0\0\xff").is_ok());
        for (what, block) in [
            ("switch 3", &b"\x03\x01\0\0\0\0\0\0\0\0\xff"[..]),
            (
                "a switch change in an expire",
                b"\x01\x01\0\0\0\0\0\0\0\0\xff",
            ),
            (
                "keep the expiry in an expire",
                b"\x00\x00\0\0\0\0\0\0\0\0\xff",
            ),
            ("kind 4", b"\x00\x04\0\0\0\0\0\0\0\0\xff"),
            ("never with an argument", b"\x00\x01\0\0\0\0\0\0\0\x01\xff"),
            ("keep with an argument", b"\x00\x00\0\0\0\0\0\0\0\x01\xff"),
            ("zero days", b"\x00\x02\0\0\0\0\0\0\0\0\xff"),
            (
                "negative days",
                b"\x00\x02\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            ),
            ("days past u32", b"\x00\x02\0\0\0\x01\0\0\0\0\xff"),
            ("reminders 32", b"\x00\x01\0\0\0\0\0\0\0\0\x20"),
            ("reminders 254", b"\x00\x01\0\0\0\0\0\0\0\0\xfe"),
            ("a short block", b"\x00\x01\0\0\0\0\0\0\0\0"),
            ("a long block", b"\x00\x01\0\0\0\0\0\0\0\0\xff\0"),
        ] {
            assert!(expire(block).is_err(), "{what}");
        }
        // The same errors in a set: a bad switch, and a value cannot hide a short block.
        for block in [
            &b"\x03\x00\0\0\0\0\0\0\0\0\xff"[..],
            b"\x00\x07\0\0\0\0\0\0\0\0\xff",
        ] {
            let mut payload = b"\x01\x00\x00\x01K\x01".to_vec();
            payload.extend_from_slice(block);
            payload.extend_from_slice(TEXT_BLOCK);
            payload.push(b'v');
            let len = u32::try_from(payload.len()).unwrap();
            assert!(matches!(
                read(&frame(VERSION, OP_VAR_SET, len, &payload)),
                Err(ProtocolError::BadFields)
            ));
        }
        // VAR_ENABLE: the flag is 0 or 1, and nothing follows it.
        let enable = |tail: &[u8]| {
            let mut payload = b"\x01\x00\x00\x01K".to_vec();
            payload.extend_from_slice(tail);
            let len = u32::try_from(payload.len()).unwrap();
            read(&frame(VERSION, OP_VAR_ENABLE, len, &payload))
        };
        assert!(enable(b"\x00").is_ok() && enable(b"\x01").is_ok());
        for tail in [&b"\x02"[..], b"\xff", b"\x01\x00"] {
            assert!(enable(tail).is_err(), "{tail:?}");
        }
        // Neither opcode takes "all variables".
        assert!(read(&frame(VERSION, OP_VAR_ENABLE, 6, b"\x00\x00\x00\x01K\x01")).is_err());
    }

    #[test]
    fn writing_refuses_lifecycle_requests_the_reader_would() {
        let mut sink = Vec::new();
        let expire = |target: Selector, change: LifecycleChange| Request::VarExpire {
            target,
            name: vname("K"),
            change,
        };
        let never = LifecycleChange {
            enabled: None,
            expiry: ExpirySpec::Never,
            reminders: None,
        };
        for req in [
            expire(Selector::All, never),
            expire(
                Selector::Global,
                LifecycleChange {
                    enabled: Some(true),
                    ..never
                },
            ),
            expire(Selector::Global, LifecycleChange::default()),
            Request::VarEnable {
                target: Selector::All,
                name: vname("K"),
                enable: true,
            },
        ] {
            assert!(write_request(&mut sink, &req).is_err(), "{req:?}");
        }
        assert!(sink.is_empty());
    }

    #[test]
    fn different_lifecycle_requests_are_not_equal() {
        let base = Request::VarEnable {
            target: Selector::Global,
            name: vname("K"),
            enable: true,
        };
        for other in [
            Request::VarEnable {
                target: Selector::Global,
                name: vname("K"),
                enable: false,
            },
            Request::VarEnable {
                target: Selector::Repository(slug("r")),
                name: vname("K"),
                enable: true,
            },
            Request::VarExpire {
                target: Selector::Global,
                name: vname("K"),
                change: LifecycleChange {
                    enabled: None,
                    expiry: ExpirySpec::Never,
                    reminders: None,
                },
            },
        ] {
            assert_ne!(base, other);
        }
        let set = |lifecycle: LifecycleChange| Request::VarSet {
            target: Selector::Global,
            name: vname("K"),
            secured: SecuredChoice::Keep,
            create: false,
            lifecycle,
            format: ValueFormat::Text,
            file_name: None,
            value: secret(b"v"),
        };
        assert_eq!(
            set(LifecycleChange::default()),
            set(LifecycleChange::default())
        );
        assert_ne!(
            set(LifecycleChange::default()),
            set(LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            })
        );
    }

    proptest! {
        #[test]
        fn read_request_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
            let _ = read(&bytes);
        }

        #[test]
        fn read_request_never_panics_with_a_valid_header(
            op in 0_u8..=45,
            len in 0_u32..6000,
            body in proptest::collection::vec(any::<u8>(), 0..6000),
        ) {
            let _ = read(&frame(VERSION, op, len, &body));
        }

        #[test]
        fn read_response_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = read_response(&mut &bytes[..]);
        }

        #[test]
        fn read_request_never_panics_on_variable_frames(
            op in prop_oneof![8_u8..=10, 40_u8..=41],
            body in proptest::collection::vec(any::<u8>(), 0..70_000),
        ) {
            let len = u32::try_from(body.len()).unwrap();
            let _ = read(&frame(VERSION, op, len, &body));
        }

        #[test]
        fn decode_users_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = crate::control::decode_users(&bytes);
        }

        #[test]
        fn temp_password_reply_decode_never_panics(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = crate::control::TempPasswordReply::decode(&bytes);
        }

        #[test]
        fn decode_list_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = decode_list(&bytes);
        }

        #[test]
        fn variable_values_roundtrip(
            value in proptest::collection::vec(any::<u8>(), 0..2048),
            create in any::<bool>(),
        ) {
            let req = set_req(
                Selector::Repository(slug("myapp")),
                SecuredChoice::Keep,
                create,
                &value,
            );
            let mut wire = Vec::new();
            write_request(&mut wire, &req).unwrap();
            prop_assert_eq!(read(&wire).unwrap(), req);
        }

        #[test]
        fn valid_requests_roundtrip(
            a in proptest::collection::vec(any::<u8>(), 1..=MAX_FIELD),
            b in proptest::collection::vec(any::<u8>(), 1..=MAX_FIELD),
        ) {
            for req in [
                Request::Unseal(secret(&a)),
                Request::Init { passphrase: secret(&a), recovery_key: secret(&b) },
                Request::Recover { recovery_key: secret(&a), new_passphrase: secret(&b) },
                Request::ChangePassphrase { current: secret(&a), new: secret(&b) },
                Request::RotateRecovery { passphrase: secret(&a), new_recovery_key: secret(&b) },
                Request::Rekey { passphrase: secret(&a), new_passphrase: secret(&b), new_recovery_key: secret(&a) },
            ] {
                let mut wire = Vec::new();
                write_request(&mut wire, &req).unwrap();
                prop_assert_eq!(read(&wire).unwrap(), req);
            }
        }

        // Test 34: v4 requests round-trip.
        #[test]
        fn access_requests_roundtrip(
            name in "[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
            repo in "[A-Za-z0-9][A-Za-z0-9._-]{0,127}",
            environment in "[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
            any_repo in any::<bool>(),
            any_env in any::<bool>(),
            allow in any::<bool>(),
            ttl in any::<u32>(),
            generation in any::<u64>(),
            fingerprint in "[0-9a-f]{1,64}",
            personal in any::<bool>(),
            protect in any::<bool>(),
        ) {
            let id = IdentityName::new(&name).unwrap();
            let pattern_repo = if any_repo { Pattern::Any } else { Pattern::Exact(slug(&repo)) };
            let pattern_env = if any_env { Pattern::Any } else { Pattern::Exact(env(&environment)) };
            let rule = Rule::Environment {
                repository: pattern_repo.clone(),
                environment: pattern_env,
                allow_protected: allow,
            };
            for req in [
                Request::IdentityAdd {
                    name: id.clone(),
                    kind: if personal { IdentityKind::Personal } else { IdentityKind::Runner },
                },
                Request::IdentityRevoke(id.clone()),
                Request::IdentityDelete(id.clone()),
                Request::RuleAdd { identity: id.clone(), rule: rule.clone() },
                Request::RuleDelete { identity: id.clone(), rule },
                Request::RuleAdd { identity: id.clone(), rule: Rule::Repository(pattern_repo) },
                Request::RuleList(Some(id.clone())),
                Request::TokenCreate { identity: id, ttl_secs: ttl },
                Request::EnvProtect { protect, repository: slug(&repo), environment: env(&environment) },
                Request::AccessAccept { generation, fingerprint },
                Request::AccessReset { generation },
            ] {
                let mut wire = Vec::new();
                write_request(&mut wire, &req).unwrap();
                prop_assert_eq!(read(&wire).unwrap(), req);
            }
        }

        // Test 34: the reader never panics on any v4 opcode, and what it accepts it writes back
        // byte for byte.
        #[test]
        fn access_frames_never_panic_and_are_canonical(
            op in 11_u8..=25,
            payload in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let wire = frame(VERSION, op, u32::try_from(payload.len()).unwrap(), &payload);
            if let Ok(req) = read(&wire) {
                let mut again = Vec::new();
                write_request(&mut again, &req).unwrap();
                prop_assert_eq!(again, wire);
            }
        }
    }

    fn identity(s: &str) -> IdentityName {
        IdentityName::new(s).unwrap()
    }

    fn access_requests() -> Vec<Request> {
        let env_rule = |repository, environment, allow_protected| Rule::Environment {
            repository,
            environment,
            allow_protected,
        };
        vec![
            Request::IdentityAdd {
                name: identity("build-1"),
                kind: IdentityKind::Runner,
            },
            Request::IdentityAdd {
                name: identity("ayse.laptop"),
                kind: IdentityKind::Personal,
            },
            Request::IdentityList,
            Request::IdentityRevoke(identity("build-1")),
            Request::IdentityDelete(identity("build-1")),
            Request::RuleAdd {
                identity: identity("build-1"),
                rule: Rule::Global,
            },
            Request::RuleAdd {
                identity: identity("build-1"),
                rule: Rule::Repository(Pattern::Any),
            },
            Request::RuleAdd {
                identity: identity("build-1"),
                rule: Rule::Repository(Pattern::Exact(slug("web"))),
            },
            Request::RuleAdd {
                identity: identity("build-1"),
                rule: env_rule(
                    Pattern::Exact(slug("web")),
                    Pattern::Exact(env("prod")),
                    true,
                ),
            },
            Request::RuleDelete {
                identity: identity("build-1"),
                rule: env_rule(Pattern::Any, Pattern::Any, false),
            },
            Request::RuleList(None),
            Request::RuleList(Some(identity("build-1"))),
            Request::TokenCreate {
                identity: identity("build-1"),
                ttl_secs: 900,
            },
            Request::EnvProtect {
                protect: true,
                repository: slug("web"),
                environment: env("production"),
            },
            Request::EnvProtect {
                protect: false,
                repository: slug("web"),
                environment: env("production"),
            },
            Request::EnvList,
            Request::AccessVerify { start: None },
            Request::AccessVerify { start: Some(0) },
            Request::AccessVerify {
                start: Some(u32::MAX),
            },
            Request::AccessAccept {
                generation: 7,
                fingerprint: "00112233445566778899aabbccddeeff".into(),
            },
            Request::AccessReset { generation: 7 },
            Request::AccessResetNames { start: 0 },
            Request::AccessResetNames { start: u32::MAX },
        ]
    }

    #[test]
    fn access_requests_roundtrip_and_differ() {
        let reqs = access_requests();
        for req in &reqs {
            assert_eq!(&roundtrip(req), req);
        }
        for (i, a) in reqs.iter().enumerate() {
            for (j, b) in reqs.iter().enumerate() {
                assert_eq!(a == b, i == j, "{a:?} vs {b:?}");
            }
        }
    }

    #[test]
    fn access_frames_are_byte_exact() {
        let wire = |req: &Request| {
            let mut wire = Vec::new();
            write_request(&mut wire, req).unwrap();
            wire
        };
        assert_eq!(
            wire(&Request::IdentityAdd {
                name: identity("ci"),
                kind: IdentityKind::Personal
            }),
            b"SRFC\x0b\x0b\x00\x00\x00\x04\x02ci\x02"
        );
        assert_eq!(
            wire(&Request::IdentityList),
            b"SRFC\x0b\x0c\x00\x00\x00\x00"
        );
        // The rule: kind 3, flags any env | allow protected, repository "web", no environment.
        assert_eq!(
            wire(&Request::RuleAdd {
                identity: identity("ci"),
                rule: Rule::Environment {
                    repository: Pattern::Exact(slug("web")),
                    environment: Pattern::Any,
                    allow_protected: true,
                }
            }),
            b"SRFC\x0b\x0f\x00\x00\x00\x0a\x02ci\x03\x06\x03web\x00"
        );
        assert_eq!(
            wire(&Request::RuleList(None)),
            b"SRFC\x0b\x10\x00\x00\x00\x01\x00"
        );
        assert_eq!(
            wire(&Request::TokenCreate {
                identity: identity("ci"),
                ttl_secs: 900
            }),
            b"SRFC\x0b\x12\x00\x00\x00\x07\x02ci\x00\x00\x03\x84"
        );
        assert_eq!(
            wire(&Request::EnvProtect {
                protect: true,
                repository: slug("w"),
                environment: env("p")
            }),
            b"SRFC\x0b\x13\x00\x00\x00\x05\x01\x01w\x01p"
        );
        assert_eq!(
            wire(&Request::AccessAccept {
                generation: 3,
                fingerprint: "ab".into()
            }),
            b"SRFC\x0b\x16\x00\x00\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x03\x02ab"
        );
        assert_eq!(
            wire(&Request::AccessReset { generation: 5 }),
            b"SRFC\x0b\x17\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x05"
        );
    }

    /// Test 34: the payload limits of every v4 opcode, checked before anything is read.
    #[test]
    fn access_payload_limits_are_per_opcode_and_checked_before_reading() {
        let limits = [
            (OP_IDENTITY_ADD, MIN_IDENTITY_ADD, MAX_IDENTITY_ADD),
            (OP_IDENTITY_REVOKE, MIN_IDENTITY_FIELD, MAX_IDENTITY_FIELD),
            (OP_IDENTITY_DELETE, MIN_IDENTITY_FIELD, MAX_IDENTITY_FIELD),
            (OP_RULE_ADD, MIN_RULE_PAYLOAD, MAX_RULE_PAYLOAD),
            (OP_RULE_DELETE, MIN_RULE_PAYLOAD, MAX_RULE_PAYLOAD),
            (OP_RULE_LIST, MIN_RULE_LIST, MAX_RULE_LIST),
            (OP_TOKEN_CREATE, MIN_TOKEN_CREATE, MAX_TOKEN_CREATE),
            (OP_ENV_PROTECT, MIN_ENV_PROTECT, MAX_ENV_PROTECT),
            (OP_ACCESS_ACCEPT, MIN_ACCESS_ACCEPT, MAX_ACCESS_ACCEPT),
            (OP_ACCESS_RESET, MIN_ACCESS_RESET, MAX_ACCESS_RESET),
            (
                OP_ACCESS_RESET_NAMES,
                MIN_ACCESS_RESET_NAMES,
                MAX_ACCESS_RESET_NAMES,
            ),
        ];
        // `access verify` takes no payload or four bytes: nothing between, nothing above.
        for len in [1_usize, 2, 3, 5, MAX_PAYLOAD] {
            let result = read(&frame(
                VERSION,
                OP_ACCESS_VERIFY,
                u32::try_from(len).unwrap(),
                &vec![0; len.min(8)],
            ));
            assert!(result.is_err(), "len {len}");
        }
        for (op, min, max) in limits {
            for len in [min - 1, max + 1, MAX_PAYLOAD, MAX_PAYLOAD * 4] {
                // Nothing follows the header: a length in range would say Truncated.
                assert!(
                    matches!(
                        read(&frame(VERSION, op, u32::try_from(len).unwrap(), b"")),
                        Err(ProtocolError::BadLength(n)) if n == len
                    ),
                    "op {op} len {len}"
                );
            }
            for len in [min, max] {
                assert!(
                    matches!(
                        read(&frame(VERSION, op, u32::try_from(len).unwrap(), b"")),
                        Err(ProtocolError::Truncated)
                    ),
                    "op {op} len {len}"
                );
            }
        }
        assert_eq!(MAX_IDENTITY_ADD, 66);
        assert_eq!(MAX_RULE_PAYLOAD, 65 + 2 + 129 + 65);
        // Opcodes without a payload take none.
        for op in [
            OP_STATUS,
            OP_SEAL,
            OP_IDENTITY_LIST,
            OP_ENV_LIST,
            OP_CA_INIT,
            OP_CA_SHOW,
        ] {
            assert!(read(&frame(VERSION, op, 0, b"")).is_ok(), "op {op}");
            assert!(
                matches!(
                    read(&frame(VERSION, op, 1, b"x")),
                    Err(ProtocolError::BadLength(1))
                ),
                "op {op}"
            );
        }
        // The largest legal ones are accepted.
        let big_rule = Request::RuleAdd {
            identity: identity(&"i".repeat(IdentityName::MAX_LEN)),
            rule: Rule::Environment {
                repository: Pattern::Exact(slug(&"r".repeat(MAX_SLUG_LEN))),
                environment: Pattern::Exact(env(&"e".repeat(MAX_ENVIRONMENT_LEN))),
                allow_protected: true,
            },
        };
        assert_eq!(roundtrip(&big_rule), big_rule);
        let fingerprint = Request::AccessAccept {
            generation: u64::MAX,
            fingerprint: "f".repeat(MAX_FINGERPRINT),
        };
        assert_eq!(roundtrip(&fingerprint), fingerprint);
        let mut wire = Vec::new();
        for bad in ["", &"f".repeat(MAX_FINGERPRINT + 1)] {
            let req = Request::AccessAccept {
                generation: 1,
                fingerprint: bad.to_owned(),
            };
            assert!(matches!(
                write_request(&mut wire, &req),
                Err(ProtocolError::BadLength(_))
            ));
        }
        assert!(wire.is_empty(), "nothing is written for a bad request");
    }

    #[test]
    fn malformed_access_payloads_are_refused() {
        let send = |op: u8, payload: &[u8]| {
            read(&frame(
                VERSION,
                op,
                u32::try_from(payload.len()).unwrap(),
                payload,
            ))
        };
        let refused = |op: u8, payload: &[u8], what: &str| {
            assert!(
                matches!(send(op, payload), Err(ProtocolError::BadFields)),
                "{what}"
            );
        };
        assert!(send(OP_IDENTITY_ADD, b"\x02ci\x01").is_ok());
        refused(OP_IDENTITY_ADD, b"\x02ci\x04", "unknown kind");
        refused(OP_IDENTITY_ADD, b"\x02ci\x00", "kind zero");
        refused(OP_IDENTITY_ADD, b"\x02ci\x01\x00", "trailing byte");
        refused(OP_IDENTITY_ADD, b"\x03c i\x01", "a space in the name");
        refused(
            OP_IDENTITY_ADD,
            b"\x03-ci\x01",
            "a name that starts with a dash",
        );
        refused(
            OP_IDENTITY_ADD,
            b"\x05ci\x01\x00",
            "a length past the payload",
        );
        refused(OP_IDENTITY_REVOKE, b"\x02\xff\xfe", "not UTF-8");
        let rule = |bytes: &[u8]| [&b"\x02ci"[..], bytes].concat();
        assert!(send(OP_RULE_ADD, &rule(b"\x01\x00\x00\x00")).is_ok());
        for (what, bytes) in [
            ("global with a flag", &b"\x01\x01\x00\x00"[..]),
            ("global with a name", b"\x01\x00\x01a\x00"),
            ("an unknown kind", b"\x04\x00\x00\x00"),
            ("kind zero", b"\x00\x00\x00\x00"),
            ("an unknown flag", b"\x03\x08\x01a\x01b"),
            ("any repository with a name", b"\x03\x01\x01a\x01b"),
            ("a repository without a name", b"\x03\x00\x00\x01b"),
            ("any environment with a name", b"\x03\x02\x01a\x01b"),
            ("an environment without a name", b"\x03\x00\x01a\x00"),
            (
                "a repository rule with an environment",
                b"\x02\x00\x01a\x01b",
            ),
            (
                "a repository rule that allows protected",
                b"\x02\x04\x01a\x00",
            ),
            (
                "a repository rule with any environment",
                b"\x02\x02\x01a\x00",
            ),
            ("a bad slug", b"\x02\x00\x02a b\x00"),
        ] {
            refused(OP_RULE_ADD, &rule(bytes), what);
        }
        assert!(send(OP_RULE_LIST, b"\x00").is_ok());
        refused(OP_RULE_LIST, b"\x02ci\x00", "trailing byte");
        refused(OP_RULE_LIST, b"\x01 ", "a bad name");
        refused(
            OP_TOKEN_CREATE,
            b"\x02ci\x00\x00\x00\x01\x00",
            "trailing byte",
        );
        refused(OP_ENV_PROTECT, b"\x02\x01a\x01b", "protect is 0 or 1");
        refused(OP_ENV_PROTECT, b"\x01\x00\x01b\x00", "a missing repository");
        refused(OP_ENV_PROTECT, b"\x01\x01a\x00\x00", "no environment");
        let accept = |fingerprint: &[u8]| {
            [
                &1_u64.to_be_bytes()[..],
                &[u8::try_from(fingerprint.len()).unwrap()],
                fingerprint,
            ]
            .concat()
        };
        assert!(send(OP_ACCESS_ACCEPT, &accept(b"ab")).is_ok());
        assert!(
            matches!(
                send(OP_ACCESS_ACCEPT, &accept(b"")),
                Err(ProtocolError::BadLength(9))
            ),
            "an empty fingerprint is below the minimum"
        );
        refused(OP_ACCESS_ACCEPT, &accept(b"\xff\xfe"), "not UTF-8");
    }

    #[test]
    fn access_request_debug_shows_no_more_than_the_variant() {
        for req in access_requests() {
            let text = format!("{req:?}");
            assert!(text.starts_with("Request::"), "{text}");
            assert!(!text.contains("00112233"), "{text}");
        }
    }

    fn user_requests() -> Vec<Request> {
        let name = |n: &str| Username::parse(n).unwrap();
        let mut reqs = vec![
            Request::UserList,
            Request::UserRemove(name("alice")),
            Request::UserRemove(name(&"a".repeat(Username::MAX_LEN))),
            Request::UserDisable {
                name: name("bob"),
                disabled: true,
            },
            Request::UserDisable {
                name: name("bob"),
                disabled: false,
            },
            Request::UserReset {
                name: name("carol"),
                expires_secs: 300,
            },
        ];
        for role in Role::ALL {
            reqs.push(Request::UserAdd {
                name: name("dave"),
                role,
                expires_secs: 86_400,
            });
            reqs.push(Request::UserSetRole {
                name: name("erin.x-y_z9"),
                role,
            });
        }
        reqs
    }

    #[test]
    fn user_requests_roundtrip_and_differ() {
        let reqs = user_requests();
        for req in &reqs {
            let mut wire = Vec::new();
            write_request(&mut wire, req).unwrap();
            assert_eq!(&read(&wire).unwrap(), req);
            let text = format!("{req:?}");
            assert!(text.starts_with("Request::User"), "{text}");
        }
        for (i, a) in reqs.iter().enumerate() {
            for (j, b) in reqs.iter().enumerate() {
                assert_eq!(a == b, i == j, "{a:?} vs {b:?}");
            }
        }
    }

    #[test]
    fn role_codes_are_0_user_and_2_admin_and_1_is_never_reused() {
        assert_eq!(role_code(Role::User), 0);
        assert_eq!(role_code(Role::Admin), 2);
        assert_eq!(role_from_code(0), Some(Role::User));
        assert_eq!(role_from_code(2), Some(Role::Admin));
        for code in [1, 3, 4, 127, 255] {
            assert_eq!(role_from_code(code), None, "code {code}");
        }
        for role in Role::ALL {
            assert_eq!(role_from_code(role_code(role)), Some(role));
        }
    }

    #[test]
    fn the_user_opcodes_are_26_to_31() {
        let ops: Vec<u8> = user_requests()
            .iter()
            .map(|r| {
                let mut wire = Vec::new();
                write_request(&mut wire, r).unwrap();
                wire[5]
            })
            .collect();
        assert!(ops.iter().all(|op| (26..=31).contains(op)), "{ops:?}");
        for op in 26..=31 {
            assert!(
                ops.contains(&op),
                "opcode {op} is not written by any request"
            );
        }
    }

    #[test]
    fn malformed_user_payloads_are_refused() {
        let send = |op: u8, payload: &[u8]| {
            read(&frame(
                VERSION,
                op,
                u32::try_from(payload.len()).unwrap(),
                payload,
            ))
        };
        let refused = |op: u8, payload: &[u8], why: &str| {
            assert!(send(op, payload).is_err(), "{why}");
        };
        let secs = 300_u32.to_be_bytes();
        let add = |name: &[u8], role: u8, secs: &[u8]| {
            [
                &[u8::try_from(name.len()).unwrap()][..],
                name,
                &[role],
                secs,
            ]
            .concat()
        };
        assert!(send(OP_USER_ADD, &add(b"alice", 2, &secs)).is_ok());
        assert!(send(OP_USER_ADD, &add(b"alice", 0, &secs)).is_ok());
        refused(
            OP_USER_ADD,
            &add(b"alice", 1, &secs),
            "the retired editor code",
        );
        refused(OP_USER_ADD, &add(b"alice", 3, &secs), "an unknown role");
        refused(OP_USER_ADD, &add(b"alice", 255, &secs), "an unknown role");
        let set_role = |role: u8| [&[5_u8][..], b"alice", &[role]].concat();
        assert!(send(OP_USER_SET_ROLE, &set_role(0)).is_ok());
        assert!(send(OP_USER_SET_ROLE, &set_role(2)).is_ok());
        for code in [1, 3, 4, 255] {
            refused(
                OP_USER_SET_ROLE,
                &set_role(code),
                "a role code that is not 0 or 2",
            );
        }
        refused(OP_USER_ADD, &add(b"Alice", 2, &secs), "an upper-case name");
        refused(
            OP_USER_ADD,
            &add(b"1alice", 2, &secs),
            "a name starting with a digit",
        );
        refused(
            OP_USER_ADD,
            &add(b"al ice", 2, &secs),
            "a space in the name",
        );
        refused(OP_USER_ADD, &add(b"alice", 2, &secs[..3]), "a short expiry");
        refused(
            OP_USER_ADD,
            &add(b"alice", 2, &[secs.as_slice(), &[0]].concat()),
            "trailing bytes",
        );
        refused(
            OP_USER_ADD,
            &add(&[b'a'; 33], 2, &secs),
            "a name of 33 characters",
        );
        refused(
            OP_USER_ADD,
            &add(b"\xff\xfe", 2, &secs),
            "a name that is not UTF-8",
        );
        // The payload limit is checked before anything is read.
        assert!(matches!(
            send(OP_USER_ADD, &[0; 41]),
            Err(ProtocolError::BadLength(41))
        ));
        assert!(matches!(
            send(OP_USER_REMOVE, &[]),
            Err(ProtocolError::BadLength(0))
        ));
        // A flag that is neither enable nor disable.
        assert!(send(OP_USER_DISABLE, b"\x01a\x01").is_ok());
        refused(OP_USER_DISABLE, b"\x01a\x02", "a flag of 2");
        // `USER_LIST` takes no payload.
        assert!(matches!(
            read(&frame(VERSION, OP_USER_LIST, 1, b"x")),
            Err(ProtocolError::BadLength(1))
        ));
    }

    #[test]
    fn a_version_4_frame_is_refused_for_every_user_opcode() {
        for op in 26..=31 {
            assert!(matches!(
                read(&frame(4, op, 0, b"")),
                Err(ProtocolError::BadVersion(4))
            ));
        }
        // And a version 4 daemon's answer is refused by this client.
        let mut f = b"SRFC\x04\x00\x02\x00\0\0\0\0\0\0\0\0".to_vec();
        f.resize(RESPONSE_HEADER, 0);
        assert!(matches!(
            read_response(&mut &f[..]),
            Err(ProtocolError::BadVersion(4))
        ));
    }

    fn note_request(action: NoteAction) -> Request {
        Request::VarNote {
            target: Selector::Environment(slug("app"), env("prod")),
            name: vname("KEY"),
            action,
        }
    }

    #[test]
    fn the_note_requests_have_their_own_opcodes_and_layout() {
        let wire = |req: &Request| {
            let mut wire = Vec::new();
            write_request(&mut wire, req).unwrap();
            wire
        };
        let head = b"\x03\x03app\x04prod\x03KEY";
        for (action, op, rest) in [
            (NoteAction::Show, 48_u8, &b""[..]),
            (
                NoteAction::Set(secret("şifre \u{1F511}\n2".as_bytes())),
                49,
                "şifre \u{1F511}\n2".as_bytes(),
            ),
            (NoteAction::Clear, 50, b""),
        ] {
            let req = note_request(action);
            let mut want = b"SRFC\x0b".to_vec();
            want.push(op);
            let payload = [&head[..], rest].concat();
            want.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
            want.extend_from_slice(&payload);
            assert_eq!(wire(&req), want, "opcode {op}");
            assert_eq!(read(&want).unwrap(), req);
        }
        // Global and repository selectors, and an empty or non-UTF-8 text: the daemon checks
        // the text, the framing only carries it.
        for selector in all_selectors() {
            for text in [&b""[..], b"\xff\xfe", &[b'x'; MAX_NOTE_WIRE]] {
                let req = Request::VarNote {
                    target: selector.clone(),
                    name: vname("K"),
                    action: NoteAction::Set(secret(text)),
                };
                if selector == Selector::All {
                    assert!(matches!(
                        write_request(&mut Vec::new(), &req),
                        Err(ProtocolError::BadFields)
                    ));
                } else {
                    assert_eq!(roundtrip(&req), req);
                }
            }
        }
        // The text is never in a Debug output.
        let dbg = format!(
            "{:?}",
            note_request(NoteAction::Set(secret(b"marker-text")))
        );
        assert_eq!(dbg, "Request::VarNote([REDACTED])");
    }

    #[test]
    fn malformed_note_frames_are_refused() {
        let ok = b"\x01\x00\x00\x01K";
        assert!(read(&frame(VERSION, 48, 5, ok)).is_ok());
        assert!(read(&frame(VERSION, 49, 5, ok)).is_ok());
        assert!(read(&frame(VERSION, 50, 5, ok)).is_ok());
        // Show and clear carry nothing after the name; only set does.
        for op in [48, 50] {
            assert!(matches!(
                read(&frame(VERSION, op, 6, b"\x01\x00\x00\x01Kx")),
                Err(ProtocolError::BadFields)
            ));
        }
        // The text is limited to MAX_NOTE_WIRE, before anything is read.
        let head = b"\x01\x00\x00\x01K";
        let max = [&head[..], &[b'x'; MAX_NOTE_WIRE]].concat();
        assert!(read(&frame(VERSION, 49, u32::try_from(max.len()).unwrap(), &max)).is_ok());
        let over = u32::try_from(MAX_NOTE_PAYLOAD + 1).unwrap();
        assert!(matches!(
            read(&frame(VERSION, 49, over, &[])),
            Err(ProtocolError::BadLength(_))
        ));
        assert!(matches!(
            read(&frame(
                VERSION,
                48,
                u32::try_from(MAX_DELETE_PAYLOAD + 1).unwrap(),
                &[]
            )),
            Err(ProtocolError::BadLength(_))
        ));
        assert!(matches!(
            read(&frame(VERSION, 50, 0, b"")),
            Err(ProtocolError::BadLength(0))
        ));
        // Selector and name rules are those of the other variable requests.
        for (what, payload) in [
            ("all", &b"\x00\x00\x00\x01K"[..]),
            ("unknown kind", b"\x09\x00\x00\x01K"),
            ("repository without a name", b"\x02\x00\x00\x01K"),
            ("empty variable name", b"\x01\x00\x00\x00x"),
            ("bad variable name", b"\x01\x00\x00\x021x"),
            ("name longer than the payload", b"\x01\x00\x00\x09K"),
            ("name not UTF-8", b"\x01\x00\x00\x01\xff"),
        ] {
            for op in [48, 49, 50] {
                let len = u32::try_from(payload.len()).unwrap();
                assert!(
                    matches!(
                        read(&frame(VERSION, op, len, payload)),
                        Err(ProtocolError::BadFields | ProtocolError::BadLength(_))
                    ),
                    "{what} ({op})"
                );
            }
        }
        // A truncated payload, and an unwritable text.
        assert!(matches!(
            read(&frame(VERSION, 49, 9, ok)),
            Err(ProtocolError::Truncated)
        ));
        let long = note_request(NoteAction::Set(secret(&[b'x'; MAX_NOTE_WIRE + 1])));
        assert!(matches!(
            write_request(&mut Vec::new(), &long),
            Err(ProtocolError::BadLength(_))
        ));
        // 48 to 50 are served; the rest of 48 to 63 is reserved and not.
        for op in 51..=63 {
            assert!(matches!(
                read(&frame(VERSION, op, 0, b"")),
                Err(ProtocolError::BadOpcode(o)) if o == op
            ));
        }
    }

    #[test]
    fn a_note_body_roundtrips_and_refuses_anything_else() {
        for body in [
            NoteBody::None,
            NoteBody::Text("a\nb \u{15F}".into()),
            NoteBody::Damaged,
        ] {
            assert_eq!(NoteBody::decode(&body.encode()).unwrap(), body);
        }
        for bad in [
            &b""[..],
            b"\x00x",
            b"\x02x",
            b"\x03",
            b"\x01\xff",
            &[&[1_u8][..], &[b'x'; MAX_NOTE_WIRE + 1]].concat(),
        ] {
            assert!(
                matches!(NoteBody::decode(bad), Err(ProtocolError::BadBody)),
                "{bad:?}"
            );
        }
        // A text of the largest size is fine.
        let max = [&[1_u8][..], &[b'x'; MAX_NOTE_WIRE]].concat();
        assert!(NoteBody::decode(&max).is_ok());
    }
}
