//! The saved refusal (ADR 0029): a small file beside the database that remembers that the
//! server refused its access data, so that a seal, a restart or a reboot does not clear it.
//!
//! The file is `<database>-access-refused`. **Its presence means "refused"**: an empty,
//! cut-off, foreign or damaged file refuses too, so every partial failure falls on the safe
//! side. Only `access accept`, `access reset`, `restore` and `init` remove it. It holds no
//! secret: the generations, the set MAC and the row MACs of the CAs of the data the server
//! verified last, and when it noticed.
//!
//! ```text
//! seraf-access-refused 1
//! master-key 2
//! noticed-at 1766188800
//! verified-generation 15
//! verified-set-mac <64 lower-case hex>
//! verified-ca 1 <64 lower-case hex row MAC>        (one line per CA, by ascending number)
//! mac <64 lower-case hex>
//! ```
//!
//! Every line ends with `\n`. Numbers are plain decimal with no sign and no leading zero. The
//! `mac` line is [`refusal_mac`] over all bytes before it, under the access key.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::integrity::{AccessKey, Mac, ca_mac, macs_equal, refusal_mac};
use super::snapshot::{AccessData, AccessSnapshot, IntegrityReport, hex};
use crate::crypto::MasterKey;
use crate::error::StoreError;

/// The file's name is the database's plus this.
const SUFFIX: &str = "-access-refused";
/// The most bytes a usable file has. A real one is under 500.
pub(crate) const MAX_BYTES: usize = 4096;
const HEADER: &str = "seraf-access-refused 1";

/// The file that belongs to the database file `db`.
pub(crate) fn path_for(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(SUFFIX);
    PathBuf::from(name)
}

// ---- the content ------------------------------------------------------------------------

/// The facts the file records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The master key the file was written under.
    pub master_key: u32,
    /// When the server noticed, Unix seconds.
    pub noticed_at: i64,
    /// The generation verified last.
    pub generation: u64,
    /// The set MAC of the data verified last.
    pub set_mac: Mac,
    /// The row MAC of each CA of the data verified last.
    pub cas: BTreeMap<u32, Mac>,
}

impl Finding {
    /// The finding for `snap`, the data verified last.
    pub(crate) fn of(
        key: &AccessKey,
        master_key: u32,
        noticed_at: i64,
        snap: &AccessSnapshot,
    ) -> Result<Self, StoreError> {
        let mut cas = BTreeMap::new();
        for (id, row) in &snap.data.cas {
            cas.insert(*id, ca_mac(key, row)?);
        }
        Ok(Self {
            master_key,
            noticed_at,
            generation: snap.generation,
            set_mac: snap.set_mac,
            cas,
        })
    }

    /// The bytes of the file.
    pub(crate) fn encode(&self, key: &AccessKey) -> Result<Vec<u8>, StoreError> {
        let mut text = String::new();
        let _ = writeln!(text, "{HEADER}");
        let _ = writeln!(text, "master-key {}", self.master_key);
        let _ = writeln!(text, "noticed-at {}", self.noticed_at);
        let _ = writeln!(text, "verified-generation {}", self.generation);
        let _ = writeln!(text, "verified-set-mac {}", hex(&self.set_mac));
        for (id, mac) in &self.cas {
            let _ = writeln!(text, "verified-ca {id} {}", hex(mac));
        }
        let mac = refusal_mac(key, text.as_bytes())?;
        let _ = writeln!(text, "mac {}", hex(&mac));
        if text.len() > MAX_BYTES {
            return Err(StoreError::Integrity);
        }
        Ok(text.into_bytes())
    }

    /// Whether the access data in `data` has exactly the CA rows this finding records.
    pub(crate) fn same_cas(&self, key: &AccessKey, data: &AccessData) -> bool {
        data.cas.len() == self.cas.len()
            && data.cas.iter().all(|(id, row)| {
                ca_mac(key, row)
                    .ok()
                    .zip(self.cas.get(id))
                    .is_some_and(|(mine, theirs)| macs_equal(&mine, theirs))
            })
    }

    /// Whether the CA row `id` with the row MAC `mac` is in the file.
    pub(crate) fn has_ca(&self, id: u32, mac: &Mac) -> bool {
        self.cas.get(&id).is_some_and(|m| macs_equal(mac, m))
    }

    /// Whether the report is of exactly the data verified last: the generation and the set
    /// MAC of the file, and every row passing its check.
    pub(crate) fn is_verified_data(&self, report: &IntegrityReport) -> bool {
        report.failed_rows.is_empty()
            && report.set_mac_ok
            && report.generation.unwrap_or(0) == self.generation
            && macs_equal(&report.fingerprint_mac, &self.set_mac)
    }
}

/// A file read into its parts, with its MAC not checked yet.
struct Parsed {
    finding: Finding,
    mac: Mac,
    /// The length of everything before the `mac` line.
    body_len: usize,
}

/// A canonical decimal number: digits only, no leading zero.
fn number(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if canonical { text.parse().ok() } else { None }
}

/// 64 lower-case hex characters as 32 bytes.
fn mac_from_hex(text: &str) -> Option<Mac> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let [hi, lo] = pair else { return None };
        *byte = digit(*hi)? << 4 | digit(*lo)?;
    }
    Some(out)
}

/// The strict reading of the file's bytes, a pure function: exactly the lines above, in that
/// order, each ending in `\n`, and nothing after the `mac` line.
fn parse(bytes: &[u8]) -> Option<Parsed> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split_inclusive('\n');
    let offset = std::cell::Cell::new(0_usize);
    let mut next = || -> Option<&str> {
        let line = lines.next()?;
        offset.set(offset.get() + line.len());
        line.strip_suffix('\n')
    };
    if next()? != HEADER {
        return None;
    }
    let master_key = u32::try_from(number(next()?.strip_prefix("master-key ")?)?).ok()?;
    let noticed_at = i64::try_from(number(next()?.strip_prefix("noticed-at ")?)?).ok()?;
    let generation = number(next()?.strip_prefix("verified-generation ")?)?;
    let set_mac = mac_from_hex(next()?.strip_prefix("verified-set-mac ")?)?;
    let mut cas = BTreeMap::new();
    let mut previous = 0_u32;
    loop {
        let body_len = offset.get();
        let line = next()?;
        if let Some(rest) = line.strip_prefix("verified-ca ") {
            let (id, mac) = rest.split_once(' ')?;
            let id = u32::try_from(number(id)?).ok()?;
            // Strictly ascending from 1: one reading per set.
            if id <= previous {
                return None;
            }
            previous = id;
            cas.insert(id, mac_from_hex(mac)?);
        } else {
            let mac = mac_from_hex(line.strip_prefix("mac ")?)?;
            if offset.get() != bytes.len() {
                return None;
            }
            return Some(Parsed {
                finding: Finding {
                    master_key,
                    noticed_at,
                    generation,
                    set_mac,
                    cas,
                },
                mac,
                body_len,
            });
        }
    }
}

/// Why a file that exists cannot be used. It still refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unusable {
    /// Cut off, damaged, foreign, of another version or too long.
    Damaged,
    /// Written under another master key.
    OtherKey { file: u32, database: u32 },
    /// Not read: the operating system's error, or what is wrong with the file.
    Unreadable(String),
}

impl Unusable {
    /// The reason in the words of the texts.
    pub(crate) fn reason(&self) -> String {
        match self {
            Self::Damaged => "it is damaged or was cut off".to_owned(),
            Self::OtherKey { file, database } => format!(
                "it was written under master key {file}, and this database uses master key {database}"
            ),
            Self::Unreadable(why) => format!("it cannot be read: {why}"),
        }
    }

    /// `(file's key, database's key)` if the file is from a later master key.
    pub(crate) const fn later_key(&self) -> Option<(u32, u32)> {
        match self {
            Self::OtherKey { file, database } if *file > *database => Some((*file, *database)),
            _ => None,
        }
    }
}

/// Reads `bytes` as the file of a database under `master_key`: the key number first, then
/// the MAC, then (already done by the parse) the strict form.
pub(crate) fn interpret(
    bytes: &[u8],
    key: &AccessKey,
    master_key: u32,
) -> Result<Finding, Unusable> {
    let parsed = parse(bytes).ok_or(Unusable::Damaged)?;
    if parsed.finding.master_key != master_key {
        return Err(Unusable::OtherKey {
            file: parsed.finding.master_key,
            database: master_key,
        });
    }
    let body = bytes.get(..parsed.body_len).ok_or(Unusable::Damaged)?;
    let want = refusal_mac(key, body).map_err(|_| Unusable::Damaged)?;
    if !macs_equal(&want, &parsed.mac) {
        return Err(Unusable::Damaged);
    }
    Ok(parsed.finding)
}

/// The properties of the file's format, for the `store_blob` fuzz target. `bytes` is read as
/// it is; if it has the strict form, it must be the only text for its facts, and the same facts
/// with the right MAC must read back, until one bit changes.
///
/// `interpret` alone would stop at the MAC, which a fuzzer cannot guess. The MAC in `bytes`
/// picks the bit to change instead.
#[cfg(fuzzing)]
pub(crate) fn fuzz_file(bytes: &[u8], mk: &MasterKey) {
    let key = AccessKey::derive(mk).expect("the key derivation works");
    let _ = interpret(bytes, &key, mk.id());
    let Some(parsed) = parse(bytes) else {
        return;
    };
    let finding = parsed.finding;
    let mut file = finding.encode(&key).expect("a file that was read fits");
    assert_eq!(
        file.get(..parsed.body_len),
        bytes.get(..parsed.body_len),
        "two texts for the same facts"
    );
    assert_eq!(file.len(), bytes.len(), "bytes after the end were accepted");
    assert!(
        interpret(&file, &key, finding.master_key).is_ok_and(|f| f == finding),
        "a written file did not read back"
    );
    let at = usize::from(u16::from_be_bytes([parsed.mac[0], parsed.mac[1]])) % file.len();
    file[at] ^= 1 << (parsed.mac[2] % 8);
    assert!(
        interpret(&file, &key, finding.master_key).is_err(),
        "a changed file was accepted"
    );
}

// ---- the file ---------------------------------------------------------------------------

fn flags() -> i32 {
    // No symlink is followed, and opening a FIFO never waits for the other end.
    nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK
}

/// Checks what was opened: a regular file with one link.
fn check_regular(file: &File) -> Result<std::fs::Metadata, io::Error> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    if meta.nlink() != 1 {
        return Err(io::Error::other("it has more than one hard link"));
    }
    Ok(meta)
}

/// What is at `path`: nothing (`Ok(None)`: only `NotFound` counts), its bytes, or why it
/// cannot be used. Never follows a symlink and never waits on a FIFO.
pub(crate) fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>, Unusable> {
    let unreadable = |e: io::Error| Unusable::Unreadable(e.to_string());
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(flags())
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(e)),
    };
    let meta = check_regular(&file).map_err(unreadable)?;
    if meta.len() > MAX_BYTES as u64 {
        return Err(Unusable::Damaged);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > MAX_BYTES {
        return Err(Unusable::Damaged);
    }
    Ok(Some(bytes))
}

/// What the file beside the database of `conn` says, read at unseal.
pub(crate) fn read_note(db: Option<&Path>, mk: &MasterKey) -> Note {
    let Some(db) = db else {
        return Note::none();
    };
    let path = path_for(db);
    let mut unusable_bytes = Vec::new();
    let kind = match read_bytes(&path) {
        Ok(None) => NoteKind::None,
        Ok(Some(bytes)) => match AccessKey::derive(mk)
            .map_err(|_| Unusable::Damaged)
            .and_then(|key| interpret(&bytes, &key, mk.id()))
        {
            Ok(finding) => NoteKind::Saved { finding, bytes },
            Err(why) => {
                unusable_bytes = bytes;
                NoteKind::Unusable(why)
            }
        },
        Err(why) => NoteKind::Unusable(why),
    };
    Note {
        path: Some(path),
        kind,
        unusable_bytes,
        rewrite_error: None,
    }
}

/// The steps of [`save`], for the faults tests inject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SavePoint {
    BeforeCreate,
    AfterCreate,
    AfterWrite,
}

/// Writes `bytes` to `path`. The file is opened without truncating, so a planted symlink,
/// FIFO or hard link is refused before anything is changed; it is never unlinked, so a full
/// disk usually still leaves the (empty) file, which refuses too. The file and then the
/// directory are synced.
pub(crate) fn save(
    path: &Path,
    bytes: &[u8],
    hook: &dyn Fn(SavePoint) -> io::Result<()>,
) -> io::Result<()> {
    hook(SavePoint::BeforeCreate)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(flags())
        .open(path)?;
    check_regular(&file)?;
    // The file may have been made by another user or with another mode.
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    hook(SavePoint::AfterCreate)?;
    file.set_len(0)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    hook(SavePoint::AfterWrite)?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Deletes a file left beside the database `db` by an earlier database, before a new one is
/// made there (`init`, `restore`). A file that cannot be deleted stops the caller: the new
/// database would be refused at its first unseal.
pub(crate) fn remove_leftover(db: &Path) -> Result<(), StoreError> {
    let path = path_for(db);
    if remove(&path)? {
        tracing::warn!(
            "removed {}, left behind by an earlier database",
            path.display()
        );
    }
    Ok(())
}

/// Removes the file. `Ok(false)` if there was none.
pub(crate) fn remove(path: &Path) -> io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                // Best effort: a delete that comes back after a crash refuses once more.
                let _ = File::open(dir).and_then(|d| d.sync_all());
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

// ---- the state --------------------------------------------------------------------------

/// What the failed state knows about the file.
#[derive(Clone, Debug)]
pub(crate) struct Note {
    /// The file; `None` for a database that is not a file.
    pub path: Option<PathBuf>,
    pub kind: NoteKind,
    /// What an unusable file held, if it could be read: it may name a later master key.
    pub unusable_bytes: Vec<u8>,
    /// Why an unusable file that was deleted while the server runs could not be made again.
    pub rewrite_error: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) enum NoteKind {
    /// No saved finding: the failure was found at unseal, or there is no file to keep.
    None,
    /// In the file, with the bytes that are there.
    Saved { finding: Finding, bytes: Vec<u8> },
    /// Not in the file (yet): the bytes are kept for a retry, and the error says why.
    Unsaved {
        finding: Finding,
        bytes: Vec<u8>,
        error: String,
    },
    /// The file exists and cannot be used.
    Unusable(Unusable),
}

impl Note {
    /// A note for a failure found at unseal, which is not saved.
    pub(crate) const fn none() -> Self {
        Self {
            path: None,
            kind: NoteKind::None,
            unusable_bytes: Vec::new(),
            rewrite_error: None,
        }
    }

    /// Why the refusal is not in the file, if it should be and is not.
    pub(crate) fn save_error(&self) -> Option<&str> {
        match &self.kind {
            NoteKind::Unsaved { error, .. } => Some(error),
            NoteKind::Unusable(_) => self.rewrite_error.as_deref(),
            NoteKind::None | NoteKind::Saved { .. } => None,
        }
    }

    /// The facts of the finding, saved or not.
    pub(crate) const fn finding(&self) -> Option<&Finding> {
        match &self.kind {
            NoteKind::Saved { finding, .. } | NoteKind::Unsaved { finding, .. } => Some(finding),
            NoteKind::None | NoteKind::Unusable(_) => None,
        }
    }

    /// Whether a file exists or is expected: a finding or an unusable file.
    pub(crate) const fn is_refusal(&self) -> bool {
        !matches!(self.kind, NoteKind::None)
    }

    /// What to tell an operator, if there is a file to tell about. `data` and `key` are the
    /// database's rows, to see whether they are still the data of the finding.
    pub(crate) fn facts(
        &self,
        compare: Option<(&IntegrityReport, &AccessData, &AccessKey)>,
    ) -> Option<Box<RefusalFacts>> {
        let path = self.path.as_ref()?.display().to_string();
        let kind = match &self.kind {
            NoteKind::None => return None,
            NoteKind::Unusable(why) => RefusalKind::Unusable {
                reason: why.reason(),
                later_key: why.later_key(),
            },
            NoteKind::Saved { finding, .. } | NoteKind::Unsaved { finding, .. } => {
                RefusalKind::Finding {
                    noticed_at: finding.noticed_at,
                    verified_generation: finding.generation,
                    is_verified_data: compare.is_some_and(|(r, _, _)| finding.is_verified_data(r)),
                    cas_differ: compare.is_some_and(|(_, d, k)| !finding.same_cas(k, d)),
                }
            }
        };
        Some(Box::new(RefusalFacts {
            path,
            save_error: self.save_error().map(str::to_owned),
            kind,
        }))
    }
}

/// What the saved refusal says, for an operator (ADR 0029). Part of the report of
/// `access verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalFacts {
    /// The file.
    pub path: String,
    /// Why the finding could not be written, if it could not.
    pub save_error: Option<String>,
    /// What the file says.
    pub kind: RefusalKind,
}

impl RefusalFacts {
    /// Whether the file holds a finding (and is not unusable).
    #[must_use]
    pub const fn is_finding(&self) -> bool {
        matches!(self.kind, RefusalKind::Finding { .. })
    }
}

/// What the saved refusal says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefusalKind {
    /// A finding: the server noticed that its access data was not the data it verified last.
    Finding {
        /// When it noticed, Unix seconds.
        noticed_at: i64,
        /// The generation verified last.
        verified_generation: u64,
        /// Whether the database holds exactly that data (generation, set MAC, every row).
        /// Only known to `access verify`.
        is_verified_data: bool,
        /// Whether the CA rows in the database differ from those the server verified last.
        /// Only known to `access verify`.
        cas_differ: bool,
    },
    /// The file exists and cannot be used.
    Unusable {
        /// Why, in words.
        reason: String,
        /// `(N, M)` if the file was written under a later master key N than the database's M.
        later_key: Option<(u32, u32)>,
    },
}

// ---- faults for tests -------------------------------------------------------------------

/// A fault to inject into the saved refusal, for tests.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalFault {
    /// Before the file is created.
    BeforeCreate,
    /// After the file was created and before anything is written.
    AfterCreate,
    /// After the file was written and synced.
    AfterWrite,
    /// After `access accept` committed, before the file is deleted.
    AfterAcceptCommit,
    /// After `access reset` committed, before the file is deleted.
    AfterResetCommit,
}

#[cfg(any(test, feature = "test-util"))]
impl RefusalFault {
    pub(crate) const fn hits(self, point: SavePoint) -> bool {
        matches!(
            (self, point),
            (Self::BeforeCreate, SavePoint::BeforeCreate)
                | (Self::AfterCreate, SavePoint::AfterCreate)
                | (Self::AfterWrite, SavePoint::AfterWrite)
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn key() -> AccessKey {
        AccessKey::from_bytes_for_tests([0x11; 32])
    }

    fn finding() -> Finding {
        let mut cas = BTreeMap::new();
        cas.insert(1, [0xa1; 32]);
        cas.insert(3, [0xa3; 32]);
        Finding {
            master_key: 2,
            noticed_at: 1_766_188_800,
            generation: 15,
            set_mac: [0xb2; 32],
            cas,
        }
    }

    /// The file as a person reads it, pinned byte for byte. The MAC was computed with
    /// Python's `hashlib.blake2b(data, digest_size=32, key=bytes([0x11] * 32))`, an
    /// implementation independent of this crate, over `lp8("seraf/access-refusal") | 0x01 |
    /// lp16(body)`.
    const VECTOR_MAC: &str = "5c2181957308d62e0e9ee446bcdeff8eba1f2b803f564692b9b0d7d3e31bae2e";

    #[test]
    fn the_file_has_this_form_and_this_mac() {
        let want = format!(
            "seraf-access-refused 1\nmaster-key 2\nnoticed-at 1766188800\nverified-generation 15\n\
             verified-set-mac {}\nverified-ca 1 {}\nverified-ca 3 {}\nmac {VECTOR_MAC}\n",
            "b2".repeat(32),
            "a1".repeat(32),
            "a3".repeat(32),
        );
        let bytes = finding().encode(&key()).unwrap();
        assert_eq!(String::from_utf8(bytes.clone()).unwrap(), want);
        // And it reads back.
        assert_eq!(interpret(&bytes, &key(), 2), Ok(finding()));
    }

    /// The seed of the fuzz target has the same form; `write_fuzz_seeds` in serafd writes it.
    #[test]
    fn the_fuzz_seed_still_has_this_form() {
        let seed = include_bytes!("../../../../fuzz/seeds/store_blob/refusal-file");
        let (kind, body) = seed.split_first().unwrap();
        assert_eq!(*kind, 5);
        assert_eq!(parse(body).unwrap().finding, finding());
    }

    #[test]
    fn the_file_holds_no_key_name_or_verifier() {
        let bytes = finding().encode(&key()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.is_ascii());
        assert!(text.lines().all(|l| {
            [
                "seraf-access-refused",
                "master-key",
                "noticed-at",
                "verified-generation",
                "verified-set-mac",
                "verified-ca",
                "mac",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        }));
        assert!(text.len() < 512, "{}", text.len());
    }

    #[test]
    fn a_file_with_no_cas_reads_back() {
        let mut f = finding();
        f.cas.clear();
        let bytes = f.encode(&key()).unwrap();
        assert_eq!(interpret(&bytes, &key(), 2), Ok(f));
    }

    #[test]
    fn every_single_flipped_byte_is_refused() {
        let bytes = finding().encode(&key()).unwrap();
        for i in 0..bytes.len() {
            for bit in 0..8 {
                let mut bad = bytes.clone();
                bad[i] ^= 1 << bit;
                assert!(
                    interpret(&bad, &key(), 2).is_err(),
                    "byte {i} bit {bit} was accepted"
                );
            }
        }
    }

    #[test]
    fn every_cut_off_prefix_is_refused() {
        let bytes = finding().encode(&key()).unwrap();
        for n in 0..bytes.len() {
            assert!(interpret(&bytes[..n], &key(), 2).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn extra_bytes_and_lines_are_refused() {
        let bytes = finding().encode(&key()).unwrap();
        let mut more = bytes.clone();
        more.push(b'\n');
        assert!(parse(&more).is_none());
        let mut more = bytes.clone();
        more.extend_from_slice(b"x");
        assert!(parse(&more).is_none());
        let mut crlf = String::from_utf8(bytes).unwrap().replace('\n', "\r\n");
        crlf.push('\n');
        assert!(parse(crlf.as_bytes()).is_none());
    }

    #[test]
    fn the_form_is_strict() {
        let good = String::from_utf8(finding().encode(&key()).unwrap()).unwrap();
        let cases = [
            good.replace("master-key 2", "master-key 02"),
            good.replace("master-key 2", "master-key +2"),
            good.replace("verified-generation 15", "verified-generation 0x0f"),
            good.replace("noticed-at 1766188800", "noticed-at -1"),
            good.replace("seraf-access-refused 1", "seraf-access-refused 2"),
            good.replace("verified-ca 1 ", "verified-ca 0 "),
            // Not ascending.
            good.replace("verified-ca 3 ", "verified-ca 1 "),
            // Upper-case hex.
            good.replace("b2b2", "B2B2"),
            // Lines out of order.
            good.replace(
                "master-key 2\nnoticed-at 1766188800\n",
                "noticed-at 1766188800\nmaster-key 2\n",
            ),
        ];
        for bad in cases {
            assert!(parse(bad.as_bytes()).is_none(), "{bad}");
        }
        assert!(parse(good.as_bytes()).is_some());
    }

    #[test]
    fn a_file_over_the_cap_is_refused_without_reading_it_all() {
        let big = vec![b'a'; MAX_BYTES + 1];
        assert!(parse(&big).is_none());
        assert_eq!(interpret(&big, &key(), 2), Err(Unusable::Damaged));
    }

    #[test]
    fn another_master_key_is_told_apart_before_the_mac_is_checked() {
        let bytes = finding().encode(&key()).unwrap();
        assert_eq!(
            interpret(&bytes, &key(), 5),
            Err(Unusable::OtherKey {
                file: 2,
                database: 5
            })
        );
        let wrong_key = AccessKey::from_bytes_for_tests([0x22; 32]);
        assert_eq!(interpret(&bytes, &wrong_key, 2), Err(Unusable::Damaged));
        assert_eq!(
            Unusable::OtherKey {
                file: 3,
                database: 2
            }
            .later_key(),
            Some((3, 2))
        );
        assert_eq!(
            Unusable::OtherKey {
                file: 1,
                database: 2
            }
            .later_key(),
            None
        );
    }
}
