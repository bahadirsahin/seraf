//! Counters for tests of the work class of the fetch path (ADR 0024): how many value reads,
//! decryptions and audit inserts a request did on this thread. Compiled only for tests and
//! with the `test-util` feature.

use std::cell::Cell;

thread_local! {
    static VALUE_READS: Cell<u64> = const { Cell::new(0) };
    static DECRYPTIONS: Cell<u64> = const { Cell::new(0) };
    static AUDIT_INSERTS: Cell<u64> = const { Cell::new(0) };
    static FORMAT_READS: Cell<u64> = const { Cell::new(0) };
    static ACCESS_LOADS: Cell<u64> = const { Cell::new(0) };
}

/// What a request did on this thread since [`reset`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// Reads of a stored value (`value_blob`).
    pub value_reads: u64,
    /// Decryptions of a stored value.
    pub decryptions: u64,
    /// Rows written to the audit log.
    pub audit_inserts: u64,
    /// Reads of the `format`, `file_name` and `line_count` columns of a version (ADR 0026).
    pub format_reads: u64,
    /// Loads of all the access tables from the database.
    pub access_loads: u64,
}

/// Sets this thread's counters to zero.
pub fn reset() {
    VALUE_READS.set(0);
    DECRYPTIONS.set(0);
    AUDIT_INSERTS.set(0);
    FORMAT_READS.set(0);
    ACCESS_LOADS.set(0);
}

/// This thread's counters.
#[must_use]
pub fn read() -> Work {
    Work {
        value_reads: VALUE_READS.get(),
        decryptions: DECRYPTIONS.get(),
        audit_inserts: AUDIT_INSERTS.get(),
        format_reads: FORMAT_READS.get(),
        access_loads: ACCESS_LOADS.get(),
    }
}

pub(crate) fn count_value_read() {
    VALUE_READS.set(VALUE_READS.get() + 1);
}

pub(crate) fn count_decryption() {
    DECRYPTIONS.set(DECRYPTIONS.get() + 1);
}

pub(crate) fn count_audit_insert() {
    AUDIT_INSERTS.set(AUDIT_INSERTS.get() + 1);
}

pub(crate) fn count_format_read() {
    FORMAT_READS.set(FORMAT_READS.get() + 1);
}

pub(crate) fn count_access_load() {
    ACCESS_LOADS.set(ACCESS_LOADS.get() + 1);
}
