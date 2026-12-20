//! The access data as a volume writer or a backup can leave it: rows in the seven tables of
//! access data and the integrity row, with values the schema's own checks would refuse,
//! decoded and checked under a fixed test key.
//!
//! Property: no panic, whatever the rows hold.
#![no_main]

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use seraf_store::fuzzing::access_rows;

fuzz_target!(|data: &[u8]| {
    let mut bytes = Unstructured::new(data);
    access_rows(&mut seraf_fuzz::cells(&mut bytes));
});
