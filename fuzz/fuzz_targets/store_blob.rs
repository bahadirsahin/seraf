//! What a writer of the volume or of a backup file controls, in the store's byte formats:
//! value blobs, wrapped master keys, the keystore and recovery rows, recovery key text and the
//! file of a saved refusal.
//!
//! The first byte picks the entry. A fixed test key, cheap KDF parameters, no real secret.
//! Properties: no panic; a sealed value opens to its plaintext and one changed bit makes it
//! fail; a recovery key text that parses writes back to a text that parses to the same key; a
//! refusal file has one text for its facts.
#![no_main]

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use seraf_store::fuzzing::{keystore_rows, refusal_file, value_blob, wrapped_key};
use seraf_store::{Passphrase, RecoveryKey};

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    match kind % 6 {
        0 => {
            let plaintext = &body[..body.len().min(512)];
            value_blob(
                body,
                plaintext,
                body.len().wrapping_mul(31) ^ usize::from(*kind),
            );
        }
        1 => wrapped_key(body, 1),
        2 => {
            let mut bytes = Unstructured::new(body);
            keystore_rows(&mut seraf_fuzz::cells(&mut bytes));
        }
        3 => {
            if let Ok(key) = RecoveryKey::parse(body) {
                let again = RecoveryKey::parse(key.to_text().expose_secret().as_bytes());
                assert!(
                    again.is_ok_and(|a| a.same_key(&key)),
                    "a recovery key text changed its key"
                );
            }
        }
        4 => {
            let _ = Passphrase::from_bytes(body);
        }
        _ => refusal_file(body),
    }
});
