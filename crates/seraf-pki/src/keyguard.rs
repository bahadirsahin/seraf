//! A guard that wipes an rcgen key pair when it goes out of scope.
//!
//! rcgen's `KeyPair` implements `Zeroize` but not `Drop`, so its PKCS#8 bytes would
//! stay in freed memory.

use rcgen::KeyPair;
use zeroize::Zeroize;

use crate::error::PkiError;

pub(crate) struct KeyGuard(Option<KeyPair>);

impl KeyGuard {
    pub(crate) const fn new(key: KeyPair) -> Self {
        Self(Some(key))
    }

    pub(crate) fn get(&self) -> Result<&KeyPair, PkiError> {
        self.0.as_ref().ok_or(PkiError::Generate)
    }

    /// Hands the key on; the receiver is then responsible for wiping it.
    pub(crate) fn into_key(mut self) -> Result<KeyPair, PkiError> {
        self.0.take().ok_or(PkiError::Generate)
    }
}

impl Drop for KeyGuard {
    fn drop(&mut self) {
        if let Some(key) = self.0.as_mut() {
            key.zeroize();
        }
    }
}
