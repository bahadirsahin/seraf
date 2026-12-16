//! The CA pin: SHA-256 of the CA certificate's `SubjectPublicKeyInfo`.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::digest::{SHA256, digest};

use crate::ca::CaCertificate;
use crate::error::PkiError;

const PREFIX: &str = "sha256:";

/// A pin of a CA's public key, written `sha256:<64 hex digits>`.
///
/// It is the SHA-256 of the DER `SubjectPublicKeyInfo`, the same value as
/// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256`.
/// It survives re-issuing the CA certificate with the same key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CaPin([u8; 32]);

impl CaPin {
    /// The pin of a CA certificate.
    #[must_use]
    pub fn of_certificate(cert: &CaCertificate) -> Self {
        cert.pin()
    }

    pub(crate) fn of_spki_der(spki: &[u8]) -> Self {
        let d = digest(&SHA256, spki);
        let mut out = [0_u8; 32];
        out.copy_from_slice(d.as_ref());
        Self(out)
    }

    /// Wraps the 32 hash bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 hash bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The first 8 hex digits, used in the CA's common name.
    #[must_use]
    pub fn short(&self) -> String {
        self.to_string()[PREFIX.len()..PREFIX.len() + 8].to_owned()
    }
}

impl fmt::Display for CaPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PREFIX)?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for CaPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CaPin({self})")
    }
}

impl FromStr for CaPin {
    type Err = PkiError;

    fn from_str(s: &str) -> Result<Self, PkiError> {
        let hex = s.strip_prefix(PREFIX).ok_or(PkiError::InvalidPin)?;
        if hex.len() != 64 {
            return Err(PkiError::InvalidPin);
        }
        let mut out = [0_u8; 32];
        for (slot, pair) in out.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            let hi = nibble(pair[0]).ok_or(PkiError::InvalidPin)?;
            let lo = nibble(pair[1]).ok_or(PkiError::InvalidPin)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_case_insensitive_hex() {
        let pin = CaPin::from_bytes([0xab; 32]);
        let text = pin.to_string();
        assert_eq!(text.len(), 71);
        assert_eq!(text.parse::<CaPin>().unwrap(), pin);
        let upper = format!("sha256:{}", text[7..].to_uppercase());
        assert_eq!(upper.parse::<CaPin>().unwrap(), pin);
        assert_eq!(pin.short(), "abababab");
    }

    #[test]
    fn rejects_malformed_pins() {
        let hex64 = "ab".repeat(32);
        for bad in [
            format!("sha1:{hex64}"),
            hex64.clone(),
            format!("SHA256:{hex64}"),
            format!("sha256:{}", &hex64[..63]),
            format!("sha256:{hex64}0"),
            format!("sha256:{}g", &hex64[..63]),
            format!("sha256: {}", &hex64[..63]),
            format!("sha256:{hex64}\n"),
            String::new(),
        ] {
            assert_eq!(bad.parse::<CaPin>(), Err(PkiError::InvalidPin), "{bad}");
        }
    }
}
