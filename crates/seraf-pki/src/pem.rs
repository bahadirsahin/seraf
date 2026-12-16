//! PEM helpers for certificate bundles.

use rustls_pki_types::CertificateDer;
use x509_parser::pem::Pem;
use zeroize::Zeroizing;

use crate::error::PkiError;

const MAX_PEM_LEN: usize = 1 << 20;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Upper bound on the size of a PEM block of `der_len` bytes with `label`.
pub(crate) const fn pem_len(label: &str, der_len: usize) -> usize {
    let b64 = der_len.div_ceil(3) * 4;
    2 * label.len() + 32 + b64 + b64.div_ceil(64)
}

/// Appends one PEM block to `out`, with 64-character lines. Nothing but `out`
/// holds the encoded bytes, so a `Zeroizing<String>` sized with [`pem_len`] ends up
/// as the only copy.
pub(crate) fn write_pem(label: &str, der: &[u8], out: &mut String) {
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in der.chunks(48) {
        for chunk in line.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0_u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    let idx = usize::try_from((n >> (18 - 6 * i)) & 0x3f).unwrap_or(0);
                    out.push(char::from(B64[idx]));
                } else {
                    out.push('=');
                }
            }
        }
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
}

fn b64_value(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

/// Strict base64 decoding of a PEM body: whitespace is skipped, padding is required
/// and only allowed at the end. The result is zeroized on drop.
pub(crate) fn decode_b64(body: &str) -> Option<Zeroizing<Vec<u8>>> {
    // Pre-sized so `extend` never reallocates and leaves key bytes behind.
    let mut symbols = Zeroizing::new(Vec::with_capacity(body.len()));
    symbols.extend(body.bytes().filter(|b| !b.is_ascii_whitespace()));
    if symbols.is_empty() || !symbols.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(symbols.len() / 4 * 3));
    let groups = symbols.len() / 4;
    for (g, quad) in symbols.as_chunks::<4>().0.iter().enumerate() {
        let last = g + 1 == groups;
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0_u32;
        for &c in &quad[..4 - pad] {
            n = (n << 6) | u32::from(b64_value(c)?);
        }
        n <<= 6 * u32::try_from(pad).ok()?;
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

/// Encodes certificates as consecutive `CERTIFICATE` PEM blocks.
#[must_use]
pub fn certificates_to_pem(certs: &[CertificateDer<'_>]) -> String {
    let mut out = String::new();
    for cert in certs {
        write_pem("CERTIFICATE", cert.as_ref(), &mut out);
    }
    out
}

/// Reads one or more `CERTIFICATE` PEM blocks.
///
/// # Errors
///
/// [`PkiError::Pem`] if the input is too large, holds no certificate, is malformed,
/// or holds a block with another label (for example a private key).
pub fn certificates_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, PkiError> {
    if pem.len() > MAX_PEM_LEN {
        return Err(PkiError::Pem);
    }
    let mut out = Vec::new();
    for block in Pem::iter_from_buffer(pem) {
        let block = block.map_err(|_| PkiError::Pem)?;
        if block.label != "CERTIFICATE" || block.contents.is_empty() {
            return Err(PkiError::Pem);
        }
        out.push(CertificateDer::from(block.contents));
    }
    if out.is_empty() {
        return Err(PkiError::Pem);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_padding_lengths() {
        for len in 1..200_usize {
            let der: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 31 % 251).unwrap())
                .collect();
            let certs = [
                CertificateDer::from(der.clone()),
                CertificateDer::from(vec![1, 2, 3]),
            ];
            let pem = certificates_to_pem(&certs);
            let back = certificates_from_pem(pem.as_bytes()).unwrap();
            assert_eq!(back.len(), 2);
            assert_eq!(back[0].as_ref(), der.as_slice());
            assert_eq!(back[1].as_ref(), &[1, 2, 3]);
        }
    }

    #[test]
    fn decoder_is_strict_and_matches_the_encoder() {
        let mut out = String::new();
        write_pem("X", &[1, 2, 3, 4], &mut out);
        assert_eq!(out, "-----BEGIN X-----\nAQIDBA==\n-----END X-----\n");
        assert!(out.len() <= pem_len("X", 4));
        assert_eq!(decode_b64("AQID BA==\n").unwrap().as_slice(), &[1, 2, 3, 4]);
        for bad in [
            "",
            "AQIDBA=",
            "AQIDBA=A",
            "AQ==AQID",
            "AQI*",
            "A===",
            "AQIDBA====",
        ] {
            assert!(decode_b64(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn rejects_other_content() {
        assert_eq!(certificates_from_pem(b""), Err(PkiError::Pem));
        assert_eq!(certificates_from_pem(b"hello"), Err(PkiError::Pem));
        let key = "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n";
        assert_eq!(certificates_from_pem(key.as_bytes()), Err(PkiError::Pem));
        assert_eq!(
            certificates_from_pem(&vec![b'a'; MAX_PEM_LEN + 1]),
            Err(PkiError::Pem)
        );
    }
}
