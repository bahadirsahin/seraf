//! Unpadded, canonical base64url.

use base64ct::{Base64UrlUnpadded, Encoding};

/// Decodes unpadded base64url. Padding, whitespace, other alphabets and non-zero
/// trailing bits are refused.
pub(crate) fn decode(input: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(input).ok()?;
    Base64UrlUnpadded::decode_vec(text).ok()
}

/// Encodes as unpadded base64url.
#[cfg(test)]
pub(crate) fn encode(input: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 7 % 256).unwrap())
                .collect();
            assert_eq!(decode(encode(&data).as_bytes()).unwrap(), data);
        }
    }

    #[test]
    fn refuses_non_canonical_trailing_bits() {
        // "QQ" is the canonical form of 0x41; "QR" has non-zero trailing bits.
        assert_eq!(decode(b"QQ").unwrap(), vec![0x41]);
        assert!(decode(b"QR").is_none());
        // 3 chars carry 16 bits plus 2 spare bits.
        assert_eq!(decode(b"QUI").unwrap(), vec![0x41, 0x42]);
        assert!(decode(b"QUJ").is_none());
    }

    #[test]
    fn refuses_padding_whitespace_and_standard_alphabet() {
        assert!(decode(b"QQ==").is_none());
        assert!(decode(b"QU Q").is_none());
        assert!(decode(b"QUI\n").is_none());
        assert!(decode(b"a+b/").is_none());
        assert!(decode(b"Q").is_none());
        assert!(decode(&[0xff, 0xfe]).is_none());
    }
}
