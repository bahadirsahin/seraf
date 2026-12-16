//! Crockford base32 (ADR 0016 alphabet, upper case) for the token text.

pub(crate) const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Symbols per 5 bytes.
const GROUP_SYMBOLS: usize = 8;
const GROUP_BYTES: usize = 5;

/// Value of a symbol, accepting either case and reading `I`/`L` as `1` and `O` as `0`.
pub(crate) const fn symbol_value(byte: u8) -> Option<u8> {
    Some(match byte {
        b'0' | b'O' | b'o' => 0,
        b'1' | b'I' | b'i' | b'L' | b'l' => 1,
        b'2'..=b'9' => byte - b'0',
        b'A' | b'a' => 10,
        b'B' | b'b' => 11,
        b'C' | b'c' => 12,
        b'D' | b'd' => 13,
        b'E' | b'e' => 14,
        b'F' | b'f' => 15,
        b'G' | b'g' => 16,
        b'H' | b'h' => 17,
        b'J' | b'j' => 18,
        b'K' | b'k' => 19,
        b'M' | b'm' => 20,
        b'N' | b'n' => 21,
        b'P' | b'p' => 22,
        b'Q' | b'q' => 23,
        b'R' | b'r' => 24,
        b'S' | b's' => 25,
        b'T' | b't' => 26,
        b'V' | b'v' => 27,
        b'W' | b'w' => 28,
        b'X' | b'x' => 29,
        b'Y' | b'y' => 30,
        b'Z' | b'z' => 31,
        _ => return None,
    })
}

/// Appends the encoding of `bytes` (a multiple of 5 long) to `out`.
pub(crate) fn encode_into(bytes: &[u8], out: &mut String) {
    for chunk in bytes.as_chunks::<GROUP_BYTES>().0 {
        let mut acc = 0_u64;
        for &b in chunk {
            acc = (acc << 8) | u64::from(b);
        }
        for shift in (0..GROUP_SYMBOLS).rev() {
            let index = usize::try_from((acc >> (shift * 5)) & 0x1f).unwrap_or(0);
            out.push(char::from(ALPHABET[index]));
        }
    }
}

/// Decodes symbol values (each `0..32`, a multiple of 8 of them) into `out`.
pub(crate) fn decode_values(values: &[u8], out: &mut [u8]) {
    for (symbols, bytes) in values
        .as_chunks::<GROUP_SYMBOLS>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<GROUP_BYTES>().0.iter_mut())
    {
        let mut acc = 0_u64;
        for &v in symbols {
            acc = (acc << 5) | u64::from(v);
        }
        bytes.copy_from_slice(&acc.to_be_bytes()[3..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_bytes_make_eight_symbols() {
        let mut s = String::new();
        encode_into(&[0, 0, 0, 0, 0], &mut s);
        assert_eq!(s, "00000000");
        let mut s = String::new();
        encode_into(&[0xff; 5], &mut s);
        assert_eq!(s, "ZZZZZZZZ");
    }

    #[test]
    fn round_trip() {
        let bytes: Vec<u8> = (0..35).map(|i| i * 7 + 3).collect();
        let mut s = String::new();
        encode_into(&bytes, &mut s);
        assert_eq!(s.len(), 56);
        let values: Vec<u8> = s.bytes().map(|b| symbol_value(b).unwrap()).collect();
        let mut back = vec![0_u8; 35];
        decode_values(&values, &mut back);
        assert_eq!(back, bytes);
    }

    #[test]
    fn alphabet_symbols_decode_to_their_index() {
        for (i, &c) in ALPHABET.iter().enumerate() {
            assert_eq!(usize::from(symbol_value(c).unwrap()), i);
        }
        for c in *b"Uu- _!" {
            assert!(symbol_value(c).is_none());
        }
    }
}
