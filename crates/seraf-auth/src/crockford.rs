//! Crockford base32, as used for temporary passwords and recovery codes (ADR 0016).

use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Encodes bytes without padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits = 0_u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Normalizes typed input: upper case, `I`/`L` to `1`, `O` to `0`, `-` and spaces dropped.
/// Returns `None` unless exactly `expected_len` alphabet characters remain.
pub(crate) fn canonicalize(input: &str, expected_len: usize) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(expected_len));
    for c in input.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            u => u,
        };
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
            return None;
        }
        if out.len() >= expected_len {
            return None;
        }
        out.push(c);
    }
    (out.len() == expected_len).then_some(out)
}

/// Whether every character of `s` is in the alphabet.
#[cfg(test)]
pub(crate) fn in_alphabet(s: &str) -> bool {
    s.bytes().all(|b| ALPHABET.contains(&b))
}

/// Groups `s` in fours separated by `-`.
pub(crate) fn group(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 4);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}
