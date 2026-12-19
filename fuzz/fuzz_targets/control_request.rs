//! The control socket, daemon side: a frame from any process of the same user.
//!
//! Properties: no panic; the request is read from at most the bytes the frame says; writing it
//! back gives the same bytes (the encoding is canonical); reading that again gives an equal
//! request. Assertion texts never name input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serafd::control::protocol::{read_request, write_request};

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    let Ok(request) = read_request(&mut input) else {
        return;
    };
    let used = data.len() - input.len();
    let mut out = Vec::new();
    assert!(
        write_request(&mut out, &request).is_ok(),
        "a request that was read cannot be written"
    );
    assert!(out == data[..used], "the encoding is not canonical");
    let mut again = out.as_slice();
    assert!(
        read_request(&mut again).is_ok_and(|r| r == request) && again.is_empty(),
        "a request changed on the second read"
    );
});
