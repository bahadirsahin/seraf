//! The unauthenticated part of the runner API: an `Enroll` message (token text and a certificate
//! request) and a `Renew` message. Reached by anyone who can open a connection.
//!
//! Properties: no panic; a decoded message encodes and decodes to itself; a token that parses
//! gives a canonical text that parses to the same text. Assertion texts never name input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use seraf_pki::{EnrollmentToken, VerifiedCsr};
use seraf_proto::v1::{EnrollRequest, RenewRequest};

fn token(text: &[u8]) {
    if let Ok(parsed) = EnrollmentToken::parse(text) {
        let canonical = parsed.to_text();
        let again = EnrollmentToken::parse(canonical.expose_secret().as_bytes());
        assert!(
            again.is_ok_and(|t| t.to_text().expose_secret() == canonical.expose_secret()),
            "token text is not canonical"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = EnrollRequest::decode(data) {
        let again = EnrollRequest::decode(request.encode_to_vec().as_slice());
        assert!(again.is_ok_and(|a| a == request), "EnrollRequest changed");
        token(request.token.as_bytes());
        let _ = VerifiedCsr::from_der(&request.csr);
    }
    if let Ok(request) = RenewRequest::decode(data) {
        let again = RenewRequest::decode(request.encode_to_vec().as_slice());
        assert!(again.is_ok_and(|a| a == request), "RenewRequest changed");
        let _ = VerifiedCsr::from_der(&request.csr);
    }
    token(data);
});
