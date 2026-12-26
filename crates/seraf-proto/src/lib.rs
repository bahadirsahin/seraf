//! gRPC API definitions for Seraf (ADR 0019).
//!
//! The protobuf schema lives in `proto/seraf/v1/` at the repository root. The
//! Rust messages and the tonic client and server code are generated from it by
//! `build.rs` (with `protox`, so no `protoc` binary is needed) and exposed in
//! [`v1`]. This crate is a pure library: it has no server or client wiring.
//!
//! Two messages carry sensitive data: [`v1::Variable`] (its `value`) and
//! [`v1::EnrollRequest`] (its `token`). Both zeroize that field on drop and
//! print it redacted in `Debug`. Because they implement `Drop`, move a field
//! out with `std::mem::take`, never by destructuring.
//!
//! Only these struct fields are wiped. The buffers that prost encodes into
//! and decodes from, and the frames tonic sends, are not zeroized, so avoid
//! cloning these messages and keep their lifetime short. (serafd encodes a list
//! answer into a buffer of its own, which it wipes, before tonic copies it into
//! the frame.)

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// The codec and protobuf library the generated code is built on, for a server that puts an
/// encoded answer on the wire itself.
pub use tonic_prost;

/// Generated messages and services of the `seraf.v1` package.
pub mod v1 {
    #![allow(
        clippy::all,
        clippy::pedantic,
        clippy::nursery,
        missing_docs,
        unreachable_pub
    )]
    tonic::include_proto!("seraf.v1");
}

/// Protobuf package of the current API version.
pub const API_PACKAGE: &str = "seraf.v1";

/// The API revision this build speaks. An integer, raised only by a change
/// that breaks older clients.
pub const API_REVISION: u32 = 1;
/// The lowest client API revision the server accepts.
pub const MIN_CLIENT_API_REVISION: u32 = 1;
/// The lowest server API revision a client accepts.
pub const MIN_SERVER_API_REVISION: u32 = 1;

/// The only gRPC path accepted without a client certificate (ADR 0003).
pub const ENROLL_PATH: &str = "/seraf.v1.EnrollmentService/Enroll";

/// Largest request, in bytes.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Largest certificate signing request (DER), in bytes.
pub const MAX_CSR_BYTES: usize = 4096;
/// Most value bytes in one `ListVariables` answer.
pub const MAX_VALUE_BYTES_PER_LIST: usize = 4 * 1024 * 1024;
/// Largest response message, in bytes: the values plus room for names and
/// metadata.
pub const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
/// Most names in one request.
pub const MAX_NAMES: usize = 256;

/// Request metadata: the client's release version.
pub const HEADER_CLIENT_VERSION: &str = "seraf-client-version";
/// Response metadata: the server's release version.
pub const HEADER_SERVER_VERSION: &str = "seraf-server-version";
/// Metadata on requests and responses: the sender's API revision.
pub const HEADER_API_REVISION: &str = "seraf-api-revision";
/// Trailer on gRPC errors: the fixed reason string, see [`Reason`].
pub const HEADER_REASON: &str = "seraf-reason";
/// Request metadata: the caller's job token (a JWT), instead of a client
/// certificate. Sensitive.
pub const HEADER_ID_TOKEN: &str = "seraf-id-token";
/// Trailer on `too-many-requests` errors for a caller with a job token: the
/// name of the job identity. Sent only after the token was accepted.
pub const HEADER_IDENTITY: &str = "seraf-identity";
/// Largest job token, in bytes. Equal to the limit in `seraf-oidc`.
pub const MAX_ID_TOKEN_BYTES: usize = 8 * 1024;
/// Trailer on `rate-limited` errors: the seconds to wait before the same call can
/// succeed, a whole number of at least 1, rounded up.
pub const HEADER_RETRY_AFTER: &str = "seraf-retry-after";

/// The fixed reason carried in the `seraf-reason` trailer of a gRPC error.
///
/// Clients print their own message for each reason and fall back to the
/// server's message for a reason they do not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    NotFound,
    ContextDenied,
    ReenrollmentRequired,
    NoCertificate,
    UnknownCertificate,
    Revoked,
    Superseded,
    IdentityExpired,
    EnrollmentRefused,
    BadRequest,
    CsrRefused,
    SameKey,
    ClientTooOld,
    Sealed,
    RateLimited,
    TooManyRequests,
    TooLarge,
    BadToken,
    TokenExpired,
    NoTrust,
    ContextMismatch,
    IssuerUnavailable,
    TwoCredentials,
    AccessIntegrity,
    Internal,
}

impl Reason {
    /// Every reason, in the order of the ADR table.
    pub const ALL: [Reason; 25] = [
        Reason::NotFound,
        Reason::ContextDenied,
        Reason::ReenrollmentRequired,
        Reason::NoCertificate,
        Reason::UnknownCertificate,
        Reason::Revoked,
        Reason::Superseded,
        Reason::IdentityExpired,
        Reason::EnrollmentRefused,
        Reason::BadRequest,
        Reason::CsrRefused,
        Reason::SameKey,
        Reason::ClientTooOld,
        Reason::Sealed,
        Reason::RateLimited,
        Reason::TooManyRequests,
        Reason::TooLarge,
        Reason::BadToken,
        Reason::TokenExpired,
        Reason::NoTrust,
        Reason::ContextMismatch,
        Reason::IssuerUnavailable,
        Reason::TwoCredentials,
        Reason::AccessIntegrity,
        Reason::Internal,
    ];

    /// The string sent in the `seraf-reason` trailer.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::NotFound => "not-found",
            Reason::ContextDenied => "context-denied",
            Reason::ReenrollmentRequired => "reenrollment-required",
            Reason::NoCertificate => "no-certificate",
            Reason::UnknownCertificate => "unknown-certificate",
            Reason::Revoked => "revoked",
            Reason::Superseded => "superseded",
            Reason::IdentityExpired => "identity-expired",
            Reason::EnrollmentRefused => "enrollment-refused",
            Reason::BadRequest => "bad-request",
            Reason::CsrRefused => "csr-refused",
            Reason::SameKey => "same-key",
            Reason::ClientTooOld => "client-too-old",
            Reason::Sealed => "sealed",
            Reason::RateLimited => "rate-limited",
            Reason::TooManyRequests => "too-many-requests",
            Reason::TooLarge => "too-large",
            Reason::BadToken => "bad-token",
            Reason::TokenExpired => "token-expired",
            Reason::NoTrust => "no-trust",
            Reason::ContextMismatch => "context-mismatch",
            Reason::IssuerUnavailable => "issuer-unavailable",
            Reason::TwoCredentials => "two-credentials",
            Reason::AccessIntegrity => "access-integrity",
            Reason::Internal => "internal",
        }
    }

    /// Parses a reason string; `None` for one this build does not know.
    #[must_use]
    pub fn parse(s: &str) -> Option<Reason> {
        Reason::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const REDACTED: &str = "<redacted>";

impl fmt::Debug for v1::Variable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variable")
            .field("name", &self.name)
            .field("value", &REDACTED)
            .field("secured", &self.secured)
            .field("scope", &self.scope)
            .field("version", &self.version)
            .field("format", &self.format)
            .field("file_name", &self.file_name)
            .finish()
    }
}

impl fmt::Debug for v1::EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token", &REDACTED)
            .field("csr", &self.csr)
            .finish()
    }
}

impl v1::Variable {
    /// Overwrites the value with zeros and empties it.
    fn wipe(&mut self) {
        self.value.zeroize();
    }
}

impl Drop for v1::Variable {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl ZeroizeOnDrop for v1::Variable {}

impl v1::EnrollRequest {
    /// Overwrites the token with zeros and empties it.
    fn wipe(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for v1::EnrollRequest {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl ZeroizeOnDrop for v1::EnrollRequest {}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use v1::{EnrollRequest, Variable};

    // Fixtures are deliberately unlike real data; assertions below never print them.
    const VALUE: &str = "fixture-value-0f3a9c";
    const TOKEN: &str = "fixture-token-77d1e2";

    fn variable() -> Variable {
        Variable {
            name: "CRED_1".into(),
            value: VALUE.into(),
            secured: true,
            scope: v1::Scope::Repository as i32,
            version: 3,
            format: v1::ValueFormat::Text as i32,
            file_name: None,
        }
    }

    fn enroll_request() -> EnrollRequest {
        EnrollRequest {
            token: TOKEN.into(),
            csr: vec![1, 2, 3],
        }
    }

    // Test 25.
    #[test]
    fn debug_hides_value_and_token() {
        let v = variable();
        for text in [format!("{v:?}"), format!("{v:#?}")] {
            assert!(!text.contains(VALUE));
            assert!(text.contains("CRED_1"));
            assert!(text.contains("<redacted>"));
        }

        let e = enroll_request();
        for text in [format!("{e:?}"), format!("{e:#?}")] {
            assert!(!text.contains(TOKEN));
            assert!(text.contains("<redacted>"));
        }

        // Containing messages go through the same impl.
        let list = v1::ListVariablesResponse {
            variables: vec![variable()],
        };
        assert!(!format!("{list:?}").contains(VALUE));
        let get = v1::GetVariableResponse {
            variable: Some(variable()),
        };
        assert!(!format!("{get:?}").contains(VALUE));
    }

    // Test 26.
    #[test]
    fn drop_zeroizes_sensitive_fields() {
        fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
        zeroizes_on_drop::<Variable>();
        zeroizes_on_drop::<EnrollRequest>();

        let mut v = variable();
        v.wipe();
        assert_eq!(v.value.len(), 0);
        assert_eq!(v.name, "CRED_1");

        let mut e = enroll_request();
        e.wipe();
        assert_eq!(e.token.len(), 0);
        assert_eq!(e.csr, [1, 2, 3]);

        // Moving a field out with `mem::take` leaves nothing behind to wipe twice.
        let mut v = variable();
        let taken = std::mem::take(&mut v.value);
        assert_eq!(taken.len(), VALUE.len());
        assert_eq!(v.value.len(), 0);
    }

    // Test 27. The build script compiled both files without `protoc`; every
    // service, message and path the spec names must exist in the output.
    #[test]
    fn generated_code_is_complete() {
        use tonic::server::NamedService;
        use v1::enrollment_service_server::EnrollmentServiceServer;
        use v1::identity_service_server::IdentityServiceServer;
        use v1::variable_service_server::VariableServiceServer;

        // The generated client types exist too.
        let _ = std::any::type_name::<v1::variable_service_client::VariableServiceClient<()>>();
        let _ = std::any::type_name::<v1::enrollment_service_client::EnrollmentServiceClient<()>>();
        let _ = std::any::type_name::<v1::identity_service_client::IdentityServiceClient<()>>();

        assert_eq!(
            <VariableServiceServer<()> as NamedService>::NAME,
            "seraf.v1.VariableService"
        );
        assert_eq!(
            <EnrollmentServiceServer<()> as NamedService>::NAME,
            "seraf.v1.EnrollmentService"
        );
        assert_eq!(
            <IdentityServiceServer<()> as NamedService>::NAME,
            "seraf.v1.IdentityService"
        );
        assert_eq!(
            ENROLL_PATH,
            format!(
                "/{}/Enroll",
                <EnrollmentServiceServer<()> as NamedService>::NAME
            )
        );
        assert_eq!(API_PACKAGE, "seraf.v1");

        // Enroll and Renew answers carry every CA certificate as a list.
        let issued = v1::IssuedCertificate {
            certificate: vec![1],
            ca_certificates: vec![vec![2], vec![3]],
            not_after: 10,
        };
        let decoded = v1::IssuedCertificate::decode(issued.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded, issued);
        assert_eq!(decoded.ca_certificates.len(), 2);

        // `optional` fields keep "unset" apart from zero.
        let unset = v1::GetVariableRequest::default();
        assert_eq!(unset.version, None);
        let set = v1::GetVariableRequest {
            version: Some(0),
            ..Default::default()
        };
        let round = v1::GetVariableRequest::decode(set.encode_to_vec().as_slice()).unwrap();
        assert_eq!(round.version, Some(0));

        // Messages round-trip, with a context.
        let req = v1::ListVariablesRequest {
            context: Some(v1::Context {
                repository: "myapp".into(),
                environment: String::new(),
                environment_from_token: false,
            }),
            include_secured: true,
            names: vec!["A".into(), "B".into()],
        };
        let back = v1::ListVariablesRequest::decode(req.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, req);
        let _ = v1::ListVariableNamesResponse::default();
        let _ = v1::GetStatusResponse::default();
        let _ = v1::UnenrollResponse::default();
    }

    // Test 28.
    #[test]
    fn reason_strings_round_trip() {
        assert_eq!(Reason::ALL.len(), 25);
        let mut seen = std::collections::HashSet::new();
        for r in Reason::ALL {
            let s = r.as_str();
            assert_eq!(Reason::parse(s), Some(r));
            assert_eq!(r.to_string(), s);
            assert!(seen.insert(s), "duplicate reason string");
            assert!(
                s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "reason strings are lowercase kebab-case"
            );
        }
        assert_eq!(Reason::parse(""), None);
        assert_eq!(Reason::parse("Not-Found"), None);
        assert_eq!(Reason::parse("nope"), None);
        assert_eq!(Reason::ContextDenied.as_str(), "context-denied");
        assert_eq!(Reason::BadToken.as_str(), "bad-token");
        assert_eq!(Reason::TokenExpired.as_str(), "token-expired");
        assert_eq!(Reason::NoTrust.as_str(), "no-trust");
        assert_eq!(Reason::ContextMismatch.as_str(), "context-mismatch");
        assert_eq!(Reason::IssuerUnavailable.as_str(), "issuer-unavailable");
        assert_eq!(Reason::TwoCredentials.as_str(), "two-credentials");
    }

    // ADR 0027: the job token additions are optional fields and new values, so
    // old and new peers still read each other's messages.
    #[test]
    fn job_token_additions_are_additive() {
        assert_eq!(HEADER_ID_TOKEN, "seraf-id-token");
        assert_eq!(HEADER_IDENTITY, "seraf-identity");
        assert_eq!(MAX_ID_TOKEN_BYTES, 8192);
        assert_eq!(MAX_ID_TOKEN_BYTES, seraf_oidc::MAX_TOKEN_BYTES);
        assert_eq!(API_REVISION, 1);
        assert_eq!(v1::IdentityKind::Job as i32, 3);
        // The new field of `Context` is field 3 (varint); an old reader skips it.
        let ctx = v1::Context {
            repository: String::new(),
            environment: String::new(),
            environment_from_token: true,
        };
        assert_eq!(ctx.encode_to_vec(), [0x18, 0x01]);
        let old = v1::Context::decode([0x0a, 0x01, b'r'].as_slice()).unwrap();
        assert!(!old.environment_from_token);
        // `job_token` is field 8 (length-delimited) of `GetStatusResponse`.
        let status = v1::GetStatusResponse {
            job_token: Some(v1::JobTokenStatus {
                issuer: "github".into(),
                valid_until: 7,
                repository: "r".into(),
                environment: String::new(),
            }),
            ..Default::default()
        };
        assert_eq!(status.encode_to_vec()[0], 0x42);
        let back = v1::GetStatusResponse::decode(status.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, status);
        assert_eq!(v1::GetStatusResponse::default().job_token, None);
    }

    // ADR 0026: the fields are additive, with these numbers.
    #[test]
    fn value_formats_are_additive_and_keep_their_numbers() {
        assert_eq!(v1::ValueFormat::Unspecified as i32, 0);
        assert_eq!(v1::ValueFormat::Text as i32, 1);
        assert_eq!(v1::ValueFormat::Multiline as i32, 2);
        assert_eq!(v1::ValueFormat::File as i32, 3);
        // A message from a server that predates formats has neither field.
        let old = [0x0a, 0x01, b'A', 0x12, 0x01, b'v'];
        let v = Variable::decode(old.as_slice()).unwrap();
        assert_eq!(v.format, v1::ValueFormat::Unspecified as i32);
        assert_eq!(v.file_name, None);
        // The new fields are field 6 (varint) and 7 (string) of `Variable`.
        let mut file = variable();
        file.format = v1::ValueFormat::File as i32;
        file.file_name = Some("k.p12".into());
        let bytes = file.encode_to_vec();
        assert!(bytes.windows(2).any(|w| w == [0x30, 0x03]));
        assert!(bytes.windows(7).any(|w| w == b"\x3a\x05k.p12"));
        let back = Variable::decode(bytes.as_slice()).unwrap();
        assert_eq!(back.format, 3);
        assert_eq!(back.file_name.as_deref(), Some("k.p12"));
        // `VariableInfo.format` is field 7. A format number from the future survives.
        let info = v1::VariableInfo {
            format: 9,
            ..Default::default()
        };
        let bytes = info.encode_to_vec();
        assert_eq!(bytes, [0x38, 0x09]);
        assert_eq!(
            v1::VariableInfo::decode(bytes.as_slice()).unwrap().format,
            9
        );
        // The Debug output names the file but never the value.
        assert!(format!("{file:?}").contains("k.p12"));
        assert!(!format!("{file:?}").contains(VALUE));
    }

    #[test]
    fn constants_match_the_adr() {
        assert_eq!(API_REVISION, 1);
        assert_eq!(MAX_REQUEST_BYTES, 65_536);
        assert_eq!(MAX_CSR_BYTES, 4096);
        assert_eq!(MAX_VALUE_BYTES_PER_LIST, 4_194_304);
        assert_eq!(MAX_RESPONSE_BYTES, 5_242_880);
        assert_eq!(MAX_NAMES, 256);
        assert_eq!(HEADER_REASON, "seraf-reason");
        assert_eq!(HEADER_CLIENT_VERSION, "seraf-client-version");
        assert_eq!(HEADER_SERVER_VERSION, "seraf-server-version");
        assert_eq!(HEADER_API_REVISION, "seraf-api-revision");
    }
}
