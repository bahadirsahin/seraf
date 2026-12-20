//! The control socket, client side: a reply frame and the record decoders for its body. A
//! daemon is trusted, but the socket's directory is not.
//!
//! The first byte picks what is decoded. Properties: no panic; where an encoder exists,
//! decode then encode gives the same bytes. Assertion texts name the type, never input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serafd::control::cas::{CaActivateRecord, CaPlanRecord, CaReplaceRecord, CaRotateRecord};
use serafd::control::protocol::{decode_list, encode_list, read_response, write_response};
use serafd::control::records::{
    BackupSummaryRecord, CaInfo, RekeyOutcomeRecord, RekeyPlanRecord, RuleReply, StatusInfo,
    TokenReply, decode_envs, decode_generation, decode_identities, decode_rules, encode_envs,
    encode_generation, encode_identities, encode_rules,
};
use serafd::control::rows_removal::RemovalPlanRecord;
use serafd::control::webhook::SecretRecord;
use serafd::control::{TempPasswordReply, decode_users, encode_users};

/// Decode, and when it decodes, encode and compare the bytes.
macro_rules! canonical {
    ($type:ty, $body:expr) => {
        if let Ok(value) = <$type>::decode($body) {
            if let Ok(bytes) = value.encode() {
                assert!(
                    bytes[..] == *$body,
                    concat!(stringify!($type), " is not canonical")
                );
            }
        }
    };
}

macro_rules! canonical_list {
    ($decode:ident, $encode:ident, $body:expr) => {
        if let Ok(value) = $decode($body) {
            if let Ok(bytes) = $encode(&value) {
                assert!(
                    bytes[..] == *$body,
                    concat!(stringify!($decode), " is not canonical")
                );
            }
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    match kind % 21 {
        0 => {
            let mut input = body;
            if let Ok(response) = read_response(&mut input) {
                let used = body.len() - input.len();
                let mut out = Vec::new();
                assert!(
                    write_response(&mut out, &response).is_ok(),
                    "reply not written"
                );
                assert!(out == body[..used], "a reply is not canonical");
            }
        }
        1 => canonical_list!(decode_identities, encode_identities, body),
        2 => canonical_list!(decode_rules, encode_rules, body),
        3 => canonical_list!(decode_envs, encode_envs, body),
        4 => canonical_list!(decode_users, encode_users, body),
        5 => {
            if let Ok(listing) = decode_list(body) {
                if let Ok(bytes) = encode_list(&listing.entries, listing.now) {
                    assert!(bytes[..] == *body, "decode_list is not canonical");
                }
            }
        }
        6 => {
            if let Ok(info) = StatusInfo::decode(body) {
                assert!(info.encode()[..] == *body, "StatusInfo is not canonical");
            }
        }
        7 => {
            if let Ok(reply) = RuleReply::decode(body) {
                assert!(reply.encode()[..] == *body, "RuleReply is not canonical");
            }
        }
        8 => {
            if let Ok(generation) = decode_generation(body) {
                assert!(
                    encode_generation(generation)[..] == *body,
                    "the generation is not canonical"
                );
            }
        }
        9 => canonical!(CaInfo, body),
        10 => canonical!(TokenReply, body),
        11 => canonical!(RekeyPlanRecord, body),
        12 => canonical!(RekeyOutcomeRecord, body),
        13 => canonical!(BackupSummaryRecord, body),
        14 => canonical!(CaPlanRecord, body),
        15 => canonical!(CaRotateRecord, body),
        16 => canonical!(CaActivateRecord, body),
        17 => canonical!(CaReplaceRecord, body),
        18 => canonical!(SecretRecord, body),
        19 => canonical!(TempPasswordReply, body),
        _ => canonical!(RemovalPlanRecord, body),
    }
});
