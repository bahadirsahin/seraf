//! The requests of an enrolled caller: every variable request is decoded, and serafd's checks
//! of the context and the name run on what it holds.
//!
//! The first byte picks the message type. Properties: no panic; a decoded message encodes and
//! decodes to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use seraf_proto::v1::{GetVariableRequest, ListVariableNamesRequest, ListVariablesRequest};
use serafd::api::variables::fuzzing::{context, name};

fn again<M: Message + Default + PartialEq>(message: &M) {
    let back = M::decode(message.encode_to_vec().as_slice());
    assert!(back.is_ok_and(|b| &b == message), "a message changed");
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            if let Ok(request) = GetVariableRequest::decode(body) {
                again(&request);
                context(request.context);
                name(&request.name);
            }
        }
        1 => {
            if let Ok(request) = ListVariablesRequest::decode(body) {
                again(&request);
                context(request.context);
            }
        }
        _ => {
            if let Ok(request) = ListVariableNamesRequest::decode(body) {
                again(&request);
                context(request.context);
            }
        }
    }
});
