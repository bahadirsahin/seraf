//! Standard Webhooks signatures (version `v1`, HMAC-SHA256), as ADR 0024 specifies.
//!
//! The signed content is `webhook-id + "." + webhook-timestamp + "." + body`. The key is the
//! secret's 32 raw bytes: the receiver decodes the base64 after `whsec_` and gets the same
//! bytes. The result is `v1,` and the base64 of the MAC. Only one signature is ever sent.

use base64ct::{Base64, Encoding as _};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// The `webhook-signature` header value for a message, or `None` if the MAC cannot be keyed
/// (HMAC takes any key length, so it never happens).
#[must_use]
pub fn signature(key: &[u8], id: &str, timestamp: i64, body: &[u8]) -> Option<String> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).ok()?;
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    Some(format!(
        "v1,{}",
        Base64::encode_string(&mac.finalize().into_bytes())
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The reference example of the Standard Webhooks libraries: the secret
    /// `whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw`, message `msg_p5jXN8AQM9LWM0D4loKWxJek`, time
    /// 1614265330 and body `{"test": 2432232314}`. Cross-checked with an independent HMAC
    /// (Python's `hmac` and `hashlib`):
    ///
    /// ```text
    /// hmac.new(base64.b64decode("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"),
    ///          b'msg_p5jXN8AQM9LWM0D4loKWxJek.1614265330.{"test": 2432232314}',
    ///          hashlib.sha256).digest()
    /// ```
    #[test]
    fn the_standard_webhooks_reference_vector() {
        let secret = Base64::decode_vec("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        let got = signature(
            &secret,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            br#"{"test": 2432232314}"#,
        )
        .unwrap();
        assert_eq!(got, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
    }

    #[test]
    fn every_part_of_the_message_changes_the_signature() {
        let key = [7_u8; 32];
        let base = signature(&key, "evt_1", 100, b"{}").unwrap();
        assert!(base.starts_with("v1,"));
        // 32 bytes of MAC in base64 with padding: 44 characters.
        assert_eq!(base.len(), 3 + 44);
        for other in [
            signature(&key, "evt_2", 100, b"{}"),
            signature(&key, "evt_1", 101, b"{}"),
            signature(&key, "evt_1", 100, b"{ }"),
            signature(&[8_u8; 32], "evt_1", 100, b"{}"),
        ] {
            assert_ne!(other.unwrap(), base);
        }
        // The same inputs always give the same signature.
        assert_eq!(signature(&key, "evt_1", 100, b"{}").unwrap(), base);
        // The separators matter: moving a dot between id, time and body changes the content.
        assert_ne!(
            signature(&key, "evt_1.1", 0, b"{}").unwrap(),
            signature(&key, "evt_1", 10, b"{}").unwrap()
        );
    }
}
