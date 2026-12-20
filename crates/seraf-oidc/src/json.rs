//! The one strict JSON reader used for tokens and key sets: `serde_json`, with stricter rules.
//!
//! It refuses: invalid UTF-8, duplicate member names at every level (compared after
//! unescaping, so `"iss"` and `"\u0069ss"` are the same name), nesting deeper than
//! [`MAX_DEPTH`], more than [`MAX_MEMBERS`] members in an object or items in an array,
//! lone surrogate escapes, raw control characters in strings and any data after the
//! value. Numbers keep only what the callers need: an integer that fits in `i64`, or
//! "some other number".

use std::cell::Cell;

use serde::Deserializer;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

/// Deepest allowed nesting of arrays and objects. The top-level value has depth 1.
pub(crate) const MAX_DEPTH: usize = 8;
/// Most members of one object, or items of one array.
pub(crate) const MAX_MEMBERS: usize = 64;

/// Why a document was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsonError {
    /// Not valid JSON (or not valid UTF-8).
    Syntax,
    /// A member name appears twice in one object.
    DuplicateKey,
    /// Nesting depth or member count over the limit.
    Limit,
}

/// A parsed JSON value. `Debug` shows the kind only, never the content.
#[derive(PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// An integer written without fraction or exponent that fits in `i64`.
    Int(i64),
    /// Any other number (fraction, exponent, `-0`, or an integer outside `i64`) that `f64` can hold;
    /// a larger one is a syntax error.
    OtherNumber,
    Str(String),
    Array(Vec<Value>),
    Object(Object),
}

/// A JSON object whose member names are unique. `Debug` shows nothing but the type.
#[derive(PartialEq)]
pub(crate) struct Object(Vec<(String, Value)>);

impl std::fmt::Debug for Object {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Object").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Value::Null => "Null",
            Value::Bool(_) => "Bool",
            Value::Int(_) => "Int",
            Value::OtherNumber => "OtherNumber",
            Value::Str(_) => "Str",
            Value::Array(_) => "Array",
            Value::Object(_) => "Object",
        };
        f.write_str(kind)
    }
}

impl Object {
    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}

impl Value {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    pub(crate) fn into_object(self) -> Option<Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
}

/// Parses one JSON document, with the usual limit of [`MAX_MEMBERS`] members or items per object
/// or array.
pub(crate) fn parse(input: &[u8]) -> Result<Value, JsonError> {
    parse_limited(input, MAX_MEMBERS)
}

/// Parses one JSON document with `max_members` as the most members of one object or items of
/// one array. The caller chooses it: tokens and key sets use [`MAX_MEMBERS`]; a discovery
/// document, which lists many scopes and claims, uses more. The depth limit does not change.
pub(crate) fn parse_limited(input: &[u8], max_members: usize) -> Result<Value, JsonError> {
    // serde's errors carry text only, so the reason for a refusal of our own goes here.
    let refused = Cell::new(None);
    let mut reader = serde_json::Deserializer::from_slice(input);
    let strict = Strict {
        depth: 1,
        max_members,
        refused: &refused,
    };
    strict
        .deserialize(&mut reader)
        .and_then(|value| reader.end().map(|()| value))
        .map_err(|_| refused.get().unwrap_or(JsonError::Syntax))
}

/// Builds a [`Value`] from what `serde_json` reads, and refuses what it would accept: a
/// repeated member name, and documents over the limits. The limits apply while reading, so
/// nothing over them is ever built.
#[derive(Clone, Copy)]
struct Strict<'r> {
    /// The depth of the value about to be read.
    depth: usize,
    /// The most members of one object or items of one array.
    max_members: usize,
    refused: &'r Cell<Option<JsonError>>,
}

impl Strict<'_> {
    fn refuse<E: de::Error>(self, why: JsonError) -> E {
        self.refused.set(Some(why));
        E::custom("refused")
    }

    /// The reader for the members or items of this value, unless it is nested too deeply.
    fn inner<E: de::Error>(self) -> Result<Self, E> {
        if self.depth > MAX_DEPTH {
            return Err(self.refuse(JsonError::Limit));
        }
        Ok(Self {
            depth: self.depth + 1,
            ..self
        })
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, reader: D) -> Result<Value, D::Error> {
        reader.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::Int(n))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(i64::try_from(n).map_or(Value::OtherNumber, Value::Int))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
        Ok(Value::OtherNumber)
    }

    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::Str(s.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let inner = self.inner()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(inner)? {
            if items.len() >= self.max_members {
                return Err(self.refuse(JsonError::Limit));
            }
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let inner = self.inner()?;
        let mut members: Vec<(String, Value)> = Vec::new();
        while let Some(name) = map.next_key::<String>()? {
            if members.iter().any(|(known, _)| *known == name) {
                return Err(self.refuse(JsonError::DuplicateKey));
            }
            if members.len() >= self.max_members {
                return Err(self.refuse(JsonError::Limit));
            }
            members.push((name, map.next_value_seed(inner)?));
        }
        Ok(Value::Object(Object(members)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(text: &str) -> Object {
        parse(text.as_bytes()).unwrap().into_object().unwrap()
    }

    #[test]
    fn parses_basic_values() {
        let o = obj(r#" {"a": 1, "b": "x", "c": [true, false, null], "d": {"e": -5}} "#);
        assert_eq!(o.get("a"), Some(&Value::Int(1)));
        assert_eq!(o.get("b").and_then(Value::as_str), Some("x"));
        assert_eq!(
            o.get("c").and_then(Value::as_array).map(<[Value]>::len),
            Some(3)
        );
        assert!(o.get("d").and_then(Value::as_object).unwrap().contains("e"));
        assert!(!o.contains("zz"));
    }

    #[test]
    fn classifies_numbers() {
        let o = obj(
            r#"{"a":0,"b":-0,"c":9223372036854775807,"d":9223372036854775808,"e":1.5,"f":1e3,"g":-9223372036854775808}"#,
        );
        assert_eq!(o.get("a"), Some(&Value::Int(0)));
        assert_eq!(o.get("b"), Some(&Value::OtherNumber));
        assert_eq!(o.get("c"), Some(&Value::Int(i64::MAX)));
        assert_eq!(o.get("d"), Some(&Value::OtherNumber));
        assert_eq!(o.get("e"), Some(&Value::OtherNumber));
        assert_eq!(o.get("f"), Some(&Value::OtherNumber));
        assert_eq!(o.get("g"), Some(&Value::Int(i64::MIN)));
    }

    #[test]
    fn refuses_bad_numbers() {
        for text in [
            "01", "-", "1.", ".5", "1e", "1e+", "+1", "--1", "0x10", "1.e3", "NaN", "Infinity",
        ] {
            assert_eq!(
                parse(text.as_bytes()).err(),
                Some(JsonError::Syntax),
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_duplicate_keys_at_every_level() {
        assert_eq!(
            parse(br#"{"a":1,"a":2}"#).err(),
            Some(JsonError::DuplicateKey)
        );
        assert_eq!(
            parse(br#"{"x":{"y":[{"a":1,"a":1}]}}"#).err(),
            Some(JsonError::DuplicateKey)
        );
        // Escaped spellings of the same name.
        assert_eq!(
            parse(br#"{"iss":1,"\u0069ss":2}"#).err(),
            Some(JsonError::DuplicateKey)
        );
        assert_eq!(
            parse(br#"{"i\u0073s":1,"is\u0073":2}"#).err(),
            Some(JsonError::DuplicateKey)
        );
        assert_eq!(
            parse(br#"{"a\/b":1,"a/b":2}"#).err(),
            Some(JsonError::DuplicateKey)
        );
    }

    #[test]
    fn depth_limit() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(ok.as_bytes()).is_ok());
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert_eq!(parse(deep.as_bytes()).err(), Some(JsonError::Limit));
        let deep_obj = format!(
            "{}1{}",
            r#"{"a":"#.repeat(MAX_DEPTH + 1),
            "}".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(parse(deep_obj.as_bytes()).err(), Some(JsonError::Limit));
        // Very deep input must not exhaust the stack.
        let huge = "[".repeat(100_000);
        assert_eq!(parse(huge.as_bytes()).err(), Some(JsonError::Limit));
    }

    #[test]
    fn member_limits() {
        let items = |n: usize| format!("[{}]", vec!["1"; n].join(","));
        assert!(parse(items(MAX_MEMBERS).as_bytes()).is_ok());
        assert_eq!(
            parse(items(MAX_MEMBERS + 1).as_bytes()).err(),
            Some(JsonError::Limit)
        );
        let members = |n: usize| {
            let body: Vec<String> = (0..n).map(|i| format!(r#""k{i}":1"#)).collect();
            format!("{{{}}}", body.join(","))
        };
        assert!(parse(members(MAX_MEMBERS).as_bytes()).is_ok());
        assert_eq!(
            parse(members(MAX_MEMBERS + 1).as_bytes()).err(),
            Some(JsonError::Limit)
        );
    }

    #[test]
    fn the_caller_chooses_the_member_limit() {
        let members = |n: usize| {
            let m: Vec<String> = (0..n).map(|i| format!(r#""m{i}":1"#)).collect();
            format!("{{{}}}", m.join(","))
        };
        let items = |n: usize| {
            let m: Vec<String> = (0..n).map(|i| i.to_string()).collect();
            format!("[{}]", m.join(","))
        };
        assert!(parse_limited(members(256).as_bytes(), 256).is_ok());
        assert_eq!(
            parse_limited(members(257).as_bytes(), 256).err(),
            Some(JsonError::Limit)
        );
        assert!(parse_limited(items(256).as_bytes(), 256).is_ok());
        assert_eq!(
            parse_limited(items(257).as_bytes(), 256).err(),
            Some(JsonError::Limit)
        );
        // The ordinary limit is unchanged.
        assert_eq!(parse(members(65).as_bytes()).err(), Some(JsonError::Limit));
        assert_eq!(parse(items(65).as_bytes()).err(), Some(JsonError::Limit));
        // The depth limit does not move with it.
        let deep = format!(
            "{}1{}",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(
            parse_limited(deep.as_bytes(), 256).err(),
            Some(JsonError::Limit)
        );
    }

    #[test]
    fn tokens_and_key_sets_keep_the_limit_of_64() {
        use crate::{KeySet, KeySetError, TokenError, UnverifiedToken};
        let members: Vec<String> = (0..65).map(|i| format!(r#""m{i}":1"#)).collect();
        let items: Vec<String> = (0..65).map(|i| i.to_string()).collect();
        // A key set: a list of 65 items, and an object of 65 members.
        let doc = format!(r#"{{"keys":[{}]}}"#, items.join(","));
        assert_eq!(
            KeySet::parse(doc.as_bytes()).err(),
            Some(KeySetError::JsonLimit)
        );
        let doc = format!(r#"{{"keys":[],{}}}"#, members.join(","));
        assert_eq!(
            KeySet::parse(doc.as_bytes()).err(),
            Some(KeySetError::JsonLimit)
        );
        // A token: the payload with 65 members, and one with a list of 65 items.
        let token = |payload: &str| {
            format!(
                "{}.{}.{}",
                crate::b64::encode(br#"{"alg":"RS256","kid":"k"}"#),
                crate::b64::encode(payload.as_bytes()),
                crate::b64::encode(b"sig")
            )
        };
        let payload = format!("{{{}}}", members.join(","));
        assert_eq!(
            UnverifiedToken::parse(token(&payload).as_bytes()).err(),
            Some(TokenError::JsonLimit)
        );
        let payload = format!(r#"{{"iss":"x","list":[{}]}}"#, items.join(","));
        assert_eq!(
            UnverifiedToken::parse(token(&payload).as_bytes()).err(),
            Some(TokenError::JsonLimit)
        );
    }

    #[test]
    fn refuses_trailing_data_and_bad_syntax() {
        for text in [
            "{} {}",
            "{}x",
            "[1,]",
            "[,1]",
            "{\"a\":1,}",
            "{'a':1}",
            "{\"a\" 1}",
            "",
            "  ",
            "{\"a\":1",
            "[1 2]",
            "tr",
            "nul",
            "{1:2}",
        ] {
            assert_eq!(
                parse(text.as_bytes()).err(),
                Some(JsonError::Syntax),
                "{text:?}"
            );
        }
        assert!(parse(b"  {}\n\t\r ").is_ok());
    }

    #[test]
    fn refuses_invalid_utf8_and_bom() {
        assert_eq!(parse(b"{\"a\":\"\xff\"}").err(), Some(JsonError::Syntax));
        assert_eq!(parse(b"{\"a\":\"\xc3\"}").err(), Some(JsonError::Syntax));
        assert_eq!(parse(b"\xef\xbb\xbf{}").err(), Some(JsonError::Syntax));
        assert!(parse("{\"a\":\"\u{e9}\u{1f600}\"}".as_bytes()).is_ok());
    }

    #[test]
    fn string_escapes() {
        let o = obj(r#"{"a":"\n\t\"\\\/\b\f\r\u00e9\ud83d\ude00"}"#);
        assert_eq!(
            o.get("a").and_then(Value::as_str),
            Some("\n\t\"\\/\u{8}\u{c}\r\u{e9}\u{1f600}")
        );
        for text in [
            r#"{"a":"\ud83d"}"#,
            r#"{"a":"\ude00"}"#,
            r#"{"a":"\ud83d\u0041"}"#,
            r#"{"a":"\x"}"#,
            r#"{"a":"\u12"}"#,
            r#"{"a":"\u12zz"}"#,
            "{\"a\":\"line\nbreak\"}",
            "{\"a\":\"tab\there\"}",
            r#"{"a":"unterminated"#,
        ] {
            assert_eq!(
                parse(text.as_bytes()).err(),
                Some(JsonError::Syntax),
                "{text:?}"
            );
        }
    }
}
