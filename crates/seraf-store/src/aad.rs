//! Associated data (AAD) for every encryption, exactly as ADR 0015 specifies.
//!
//! Integers are big-endian. `lp8(x)` is one length byte followed by the bytes
//! of `x`. Every variable-length field is length-prefixed, so the encodings
//! are unambiguous.

use seraf_core::{Scope, ValueFormat, VariableName};

use crate::error::StoreError;
use crate::kdf::{KDF_ARGON2ID_V19, KdfParams};

/// Version byte of the wrapped-master-key and encrypted-value formats.
pub(crate) const FORMAT_V1: u8 = 1;

const MASTER_KEY_LABEL: &[u8] = b"seraf/master-key";
const RECOVERY_WRAP_LABEL: &[u8] = b"seraf/recovery-wrap";
const DATA_KEY_LABEL: &[u8] = b"seraf/data-key";
const VALUE_LABEL: &[u8] = b"seraf/value";
const VARIABLE_LABEL: &[u8] = b"variable";

/// Appends `lp8(x)`.
pub(crate) fn put_lp8(out: &mut Vec<u8>, x: &[u8]) -> Result<(), StoreError> {
    let len = u8::try_from(x.len()).map_err(|_| StoreError::Integrity)?;
    out.push(len);
    out.extend_from_slice(x);
    Ok(())
}

/// Scope tag: 1 global, 2 repository, 3 environment. Explicit, never `as u8`.
pub(crate) const fn scope_tag(scope: Scope) -> u8 {
    match scope {
        Scope::Global => 1,
        Scope::Repository => 2,
        Scope::Environment => 3,
    }
}

/// What identifies a variable value, and so what its ciphertext is bound to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VariableContext<'a> {
    pub scope: Scope,
    /// Internal repository id; 0 if none.
    pub repository_id: u64,
    /// Internal environment id; 0 if none.
    pub environment_id: u64,
    /// Repository slug as stored; empty if none.
    pub repository_slug: &'a str,
    /// Environment name as stored; empty if none.
    pub environment_name: &'a str,
    pub secured: bool,
    pub version: u32,
    pub name: &'a VariableName,
}

/// Context bytes of a Text variable value: ADR 0015's context, unchanged since format version 1.
///
/// `lp8("variable") | scope (u8) | repository_id (u64) | environment_id (u64)
/// | lp8(repository_slug) | lp8(environment_name) | secured (u8) | version (u32)
/// | lp8(name)`
///
/// The slug and environment name are bound because lookups go by those
/// unauthenticated columns: swapping them in the database must not authenticate.
#[cfg(test)]
pub(crate) fn variable_context(ctx: &VariableContext<'_>) -> Result<Vec<u8>, StoreError> {
    variable_context_for(ctx, ValueFormat::Text, None)
}

/// Context bytes of a variable value of `format` (ADR 0026).
///
/// Text appends nothing: it is [`variable_context`] byte for byte, so every value written
/// before formats existed stays readable. Multiline and File append
/// `format (u8) | lp8(file_name, empty if none)`. The base context ends with a
/// length-prefixed field, so a context with the suffix never equals one without it. A
/// Text value has no file name, and only a File has one.
pub(crate) fn variable_context_for(
    ctx: &VariableContext<'_>,
    format: ValueFormat,
    file_name: Option<&str>,
) -> Result<Vec<u8>, StoreError> {
    if (format != ValueFormat::File && file_name.is_some()) || file_name.is_some_and(str::is_empty)
    {
        return Err(StoreError::Integrity);
    }
    let mut out = Vec::with_capacity(36 + ctx.name.as_str().len() + file_name.map_or(0, str::len));
    put_lp8(&mut out, VARIABLE_LABEL)?;
    out.push(scope_tag(ctx.scope));
    out.extend_from_slice(&ctx.repository_id.to_be_bytes());
    out.extend_from_slice(&ctx.environment_id.to_be_bytes());
    put_lp8(&mut out, ctx.repository_slug.as_bytes())?;
    put_lp8(&mut out, ctx.environment_name.as_bytes())?;
    out.push(u8::from(ctx.secured));
    out.extend_from_slice(&ctx.version.to_be_bytes());
    put_lp8(&mut out, ctx.name.as_str().as_bytes())?;
    if format != ValueFormat::Text {
        out.push(format.code());
        put_lp8(&mut out, file_name.unwrap_or("").as_bytes())?;
    }
    Ok(out)
}

/// AAD of the wrapped master key.
///
/// `lp8("seraf/master-key") | 0x01 | master_key_id (u32) | kdf_algorithm (u8)
/// | m_KiB (u32) | t (u32) | p (u32) | lp8(salt)`
pub(crate) fn master_key_aad(
    master_key_id: u32,
    params: KdfParams,
    salt: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::with_capacity(48 + salt.len());
    put_lp8(&mut out, MASTER_KEY_LABEL)?;
    out.push(FORMAT_V1);
    out.extend_from_slice(&master_key_id.to_be_bytes());
    out.push(KDF_ARGON2ID_V19);
    out.extend_from_slice(&params.memory_kib().to_be_bytes());
    out.extend_from_slice(&params.iterations().to_be_bytes());
    out.extend_from_slice(&params.parallelism().to_be_bytes());
    put_lp8(&mut out, salt)?;
    Ok(out)
}

fn labelled(label: &[u8], master_key_id: u32, context: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::with_capacity(8 + label.len() + context.len());
    put_lp8(&mut out, label)?;
    out.push(FORMAT_V1);
    out.extend_from_slice(&master_key_id.to_be_bytes());
    out.extend_from_slice(context);
    Ok(out)
}

/// AAD of the recovery-wrapped master key: `lp8("seraf/recovery-wrap") | 0x01 | master_key_id (u32)`.
pub(crate) fn recovery_wrap_aad(master_key_id: u32) -> Result<Vec<u8>, StoreError> {
    labelled(RECOVERY_WRAP_LABEL, master_key_id, &[])
}

/// AAD of a wrapped data key: `lp8("seraf/data-key") | 0x01 | master_key_id | context`.
pub(crate) fn data_key_aad(master_key_id: u32, context: &[u8]) -> Result<Vec<u8>, StoreError> {
    labelled(DATA_KEY_LABEL, master_key_id, context)
}

/// AAD of a value: `lp8("seraf/value") | 0x01 | master_key_id | context`.
pub(crate) fn value_aad(master_key_id: u32, context: &[u8]) -> Result<Vec<u8>, StoreError> {
    labelled(VALUE_LABEL, master_key_id, context)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn name(s: &str) -> VariableName {
        VariableName::new(s).unwrap()
    }

    #[test]
    fn variable_context_bytes_are_exact() {
        let n = name("DB_PASSWORD");
        let ctx = variable_context(&VariableContext {
            scope: Scope::Environment,
            repository_id: 0x0102_0304_0506_0708,
            environment_id: 0x1112_1314_1516_1718,
            repository_slug: "acme/api",
            environment_name: "production",
            secured: true,
            version: 0x2122_2324,
            name: &n,
        })
        .unwrap();
        let mut expected = vec![8];
        expected.extend_from_slice(b"variable");
        expected.push(3);
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        expected.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        expected.push(8);
        expected.extend_from_slice(b"acme/api");
        expected.push(10);
        expected.extend_from_slice(b"production");
        expected.push(1);
        expected.extend_from_slice(&[0x21, 0x22, 0x23, 0x24]);
        expected.push(11);
        expected.extend_from_slice(b"DB_PASSWORD");
        assert_eq!(ctx, expected);
    }

    fn base_context(n: &VariableName) -> VariableContext<'_> {
        VariableContext {
            scope: Scope::Global,
            repository_id: 0,
            environment_id: 0,
            repository_slug: "",
            environment_name: "",
            secured: true,
            version: 2,
            name: n,
        }
    }

    /// Frozen bytes of a Text context: the format of ADR 0015, which ADR 0026 leaves unchanged.
    const TEXT_CONTEXT_A: [u8; 35] = [
        8, b'v', b'a', b'r', b'i', b'a', b'b', b'l', b'e', // lp8("variable")
        1,    // scope: global
        0, 0, 0, 0, 0, 0, 0, 0, // repository_id
        0, 0, 0, 0, 0, 0, 0, 0, // environment_id
        0, 0, // empty slug, empty environment
        1, // secured
        0, 0, 0, 2, // version
        1, b'A', // lp8(name)
    ];

    #[test]
    fn a_text_context_is_byte_for_byte_the_old_one() {
        let n = name("A");
        let ctx = base_context(&n);
        assert_eq!(variable_context(&ctx).unwrap(), TEXT_CONTEXT_A);
        assert_eq!(
            variable_context_for(&ctx, ValueFormat::Text, None).unwrap(),
            TEXT_CONTEXT_A
        );
    }

    #[test]
    fn multiline_and_file_contexts_have_the_exact_suffix() {
        let n = name("A");
        let ctx = base_context(&n);
        // Multiline: format 2, then an empty lp8 for the file name.
        let mut expected = TEXT_CONTEXT_A.to_vec();
        expected.extend_from_slice(&[2, 0]);
        assert_eq!(
            variable_context_for(&ctx, ValueFormat::Multiline, None).unwrap(),
            expected
        );
        // A File without a name: format 3, empty lp8.
        let mut expected = TEXT_CONTEXT_A.to_vec();
        expected.extend_from_slice(&[3, 0]);
        assert_eq!(
            variable_context_for(&ctx, ValueFormat::File, None).unwrap(),
            expected
        );
        // A File with a name: format 3, lp8(name).
        let mut expected = TEXT_CONTEXT_A.to_vec();
        expected.extend_from_slice(&[3, 11]);
        expected.extend_from_slice(b"release.jks");
        assert_eq!(
            variable_context_for(&ctx, ValueFormat::File, Some("release.jks")).unwrap(),
            expected
        );
        // The longest name fits its length byte.
        let long = "n".repeat(128);
        let got = variable_context_for(&ctx, ValueFormat::File, Some(&long)).unwrap();
        assert_eq!(got.len(), TEXT_CONTEXT_A.len() + 2 + 128);
        assert_eq!(got[TEXT_CONTEXT_A.len() + 1], 128);
    }

    #[test]
    fn the_contexts_of_the_three_formats_all_differ() {
        let n = name("A");
        let ctx = base_context(&n);
        let all = [
            variable_context_for(&ctx, ValueFormat::Text, None).unwrap(),
            variable_context_for(&ctx, ValueFormat::Multiline, None).unwrap(),
            variable_context_for(&ctx, ValueFormat::File, None).unwrap(),
            variable_context_for(&ctx, ValueFormat::File, Some("a")).unwrap(),
            variable_context_for(&ctx, ValueFormat::File, Some("b")).unwrap(),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn a_file_name_outside_a_file_is_refused() {
        let n = name("A");
        let ctx = base_context(&n);
        for format in [ValueFormat::Text, ValueFormat::Multiline] {
            assert!(variable_context_for(&ctx, format, Some("a")).is_err());
        }
        assert!(variable_context_for(&ctx, ValueFormat::File, Some("")).is_err());
    }

    #[test]
    fn empty_slug_and_environment_are_a_zero_length_byte() {
        let n = name("A");
        let ctx = variable_context(&VariableContext {
            scope: Scope::Global,
            repository_id: 0,
            environment_id: 0,
            repository_slug: "",
            environment_name: "",
            secured: false,
            version: 1,
            name: &n,
        })
        .unwrap();
        let mut expected = vec![8];
        expected.extend_from_slice(b"variable");
        expected.push(1); // scope
        expected.extend_from_slice(&[0; 16]); // repository_id, environment_id
        expected.extend_from_slice(&[0, 0]); // empty slug, empty environment
        expected.push(0); // secured
        expected.extend_from_slice(&1_u32.to_be_bytes());
        expected.extend_from_slice(&[1, b'A']);
        assert_eq!(ctx, expected);
    }

    #[test]
    fn scope_tags_are_fixed() {
        assert_eq!(scope_tag(Scope::Global), 1);
        assert_eq!(scope_tag(Scope::Repository), 2);
        assert_eq!(scope_tag(Scope::Environment), 3);
    }

    #[test]
    fn master_key_aad_bytes_are_exact() {
        let aad = master_key_aad(7, KdfParams::RECOMMENDED, b"0123456789abcdef").unwrap();
        let mut expected = vec![16];
        expected.extend_from_slice(b"seraf/master-key");
        expected.push(1);
        expected.extend_from_slice(&7_u32.to_be_bytes());
        expected.push(1);
        expected.extend_from_slice(&131_072_u32.to_be_bytes());
        expected.extend_from_slice(&3_u32.to_be_bytes());
        expected.extend_from_slice(&1_u32.to_be_bytes());
        expected.push(16);
        expected.extend_from_slice(b"0123456789abcdef");
        assert_eq!(aad, expected);
    }

    #[test]
    fn recovery_wrap_aad_bytes_are_exact() {
        let mut expected = vec![19];
        expected.extend_from_slice(b"seraf/recovery-wrap");
        expected.push(1);
        expected.extend_from_slice(&1_u32.to_be_bytes());
        assert_eq!(expected.len(), 25);
        assert_eq!(
            expected,
            [
                0x13, 0x73, 0x65, 0x72, 0x61, 0x66, 0x2f, 0x72, 0x65, 0x63, 0x6f, 0x76, 0x65, 0x72,
                0x79, 0x2d, 0x77, 0x72, 0x61, 0x70, 0x01, 0x00, 0x00, 0x00, 0x01
            ]
        );
        assert_eq!(recovery_wrap_aad(1).unwrap(), expected);
        assert_ne!(recovery_wrap_aad(2).unwrap(), expected);
    }

    #[test]
    fn data_key_and_value_aad_bytes_are_exact() {
        let ctx = [0xaa, 0xbb];
        let mut expected = vec![14];
        expected.extend_from_slice(b"seraf/data-key");
        expected.extend_from_slice(&[1, 0, 0, 0, 9, 0xaa, 0xbb]);
        assert_eq!(data_key_aad(9, &ctx).unwrap(), expected);
        let mut expected = vec![11];
        expected.extend_from_slice(b"seraf/value");
        expected.extend_from_slice(&[1, 0, 0, 0, 9, 0xaa, 0xbb]);
        assert_eq!(value_aad(9, &ctx).unwrap(), expected);
    }

    #[test]
    fn oversized_fields_are_refused_not_truncated() {
        let salt: [u8; 256] = crate::crypto::random().unwrap();
        assert!(master_key_aad(1, KdfParams::RECOMMENDED, &salt).is_err());
        assert!(master_key_aad(1, KdfParams::RECOMMENDED, &salt[..255]).is_ok());
    }
}
