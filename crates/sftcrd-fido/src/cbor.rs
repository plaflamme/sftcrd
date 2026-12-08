//! CTAP2 canonical CBOR encoding and decoding helpers (CTAP 2.1 Section 6 / RFC 7049 Section 3.9).
//!
//! Map keys are sorted by their canonical CBOR representation: shorter encoded
//! byte sequences first, then bytewise lexicographical order. Duplicate keys
//! are rejected during both encoding and decoding.

use ciborium::Value;

use crate::status::{CtapResult, CtapStatus};

/// Encode `value` into CTAP2 canonical CBOR bytes.
///
/// Recursively sorts all map keys per CTAP2 canonical CBOR rules and rejects
/// duplicate map keys with [`CtapStatus::InvalidCbor`].
pub(crate) fn encode_canonical(value: &Value) -> CtapResult<Vec<u8>> {
    let canonical = canonicalize(value)?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&canonical, &mut out).map_err(|_| CtapStatus::InvalidCbor)?;
    Ok(out)
}

/// Decode a single CBOR item from `bytes`, rejecting trailing data and duplicate map keys.
pub(crate) fn decode_value(bytes: &[u8]) -> CtapResult<Value> {
    let mut slice = bytes;
    let value: Value =
        ciborium::de::from_reader(&mut slice).map_err(|_| CtapStatus::InvalidCbor)?;
    if !slice.is_empty() {
        return Err(CtapStatus::InvalidCbor);
    }
    validate_no_duplicate_keys(&value)?;
    Ok(value)
}

/// Look up an integer-keyed entry in a decoded CBOR map.
pub(crate) fn map_get_int(entries: &[(Value, Value)], key: i128) -> Option<&Value> {
    entries.iter().find_map(|(k, v)| match k {
        Value::Integer(int) if i128::from(*int) == key => Some(v),
        _ => None,
    })
}

/// Extract a CBOR integer as `i32`.
pub(crate) fn as_i32(value: &Value) -> CtapResult<i32> {
    match value {
        Value::Integer(int) => i32::try_from(i128::from(*int)).map_err(|_| CtapStatus::InvalidCbor),
        _ => Err(CtapStatus::CborUnexpectedType),
    }
}

/// Extract a CBOR byte string slice.
pub(crate) fn as_bytes(value: &Value) -> CtapResult<&[u8]> {
    match value {
        Value::Bytes(bytes) => Ok(bytes.as_slice()),
        _ => Err(CtapStatus::CborUnexpectedType),
    }
}

/// Recursively canonicalize a CBOR value by sorting map keys and rejecting duplicates.
fn canonicalize(value: &Value) -> CtapResult<Value> {
    match value {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut keyed = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let canon_k = canonicalize(k)?;
                let mut key_bytes = Vec::new();
                ciborium::ser::into_writer(&canon_k, &mut key_bytes)
                    .map_err(|_| CtapStatus::InvalidCbor)?;
                let canon_v = canonicalize(v)?;
                keyed.push((key_bytes, canon_k, canon_v));
            }
            // CTAP2 Section 6 canonical CBOR: major type ascending, then shorter encoded key, then bytewise.
            keyed.sort_by(|a, b| {
                (a.0[0] >> 5)
                    .cmp(&(b.0[0] >> 5))
                    .then_with(|| a.0.len().cmp(&b.0.len()))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for pair in keyed.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(CtapStatus::InvalidCbor);
                }
            }
            Ok(Value::Map(
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
            ))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(*tag, Box::new(canonicalize(inner)?))),
        other => Ok(other.clone()),
    }
}

/// Recursively check that no map within `value` contains duplicate keys.
fn validate_no_duplicate_keys(value: &Value) -> CtapResult<()> {
    match value {
        Value::Array(items) => {
            for item in items {
                validate_no_duplicate_keys(item)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            let mut encoded_keys = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                validate_no_duplicate_keys(k)?;
                validate_no_duplicate_keys(v)?;
                encoded_keys.push(encode_canonical(k)?);
            }
            encoded_keys.sort();
            for pair in encoded_keys.windows(2) {
                if pair[0] == pair[1] {
                    return Err(CtapStatus::InvalidCbor);
                }
            }
            Ok(())
        }
        Value::Tag(_, inner) => validate_no_duplicate_keys(inner),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_integer_and_text_keys() {
        // Mixed positive/negative integer keys: 1 (0x01), 3 (0x03), -1 (0x20), -2 (0x21), -3 (0x22)
        let int_map = Value::Map(vec![
            (Value::from(-3), Value::from(10)),
            (Value::from(3), Value::from(20)),
            (Value::from(-1), Value::from(30)),
            (Value::from(1), Value::from(40)),
            (Value::from(-2), Value::from(50)),
        ]);
        let encoded = encode_canonical(&int_map).unwrap();
        let Value::Map(decoded) = decode_value(&encoded).unwrap() else {
            panic!("expected CBOR map");
        };
        let keys: Vec<i32> = decoded.iter().map(|(k, _)| as_i32(k).unwrap()).collect();
        assert_eq!(keys, vec![1, 3, -1, -2, -3]);

        // Text keys: sorted by UTF-8 byte length first, then lexicographically
        let text_map = Value::Map(vec![
            (Value::from("clientPin"), Value::from(false)),
            (Value::from("up"), Value::from(true)),
            (Value::from("rk"), Value::from(true)),
            (Value::from("alwaysUv"), Value::from(false)),
            (Value::from("authnrCfg"), Value::from(true)),
        ]);
        let encoded = encode_canonical(&text_map).unwrap();
        let Value::Map(decoded) = decode_value(&encoded).unwrap() else {
            panic!("expected CBOR map");
        };
        let keys: Vec<&str> = decoded
            .iter()
            .map(|(k, _)| k.as_text().unwrap())
            .collect();
        assert_eq!(keys, vec!["rk", "up", "alwaysUv", "authnrCfg", "clientPin"]);
    }

    #[test]
    fn rejects_duplicate_keys_and_trailing_bytes() {
        let dup_map = Value::Map(vec![
            (Value::from(1), Value::from("a")),
            (Value::from(1), Value::from("b")),
        ]);
        assert_eq!(encode_canonical(&dup_map), Err(CtapStatus::InvalidCbor));

        // Raw CBOR map {1: 1, 1: 2}: 0xa2 0x01 0x01 0x01 0x02
        assert_eq!(
            decode_value(&[0xA2, 0x01, 0x01, 0x01, 0x02]),
            Err(CtapStatus::InvalidCbor)
        );

        // Valid CBOR followed by trailing byte
        assert_eq!(decode_value(&[0xA0, 0x00]), Err(CtapStatus::InvalidCbor));
    }
}
