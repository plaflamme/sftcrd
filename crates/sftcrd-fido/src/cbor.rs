//! CTAP2 canonical CBOR encoding and decoding helpers (CTAP 2.1 Section 6 / RFC 7049 Section 3.9).
//!
//! Map keys are sorted by their canonical CBOR representation: major type
//! ascending, shorter encoded byte sequences first, then bytewise
//! lexicographical order. Duplicate keys and trailing bytes are rejected.

use ciborium::Value;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::status::{CtapResult, CtapStatus};

/// Encode a `Serialize` value into CTAP2 canonical CBOR bytes.
pub(crate) fn encode<T: Serialize + ?Sized>(value: &T) -> CtapResult<Vec<u8>> {
    let cbor = Value::serialized(value).map_err(|_| CtapStatus::InvalidCbor)?;
    encode_canonical(&cbor)
}

/// Decode a `DeserializeOwned` value from CBOR bytes, rejecting trailing data and duplicate keys.
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> CtapResult<T> {
    let cbor = decode_value(bytes)?;
    from_value(&cbor)
}

/// Deserialize a `DeserializeOwned` value from an already-decoded [`ciborium::Value`].
pub(crate) fn from_value<T: DeserializeOwned>(value: &Value) -> CtapResult<T> {
    value.deserialized().map_err(|err| map_de_error(&err))
}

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

/// Look up an entry by key in a decoded CBOR map.
#[cfg(test)]
pub(crate) fn map_get<'a>(entries: &'a [(Value, Value)], key: &Value) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| (k == key).then_some(v))
}

fn map_de_error(err: &ciborium::value::Error) -> CtapStatus {
    let ciborium::value::Error::Custom(msg) = err;
    if msg.starts_with("missing field") {
        CtapStatus::MissingParameter
    } else if msg.starts_with("invalid type") {
        CtapStatus::CborUnexpectedType
    } else {
        CtapStatus::InvalidCbor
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
    use serde::{Deserialize, Serialize};
    use serde_indexed::{DeserializeIndexed, SerializeIndexed};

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
        let keys: Vec<i32> = decoded
            .iter()
            .map(|(k, _)| from_value::<i32>(k).unwrap())
            .collect();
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

    #[test]
    fn serde_indexed_round_trip_sparse_optionals_and_errors() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Inner {
            id: String,
            #[serde(with = "serde_bytes")]
            data: Vec<u8>,
        }

        #[derive(Debug, PartialEq, Eq, SerializeIndexed, DeserializeIndexed)]
        struct Outer {
            #[serde(index = 0x01)]
            required_num: i32,
            #[serde(index = 0x0C)]
            inner: Inner,
            #[serde(index = 0x14, skip_serializing_if = "Option::is_none")]
            optional_flag: Option<bool>,
            #[serde(
                index = 0x15,
                with = "serde_bytes",
                skip_serializing_if = "Option::is_none"
            )]
            optional_bytes: Option<Vec<u8>>,
        }

        // Round-trip with optional fields omitted -> keys 0x14 and 0x15 absent from encoded map.
        let without_opt = Outer {
            required_num: 42,
            inner: Inner {
                id: "example.com".to_owned(),
                data: vec![0xDE, 0xAD],
            },
            optional_flag: None,
            optional_bytes: None,
        };
        let encoded = encode(&without_opt).unwrap();
        let raw = decode_value(&encoded).unwrap();
        let Value::Map(entries) = &raw else {
            panic!("expected CBOR map");
        };
        assert!(map_get(entries, &Value::from(0x14)).is_none());
        assert!(map_get(entries, &Value::from(0x15)).is_none());
        assert_eq!(decode::<Outer>(&encoded).unwrap(), without_opt);

        // Round-trip with optional fields present.
        let with_opt = Outer {
            optional_flag: Some(true),
            optional_bytes: Some(vec![0xBE, 0xEF]),
            ..without_opt
        };
        let encoded_opt = encode(&with_opt).unwrap();
        assert_eq!(decode::<Outer>(&encoded_opt).unwrap(), with_opt);

        // Unknown keys are ignored during decoding.
        let mut extra_entries = entries.clone();
        extra_entries.push((Value::from(0x7F), Value::from("ignored")));
        let extra_bytes = encode_canonical(&Value::Map(extra_entries)).unwrap();
        assert_eq!(decode::<Outer>(&extra_bytes).unwrap().required_num, 42);

        // Missing required key returns MissingParameter.
        let missing_req = encode_canonical(&Value::Map(vec![(
            Value::from(0x01),
            Value::from(7),
        )]))
        .unwrap();
        assert_eq!(decode::<Outer>(&missing_req), Err(CtapStatus::MissingParameter));

        // Wrong CBOR type returns CborUnexpectedType.
        let wrong_type = encode_canonical(&Value::Map(vec![
            (Value::from(0x01), Value::from("not-an-int")),
            (
                Value::from(0x0C),
                Value::Map(vec![
                    (Value::from("id"), Value::from("example.com")),
                    (Value::from("data"), Value::Bytes(vec![1])),
                ]),
            ),
        ]))
        .unwrap();
        assert_eq!(
            decode::<Outer>(&wrong_type),
            Err(CtapStatus::CborUnexpectedType)
        );
    }
}
