//! `COSE_Key` encoding and decoding for CTAP2 / WebAuthn algorithms.

use std::fmt;

use ciborium::Value;
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_bytes::{ByteBuf, Bytes};
use serde_repr::{Deserialize_repr, Serialize_repr};
use sftcrd_key::{KeyAlg, PublicKey, RsaBits, SlotKey};

use crate::cbor;
use crate::status::{CtapResult, CtapStatus};

#[allow(dead_code)] // Used by CoseKey Serialize/Deserialize in upcoming PIN/credential modules.
mod labels {
    pub(super) const KTY: i32 = 1;
    pub(super) const ALG: i32 = 3;
    pub(super) const CRV: i32 = -1;
    pub(super) const X: i32 = -2;
    pub(super) const Y: i32 = -3;
    pub(super) const RSA_N: i32 = -1;
    pub(super) const RSA_E: i32 = -2;

    pub(super) const KTY_OKP: i32 = 1;
    pub(super) const KTY_EC2: i32 = 2;
    pub(super) const KTY_RSA: i32 = 3;

    pub(super) const CRV_P256: i32 = 1;
    pub(super) const CRV_P384: i32 = 2;
    pub(super) const CRV_ED25519: i32 = 6;
}

const P256_COORD_LEN: usize = 32;
const P384_COORD_LEN: usize = 48;
const ED25519_KEY_LEN: usize = 32;

/// COSE algorithm identifier (IANA COSE Algorithms registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize_repr, Deserialize_repr)]
#[repr(i32)]
pub enum CoseAlg {
    /// ECDSA w/ SHA-256 over NIST P-256 (`-7`).
    Es256 = -7,
    /// `EdDSA` over Ed25519 (`-8`).
    EdDsa = -8,
    /// ECDH-ES + HKDF-256 over NIST P-256 (`-25`), used in CTAP2 `ClientPIN` key agreement.
    EcdhEsHkdf256 = -25,
    /// ECDSA w/ SHA-384 over NIST P-384 (`-35`).
    Es384 = -35,
    /// RSASSA-PKCS1-v1_5 w/ SHA-256 (`-257`).
    Rs256 = -257,
}

impl CoseAlg {
    /// Credential signing algorithms advertised in `authenticatorGetInfo`, in preference order.
    pub(crate) const SUPPORTED_CREDENTIAL_ALGS: [Self; 4] = [
        Self::Es256,
        Self::EdDsa,
        Self::Es384,
        Self::Rs256,
    ];

    /// Return the IANA COSE numeric identifier.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Parse an IANA COSE numeric identifier.
    #[must_use]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            -7 => Some(Self::Es256),
            -8 => Some(Self::EdDsa),
            -25 => Some(Self::EcdhEsHkdf256),
            -35 => Some(Self::Es384),
            -257 => Some(Self::Rs256),
            _ => None,
        }
    }

    /// Map this COSE algorithm to the corresponding [`sftcrd_key::KeyAlg`].
    #[must_use]
    #[allow(dead_code)] // Used by upcoming MakeCredential / ClientPIN modules.
    pub(crate) const fn to_key_alg(self) -> KeyAlg {
        match self {
            Self::Es256 | Self::EcdhEsHkdf256 => KeyAlg::P256,
            Self::Es384 => KeyAlg::P384,
            Self::EdDsa => KeyAlg::Ed25519,
            Self::Rs256 => KeyAlg::Rsa(RsaBits::Rsa2048),
        }
    }
}

/// Typed representation of a `COSE_Key` pairing a [`CoseAlg`] with its [`PublicKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Consumed by MakeCredential, ClientPIN, and unit tests.
pub(crate) struct CoseKey {
    pub(crate) alg: CoseAlg,
    pub(crate) public_key: PublicKey,
}

#[allow(dead_code)] // Consumed by MakeCredential, ClientPIN, and unit tests.
impl CoseKey {
    /// Construct a [`CoseKey`] from a [`SlotKey`], inferring the default signing [`CoseAlg`].
    pub(crate) fn from_slot_key(key: &SlotKey) -> CtapResult<Self> {
        let alg = match key.alg() {
            KeyAlg::P256 => CoseAlg::Es256,
            KeyAlg::P384 => CoseAlg::Es384,
            KeyAlg::Ed25519 => CoseAlg::EdDsa,
            KeyAlg::Rsa(_) => CoseAlg::Rs256,
            KeyAlg::P521 | KeyAlg::X25519 => return Err(CtapStatus::UnsupportedAlgorithm),
        };
        Self::from_public_key(alg, key.public_key())
    }

    /// Construct a [`CoseKey`] from a [`SlotKey`] with an explicit [`CoseAlg`]
    /// (for example, [`CoseAlg::EcdhEsHkdf256`] on a P-256 key).
    pub(crate) fn from_slot_key_with_alg(key: &SlotKey, alg: CoseAlg) -> CtapResult<Self> {
        let valid_pair = matches!(
            (key.alg(), alg),
            (KeyAlg::P256, CoseAlg::Es256 | CoseAlg::EcdhEsHkdf256)
                | (KeyAlg::P384, CoseAlg::Es384)
                | (KeyAlg::Ed25519, CoseAlg::EdDsa)
                | (KeyAlg::Rsa(_), CoseAlg::Rs256)
        );
        if !valid_pair {
            return Err(CtapStatus::UnsupportedAlgorithm);
        }
        Self::from_public_key(alg, key.public_key())
    }

    /// Validate and wrap a `(CoseAlg, PublicKey)` pair.
    pub(crate) fn from_public_key(alg: CoseAlg, public_key: PublicKey) -> CtapResult<Self> {
        match (alg, &public_key) {
            (CoseAlg::Es256 | CoseAlg::EcdhEsHkdf256, PublicKey::Point(p))
                if p.len() == 1 + 2 * P256_COORD_LEN && p[0] == 0x04 => {}
            (CoseAlg::Es384, PublicKey::Point(p))
                if p.len() == 1 + 2 * P384_COORD_LEN && p[0] == 0x04 => {}
            (CoseAlg::EdDsa, PublicKey::Point(p)) if p.len() == ED25519_KEY_LEN => {}
            (CoseAlg::Rs256, PublicKey::Rsa { n, e }) if !n.is_empty() && !e.is_empty() => {}
            _ => return Err(CtapStatus::InvalidParameter),
        }
        Ok(Self { alg, public_key })
    }

    /// Encode this key as CTAP2 canonical CBOR bytes.
    pub(crate) fn to_cbor_bytes(&self) -> CtapResult<Vec<u8>> {
        cbor::encode(self)
    }

    /// Decode a `COSE_Key` from canonical CBOR bytes.
    pub(crate) fn from_cbor_bytes(bytes: &[u8]) -> CtapResult<Self> {
        cbor::decode(bytes)
    }
}

// COSE_Key uses negative integer labels (-1, -2, -3), which `serde-indexed` does not support.
impl Serialize for CoseKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match (self.alg, &self.public_key) {
            (CoseAlg::Es256 | CoseAlg::EcdhEsHkdf256, PublicKey::Point(point)) => {
                serialize_ec2(serializer, self.alg, labels::CRV_P256, point, P256_COORD_LEN)
            }
            (CoseAlg::Es384, PublicKey::Point(point)) => {
                serialize_ec2(serializer, self.alg, labels::CRV_P384, point, P384_COORD_LEN)
            }
            (CoseAlg::EdDsa, PublicKey::Point(point)) => {
                if point.len() != ED25519_KEY_LEN {
                    return Err(serde::ser::Error::custom(
                        "invalid Ed25519 public key length",
                    ));
                }
                let mut map = serializer.serialize_map(Some(4))?;
                map.serialize_entry(&labels::KTY, &labels::KTY_OKP)?;
                map.serialize_entry(&labels::ALG, &self.alg)?;
                map.serialize_entry(&labels::CRV, &labels::CRV_ED25519)?;
                map.serialize_entry(&labels::X, Bytes::new(point))?;
                map.end()
            }
            (CoseAlg::Rs256, PublicKey::Rsa { n, e }) => {
                let mut map = serializer.serialize_map(Some(4))?;
                map.serialize_entry(&labels::KTY, &labels::KTY_RSA)?;
                map.serialize_entry(&labels::ALG, &self.alg)?;
                map.serialize_entry(&labels::RSA_N, Bytes::new(n))?;
                map.serialize_entry(&labels::RSA_E, Bytes::new(e))?;
                map.end()
            }
            _ => Err(serde::ser::Error::custom(
                "mismatched COSE algorithm and key",
            )),
        }
    }
}

#[allow(dead_code)] // Used by CoseKey Serialize in upcoming PIN/credential modules.
fn serialize_ec2<S: Serializer>(
    serializer: S,
    alg: CoseAlg,
    crv: i32,
    sec1_uncompressed: &[u8],
    coord_len: usize,
) -> Result<S::Ok, S::Error> {
    if sec1_uncompressed.len() != 1 + 2 * coord_len || sec1_uncompressed[0] != 0x04 {
        return Err(serde::ser::Error::custom(
            "invalid SEC1 uncompressed EC2 point",
        ));
    }
    let mut map = serializer.serialize_map(Some(5))?;
    map.serialize_entry(&labels::KTY, &labels::KTY_EC2)?;
    map.serialize_entry(&labels::ALG, &alg)?;
    map.serialize_entry(&labels::CRV, &crv)?;
    map.serialize_entry(&labels::X, Bytes::new(&sec1_uncompressed[1..=coord_len]))?;
    map.serialize_entry(&labels::Y, Bytes::new(&sec1_uncompressed[1 + coord_len..]))?;
    map.end()
}

impl<'de> Deserialize<'de> for CoseKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CoseKeyVisitor;

        impl<'de> Visitor<'de> for CoseKeyVisitor {
            type Value = CoseKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a COSE_Key CBOR map")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut kty: Option<i32> = None;
                let mut alg: Option<CoseAlg> = None;
                let mut neg1: Option<Value> = None;
                let mut neg2: Option<Vec<u8>> = None;
                let mut neg3: Option<Vec<u8>> = None;

                while let Some(key) = map.next_key::<i32>()? {
                    match key {
                        labels::KTY => kty = Some(map.next_value()?),
                        labels::ALG => alg = Some(map.next_value()?),
                        labels::CRV => neg1 = Some(map.next_value()?),
                        labels::X => neg2 = Some(map.next_value::<ByteBuf>()?.into_vec()),
                        labels::Y => neg3 = Some(map.next_value::<ByteBuf>()?.into_vec()),
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                let kty = kty.ok_or_else(|| de::Error::missing_field("kty"))?;
                let alg = alg.ok_or_else(|| de::Error::missing_field("alg"))?;

                match (kty, alg) {
                    (labels::KTY_EC2, CoseAlg::Es256 | CoseAlg::EcdhEsHkdf256) => {
                        decode_ec2(alg, labels::CRV_P256, P256_COORD_LEN, neg1.as_ref(), neg2, neg3)
                    }
                    (labels::KTY_EC2, CoseAlg::Es384) => {
                        decode_ec2(alg, labels::CRV_P384, P384_COORD_LEN, neg1.as_ref(), neg2, neg3)
                    }
                    (labels::KTY_OKP, CoseAlg::EdDsa) => {
                        let crv = value_as_i32::<A::Error>(
                            neg1.as_ref().ok_or_else(|| de::Error::missing_field("crv"))?,
                        )?;
                        if crv != labels::CRV_ED25519 {
                            return Err(de::Error::custom("unsupported OKP curve"));
                        }
                        let x = neg2.ok_or_else(|| de::Error::missing_field("x"))?;
                        CoseKey::from_public_key(alg, PublicKey::Point(x))
                            .map_err(|_| de::Error::custom("invalid OKP public key"))
                    }
                    (labels::KTY_RSA, CoseAlg::Rs256) => {
                        let Value::Bytes(n) =
                            neg1.ok_or_else(|| de::Error::missing_field("n"))?
                        else {
                            return Err(de::Error::invalid_type(
                                de::Unexpected::Other("non-bytes"),
                                &"bytes",
                            ));
                        };
                        let e = neg2.ok_or_else(|| de::Error::missing_field("e"))?;
                        CoseKey::from_public_key(alg, PublicKey::Rsa { n, e })
                            .map_err(|_| de::Error::custom("invalid RSA public key"))
                    }
                    _ => Err(de::Error::custom("unsupported COSE key type or algorithm")),
                }
            }
        }

        deserializer.deserialize_map(CoseKeyVisitor)
    }
}

#[allow(dead_code)] // Used by CoseKey Deserialize in upcoming PIN/credential modules.
fn value_as_i32<E: de::Error>(value: &Value) -> Result<i32, E> {
    match value {
        Value::Integer(int) => {
            i32::try_from(i128::from(*int)).map_err(|_| E::custom("integer out of range"))
        }
        _ => Err(E::invalid_type(
            de::Unexpected::Other("non-integer"),
            &"integer",
        )),
    }
}

#[allow(dead_code)] // Used by CoseKey Deserialize in upcoming PIN/credential modules.
fn decode_ec2<E: de::Error>(
    alg: CoseAlg,
    expected_crv: i32,
    coord_len: usize,
    neg1: Option<&Value>,
    neg2: Option<Vec<u8>>,
    neg3: Option<Vec<u8>>,
) -> Result<CoseKey, E> {
    let crv = value_as_i32::<E>(neg1.ok_or_else(|| E::missing_field("crv"))?)?;
    if crv != expected_crv {
        return Err(E::custom("unsupported EC2 curve"));
    }
    let x = neg2.ok_or_else(|| E::missing_field("x"))?;
    let y = neg3.ok_or_else(|| E::missing_field("y"))?;
    if x.len() != coord_len || y.len() != coord_len {
        return Err(E::custom("invalid EC2 coordinate length"));
    }
    let mut point = Vec::with_capacity(1 + 2 * coord_len);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    CoseKey::from_public_key(alg, PublicKey::Point(point))
        .map_err(|_| E::custom("invalid EC2 public key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cose_key_round_trips_all_supported_algorithms() {
        let cases = [
            (KeyAlg::P256, CoseAlg::Es256),
            (KeyAlg::P256, CoseAlg::EcdhEsHkdf256),
            (KeyAlg::P384, CoseAlg::Es384),
            (KeyAlg::Ed25519, CoseAlg::EdDsa),
            (KeyAlg::Rsa(RsaBits::Rsa2048), CoseAlg::Rs256),
        ];

        for (key_alg, cose_alg) in cases {
            let slot_key = SlotKey::generate(key_alg).unwrap();
            let cose_key = CoseKey::from_slot_key_with_alg(&slot_key, cose_alg).unwrap();
            let encoded = cose_key.to_cbor_bytes().unwrap();
            let decoded = CoseKey::from_cbor_bytes(&encoded).unwrap();
            assert_eq!(decoded, cose_key, "round-trip mismatch for {cose_alg:?}");
        }
    }

    #[test]
    fn rejects_unsupported_slot_key_algorithm() {
        let x25519 = SlotKey::generate(KeyAlg::X25519).unwrap();
        assert_eq!(
            CoseKey::from_slot_key(&x25519),
            Err(CtapStatus::UnsupportedAlgorithm)
        );
    }
}
