//! `COSE_Key` encoding and decoding for CTAP2 / WebAuthn algorithms.

use ciborium::Value;
use sftcrd_key::{KeyAlg, PublicKey, RsaBits, SlotKey};

use crate::cbor;
use crate::status::{CtapResult, CtapStatus};

const LABEL_KTY: i128 = 1;
const LABEL_ALG: i128 = 3;
const LABEL_CRV: i128 = -1;
const LABEL_X: i128 = -2;
const LABEL_Y: i128 = -3;
const LABEL_RSA_N: i128 = -1;
const LABEL_RSA_E: i128 = -2;

const KTY_OKP: i32 = 1;
const KTY_EC2: i32 = 2;
const KTY_RSA: i32 = 3;

const CRV_P256: i32 = 1;
const CRV_P384: i32 = 2;
const CRV_ED25519: i32 = 6;

const P256_COORD_LEN: usize = 32;
const P384_COORD_LEN: usize = 48;
const ED25519_KEY_LEN: usize = 32;

/// COSE algorithm identifier (IANA COSE Algorithms registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

    /// Convert this key into a CBOR [`Value::Map`] in canonical key order.
    pub(crate) fn to_cbor_value(&self) -> CtapResult<Value> {
        let entries = match (self.alg, &self.public_key) {
            (CoseAlg::Es256 | CoseAlg::EcdhEsHkdf256, PublicKey::Point(point)) => {
                ec2_map(self.alg, CRV_P256, point, P256_COORD_LEN)?
            }
            (CoseAlg::Es384, PublicKey::Point(point)) => {
                ec2_map(self.alg, CRV_P384, point, P384_COORD_LEN)?
            }
            (CoseAlg::EdDsa, PublicKey::Point(point)) => {
                if point.len() != ED25519_KEY_LEN {
                    return Err(CtapStatus::InvalidParameter);
                }
                vec![
                    (Value::from(LABEL_KTY), Value::from(KTY_OKP)),
                    (Value::from(LABEL_ALG), Value::from(self.alg.as_i32())),
                    (Value::from(LABEL_CRV), Value::from(CRV_ED25519)),
                    (Value::from(LABEL_X), Value::Bytes(point.clone())),
                ]
            }
            (CoseAlg::Rs256, PublicKey::Rsa { n, e }) => vec![
                (Value::from(LABEL_KTY), Value::from(KTY_RSA)),
                (Value::from(LABEL_ALG), Value::from(self.alg.as_i32())),
                (Value::from(LABEL_RSA_N), Value::Bytes(n.clone())),
                (Value::from(LABEL_RSA_E), Value::Bytes(e.clone())),
            ],
            _ => return Err(CtapStatus::InvalidParameter),
        };
        Ok(Value::Map(entries))
    }

    /// Encode this key as CTAP2 canonical CBOR bytes.
    pub(crate) fn to_cbor_bytes(&self) -> CtapResult<Vec<u8>> {
        let value = self.to_cbor_value()?;
        cbor::encode_canonical(&value)
    }

    /// Decode a `COSE_Key` from a CBOR [`Value`].
    pub(crate) fn from_cbor_value(value: &Value) -> CtapResult<Self> {
        let Value::Map(entries) = value else {
            return Err(CtapStatus::CborUnexpectedType);
        };
        let kty = cbor::as_i32(
            cbor::map_get_int(entries, LABEL_KTY).ok_or(CtapStatus::MissingParameter)?,
        )?;
        let alg_raw = cbor::as_i32(
            cbor::map_get_int(entries, LABEL_ALG).ok_or(CtapStatus::MissingParameter)?,
        )?;
        let alg = CoseAlg::from_i32(alg_raw).ok_or(CtapStatus::UnsupportedAlgorithm)?;

        match (kty, alg) {
            (KTY_EC2, CoseAlg::Es256 | CoseAlg::EcdhEsHkdf256) => {
                decode_ec2(entries, alg, CRV_P256, P256_COORD_LEN)
            }
            (KTY_EC2, CoseAlg::Es384) => decode_ec2(entries, alg, CRV_P384, P384_COORD_LEN),
            (KTY_OKP, CoseAlg::EdDsa) => {
                let crv = cbor::as_i32(
                    cbor::map_get_int(entries, LABEL_CRV).ok_or(CtapStatus::MissingParameter)?,
                )?;
                if crv != CRV_ED25519 {
                    return Err(CtapStatus::UnsupportedAlgorithm);
                }
                let x = cbor::as_bytes(
                    cbor::map_get_int(entries, LABEL_X).ok_or(CtapStatus::MissingParameter)?,
                )?;
                Self::from_public_key(alg, PublicKey::Point(x.to_vec()))
            }
            (KTY_RSA, CoseAlg::Rs256) => {
                let n = cbor::as_bytes(
                    cbor::map_get_int(entries, LABEL_RSA_N).ok_or(CtapStatus::MissingParameter)?,
                )?;
                let e = cbor::as_bytes(
                    cbor::map_get_int(entries, LABEL_RSA_E).ok_or(CtapStatus::MissingParameter)?,
                )?;
                Self::from_public_key(
                    alg,
                    PublicKey::Rsa {
                        n: n.to_vec(),
                        e: e.to_vec(),
                    },
                )
            }
            _ => Err(CtapStatus::UnsupportedAlgorithm),
        }
    }

    /// Decode a `COSE_Key` from canonical CBOR bytes.
    pub(crate) fn from_cbor_bytes(bytes: &[u8]) -> CtapResult<Self> {
        let value = cbor::decode_value(bytes)?;
        Self::from_cbor_value(&value)
    }
}

fn ec2_map(
    alg: CoseAlg,
    crv: i32,
    sec1_uncompressed: &[u8],
    coord_len: usize,
) -> CtapResult<Vec<(Value, Value)>> {
    if sec1_uncompressed.len() != 1 + 2 * coord_len || sec1_uncompressed[0] != 0x04 {
        return Err(CtapStatus::InvalidParameter);
    }
    let x = sec1_uncompressed[1..=coord_len].to_vec();
    let y = sec1_uncompressed[1 + coord_len..].to_vec();
    Ok(vec![
        (Value::from(LABEL_KTY), Value::from(KTY_EC2)),
        (Value::from(LABEL_ALG), Value::from(alg.as_i32())),
        (Value::from(LABEL_CRV), Value::from(crv)),
        (Value::from(LABEL_X), Value::Bytes(x)),
        (Value::from(LABEL_Y), Value::Bytes(y)),
    ])
}

fn decode_ec2(
    entries: &[(Value, Value)],
    alg: CoseAlg,
    expected_crv: i32,
    coord_len: usize,
) -> CtapResult<CoseKey> {
    let crv = cbor::as_i32(
        cbor::map_get_int(entries, LABEL_CRV).ok_or(CtapStatus::MissingParameter)?,
    )?;
    if crv != expected_crv {
        return Err(CtapStatus::UnsupportedAlgorithm);
    }
    let x = cbor::as_bytes(
        cbor::map_get_int(entries, LABEL_X).ok_or(CtapStatus::MissingParameter)?,
    )?;
    let y = cbor::as_bytes(
        cbor::map_get_int(entries, LABEL_Y).ok_or(CtapStatus::MissingParameter)?,
    )?;
    if x.len() != coord_len || y.len() != coord_len {
        return Err(CtapStatus::InvalidParameter);
    }
    let mut point = Vec::with_capacity(1 + 2 * coord_len);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    CoseKey::from_public_key(alg, PublicKey::Point(point))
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
