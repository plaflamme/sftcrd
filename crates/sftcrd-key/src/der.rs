//! PKCS#8 / PKCS#1 / SEC1 DER serialization and parsing of [`SlotKey`] key material.

use const_oid::db::{rfc5912, rfc8410};
use pkcs8::EncodePrivateKey as _;
use rsa::traits::PublicKeyParts as _;
use zeroize::Zeroizing;

use crate::{KeyError, RsaBits, SlotKey};

impl SlotKey {
    /// Serialize this key as a PKCS#8 `PrivateKeyInfo` DER document (RFC 5208).
    ///
    /// Covers RSA, P-256, P-384, P-521, and Ed25519. X25519 is an ECDH
    /// agreement key and is not serializable as a PKCS#8 private key.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::InvalidData`] for X25519 keys or if PKCS#8 encoding fails.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let document = match self {
            Self::Rsa(key) => key.to_pkcs8_der()?,
            Self::P256(key) => key.to_pkcs8_der()?,
            Self::P384(key) => key.to_pkcs8_der()?,
            Self::P521(key) => key.to_pkcs8_der()?,
            Self::Ed25519(key) => key.to_pkcs8_der()?,
            Self::X25519(_) => {
                return Err(KeyError::InvalidDataWithMsg(
                    "X25519 keys cannot be serialized as PKCS#8 private keys".to_string(),
                ))
            }
        };
        Ok(Zeroizing::new(document.as_bytes().to_vec()))
    }

    /// Parse a PKCS#8 DER-encoded private key (RSA, P-256, P-384, P-521, Ed25519, or X25519).
    ///
    /// Parses the `PrivateKeyInfo` once and dispatches on the `AlgorithmIdentifier` OID.
    ///
    /// # Errors
    ///
    /// Returns an error if the DER bytes are not a valid or supported PKCS#8 private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, KeyError> {
        let info = pkcs8::PrivateKeyInfoRef::try_from(der)?;

        match info.algorithm.oid {
            rfc5912::RSA_ENCRYPTION => {
                let rsa_key = rsa::PrivateKey::try_from(info)?;
                validate_rsa_bits(&rsa_key)?;
                Ok(Self::Rsa(rsa_key))
            }
            rfc8410::ID_ED_25519 => {
                let seed = curve25519_private_key_bytes(info.private_key.as_bytes())?;
                Ok(Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed)))
            }
            rfc8410::ID_X_25519 => {
                let raw = curve25519_private_key_bytes(info.private_key.as_bytes())?;
                Ok(Self::X25519(x25519_dalek::StaticSecret::from(raw)))
            }
            // NIST curve keys are encoded with the `ecPublicKey` algorithm OID and the
            // curve OID in the parameters.
            rfc5912::ID_EC_PUBLIC_KEY => {
                let params = info.algorithm.parameters.ok_or(KeyError::InvalidData)?;
                let curve_oid = params.decode_as::<pkcs8::ObjectIdentifier>()?;
                match curve_oid {
                    rfc5912::SECP_256_R_1 => {
                        Ok(Self::P256(elliptic_curve::SecretKey::try_from(info)?))
                    }
                    rfc5912::SECP_384_R_1 => {
                        Ok(Self::P384(elliptic_curve::SecretKey::try_from(info)?))
                    }
                    rfc5912::SECP_521_R_1 => {
                        Ok(Self::P521(elliptic_curve::SecretKey::try_from(info)?))
                    }
                    oid => Err(KeyError::InvalidDataWithMsg(format!(
                        "unsupported EC curve OID {oid} in PKCS#8 key (supported: P-256, P-384, P-521)"
                    ))),
                }
            }
            oid => Err(KeyError::InvalidDataWithMsg(format!(
                "unsupported PKCS#8 algorithm OID {oid} (supported: RSA, P-256, P-384, P-521, Ed25519, X25519)"
            ))),
        }
    }
}

impl From<pkcs8::Error> for KeyError {
    fn from(err: pkcs8::Error) -> Self {
        Self::InvalidDataWithMsg(err.to_string())
    }
}

impl From<pkcs8::der::Error> for KeyError {
    fn from(err: pkcs8::der::Error) -> Self {
        Self::InvalidDataWithMsg(err.to_string())
    }
}

pub(crate) fn validate_rsa_bits(rsa_key: &rsa::PrivateKey) -> Result<RsaBits, KeyError> {
    let bits = rsa_key.n().bits_precision();
    u16::try_from(bits)
        .ok()
        .and_then(RsaBits::from_u16)
        .ok_or_else(|| {
            KeyError::InvalidDataWithMsg(format!(
                "unsupported RSA key size {bits} bits (supported: 1024, 2048, 3072, 4096)"
            ))
        })
}

/// Decode an RFC 8410 Curve25519 `CurvePrivateKey` OCTET STRING to its 32-byte scalar.
fn curve25519_private_key_bytes(bytes: &[u8]) -> Result<[u8; 32], KeyError> {
    if bytes.len() != 34 || bytes[0] != 0x04 || bytes[1] != 0x20 {
        return Err(KeyError::InvalidData);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[2..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KeyAlg, PublicKey};

    #[test]
    fn pkcs8_round_trip_all_signing_algs() {
        for alg in [
            KeyAlg::Rsa(RsaBits::Rsa2048),
            KeyAlg::P256,
            KeyAlg::P384,
            KeyAlg::Ed25519,
        ] {
            let key = SlotKey::generate(alg).expect("generate");
            let der = key.to_pkcs8_der().expect("encode pkcs8");
            let decoded = SlotKey::from_pkcs8_der(&der).expect("decode pkcs8");
            assert_eq!(decoded.alg(), key.alg());
            assert_eq!(decoded.public_key(), key.public_key());
        }
    }

    #[test]
    fn pkcs8_decode_ed25519_and_x25519() {
        // RFC 8410 Section 7 Ed25519 test key (seed: 0xD4..=0x7F)
        const TEST_ED25519_PKCS8: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----";

        // X25519 PKCS#8 private key
        const TEST_X25519_PKCS8: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4
-----END PRIVATE KEY-----";

        let ed = SlotKey::from_pem(TEST_ED25519_PKCS8).expect("valid ed25519 pkcs8");
        assert_eq!(ed.alg(), KeyAlg::Ed25519);
        let PublicKey::Point(ed_pub) = ed.public_key() else {
            panic!("expected point");
        };
        assert_eq!(ed_pub.len(), 32);

        let x = SlotKey::from_pem(TEST_X25519_PKCS8).expect("valid x25519 pkcs8");
        assert_eq!(x.alg(), KeyAlg::X25519);
        let PublicKey::Point(x_pub) = x.public_key() else {
            panic!("expected point");
        };
        assert_eq!(x_pub.len(), 32);
    }

    #[test]
    fn pkcs8_rejects_bad_der() {
        assert!(matches!(
            SlotKey::from_pkcs8_der(&[0x30, 0x00]),
            Err(KeyError::InvalidDataWithMsg(_))
        ));
    }

    #[test]
    fn x25519_rejected() {
        let x = SlotKey::generate(KeyAlg::X25519).expect("generate x25519");
        assert!(matches!(
            x.to_pkcs8_der(),
            Err(KeyError::InvalidDataWithMsg(_))
        ));
    }
}