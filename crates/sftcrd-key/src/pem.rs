//! PEM, PKCS#1, and SEC1 private key parsing.

use rsa::pkcs1::DecodeRsaPrivateKey as _;

use crate::{KeyError, SlotKey, der::validate_rsa_bits};

impl SlotKey {
    /// Parse a PEM-encoded private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY`).
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::Pem`] if PEM decoding fails, or [`KeyError::InvalidData`] if the
    /// PEM label or inner DER key material is unsupported or malformed.
    pub fn from_pem(pem_str: &str) -> Result<Self, KeyError> {
        let (label, der) =
            pem_rfc7468::decode_vec(pem_str.as_bytes()).map_err(|e| KeyError::Pem(e.to_string()))?;

        match label {
            "PRIVATE KEY" => Self::from_pkcs8_der(&der),
            "RSA PRIVATE KEY" => Self::from_pkcs1_der(&der),
            "EC PRIVATE KEY" => Self::from_sec1_der(&der),
            other => Err(KeyError::InvalidDataWithMsg(format!(
                "unsupported PEM type '{other}', expected 'PRIVATE KEY', 'RSA PRIVATE KEY', or 'EC PRIVATE KEY'"
            ))),
        }
    }

    /// Parse a PKCS#1 DER-encoded RSA private key.
    ///
    /// # Errors
    ///
    /// Returns an error if the DER bytes are not a valid PKCS#1 RSA private key.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, KeyError> {
        let rsa_key = rsa::PrivateKey::from_pkcs1_der(der)
            .map_err(|e| KeyError::InvalidDataWithMsg(format!("invalid PKCS#1 RSA private key: {e}")))?;
        validate_rsa_bits(&rsa_key)?;
        Ok(Self::Rsa(rsa_key))
    }

    /// Parse a SEC1 DER-encoded EC private key (P-256, P-384, or P-521).
    ///
    /// # Errors
    ///
    /// Returns an error if the DER bytes are not a valid SEC1 EC private key for a supported curve.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, KeyError> {
        if let Ok(sk) = elliptic_curve::SecretKey::<p256::NistP256>::from_sec1_der(der) {
            return Ok(Self::P256(sk));
        }
        if let Ok(sk) = elliptic_curve::SecretKey::<p384::NistP384>::from_sec1_der(der) {
            return Ok(Self::P384(sk));
        }
        if let Ok(sk) = elliptic_curve::SecretKey::<p521::NistP521>::from_sec1_der(der) {
            return Ok(Self::P521(sk));
        }

        Err(KeyError::InvalidDataWithMsg(
            "failed to parse SEC1 EC private key as P-256, P-384, or P-521".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::{KeyError, SlotKey};

    #[test]
    fn parse_pem_rejects_unknown_label_and_bad_der() {
        let bad_label = "\
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----";
        assert!(matches!(
            SlotKey::from_pem(bad_label),
            Err(KeyError::InvalidDataWithMsg(_))
        ));
        assert!(matches!(SlotKey::from_pem("not pem"), Err(KeyError::Pem(_))));
        assert!(matches!(
            SlotKey::from_pkcs8_der(&[0x30, 0x00]),
            Err(KeyError::InvalidDataWithMsg(_))
        ));
    }
}
