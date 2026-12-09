//! Self-signed P-256 FIDO2 attestation key and X.509 v3 certificate handling.

use core::fmt;
use std::str::FromStr as _;
use std::time::Duration;

use ecdsa::SignatureEncoding as _;
use ecdsa::signature::hazmat::PrehashSigner as _;
use elliptic_curve::Generate as _;
use sftcrd_key::SlotKey;
use sha2::{Digest as _, Sha256};
use x509_cert::builder::{Builder as _, CertificateBuilder, Profile};
use x509_cert::der::asn1::OctetString;
use x509_cert::der::Encode as _;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::{Extension, ToExtension as _};
use x509_cert::spki::ObjectIdentifier;
use x509_cert::time::Validity;

use crate::fido::Aaguid;
use crate::status::{CtapResult, CtapStatus};

/// FIDO `id-fido-gen-ce-aaguid` X.509 extension OID (`1.3.6.1.4.1.45724.1.1.4`).
const OID_FIDO_AAGUID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.4");

/// Errors produced when generating or loading a FIDO2 [`Attestation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationError {
    /// Provided attestation key is not a NIST P-256 key.
    UnsupportedKeyAlgorithm,
    /// Certificate builder or encoding failure.
    CertificateGeneration(String),
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedKeyAlgorithm => {
                f.write_str("FIDO2 attestation requires a NIST P-256 key")
            }
            Self::CertificateGeneration(msg) => {
                write!(f, "failed to build attestation certificate: {msg}")
            }
        }
    }
}

impl std::error::Error for AttestationError {}

/// FIDO2 attestation key pair (NIST P-256) and its X.509 v3 certificate.
pub struct Attestation {
    secret_key: elliptic_curve::SecretKey<p256::NistP256>,
    cert: x509_cert::Certificate,
}

impl fmt::Debug for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attestation")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

impl Attestation {
    /// Generate a fresh P-256 attestation key and self-signed FIDO2 X.509 v3 certificate
    /// embedding `aaguid`.
    ///
    /// # Errors
    ///
    /// Returns [`AttestationError::CertificateGeneration`] if X.509 construction or signing fails.
    pub fn generate(aaguid: Aaguid) -> Result<Self, AttestationError> {
        let secret_key =
            elliptic_curve::SecretKey::<p256::NistP256>::generate_from_rng(&mut rand::rng());
        let signing = ecdsa::SigningKey::<p256::NistP256>::from(&secret_key);
        let validity = Validity::from_now(Duration::from_hours(24 * 365 * 10))
            .map_err(|e| AttestationError::CertificateGeneration(e.to_string()))?;
        let spki = x509_cert::SubjectPublicKeyInfo::from_key(&secret_key.public_key())
            .map_err(|e| AttestationError::CertificateGeneration(e.to_string()))?;
        let serial = x509_cert::serial_number::SerialNumber::generate(&mut rand::rng());

        let cert = CertificateBuilder::new(FidoAttestationProfile { aaguid }, serial, validity, spki)
            .map_err(|e| AttestationError::CertificateGeneration(e.to_string()))?
            .build::<ecdsa::SigningKey<p256::NistP256>, ecdsa::der::Signature<p256::NistP256>>(
                &signing,
            )
            .map_err(|e| AttestationError::CertificateGeneration(e.to_string()))?;

        Ok(Self { secret_key, cert })
    }

    /// Construct an [`Attestation`] from a custom P-256 [`SlotKey`] and X.509 certificate.
    ///
    /// # Errors
    ///
    /// Returns [`AttestationError::UnsupportedKeyAlgorithm`] if `key` is not [`SlotKey::P256`].
    pub fn from_parts(key: SlotKey, cert: x509_cert::Certificate) -> Result<Self, AttestationError> {
        let SlotKey::P256(secret_key) = key else {
            return Err(AttestationError::UnsupportedKeyAlgorithm);
        };
        Ok(Self { secret_key, cert })
    }

    /// Return the X.509 attestation certificate.
    #[must_use]
    pub const fn cert(&self) -> &x509_cert::Certificate {
        &self.cert
    }

    /// Sign `message` (`authData || clientDataHash`) with the P-256 attestation key
    /// using ECDSA SHA-256, returning an ASN.1 DER-encoded signature for packed attestation.
    pub(crate) fn sign_packed(&self, message: &[u8]) -> CtapResult<Vec<u8>> {
        let digest = Sha256::digest(message);
        let signing = ecdsa::SigningKey::<p256::NistP256>::from(&self.secret_key);
        let sig: ecdsa::Signature<p256::NistP256> = signing
            .sign_prehash(&digest)
            .map_err(|_| CtapStatus::Other)?;
        Ok(sig.to_der().to_vec())
    }
}

struct FidoAttestationProfile {
    aaguid: Aaguid,
}

impl Profile for FidoAttestationProfile {
    fn get_issuer(&self, _subject: &x509_cert::name::Name) -> x509_cert::name::Name {
        self.get_subject()
    }

    fn get_subject(&self) -> x509_cert::name::Name {
        x509_cert::name::Name::from_str(
            "C=US,O=sftcrd,OU=Authenticator Attestation,CN=sftcrd FIDO2 Attestation",
        )
        .expect("static FIDO2 subject DN is valid")
    }

    fn build_extensions(
        &self,
        _spk: p256::pkcs8::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: p256::pkcs8::SubjectPublicKeyInfoRef<'_>,
        tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = Vec::with_capacity(2);

        // WebAuthn Section 8.2.1: Basic Constraints MUST have cA = false.
        extensions.push(
            BasicConstraints {
                ca: false,
                path_len_constraint: None,
            }
            .to_extension(tbs.subject(), &extensions)?,
        );

        // FIDO AAGUID extension: OCTET STRING wrapping the 16-byte AAGUID.
        let aaguid_der = OctetString::new(*self.aaguid.as_bytes())?.to_der()?;
        extensions.push(Extension {
            extn_id: OID_FIDO_AAGUID,
            critical: false,
            extn_value: OctetString::new(aaguid_der)?,
        });

        Ok(extensions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_self_signed_attestation_and_accepts_custom_parts() {
        let aaguid = Aaguid::DEFAULT;
        let att = Attestation::generate(aaguid).unwrap();
        assert_eq!(att.cert().tbs_certificate().version(), x509_cert::Version::V3);

        // Custom attestation accepts P-256 + X.509 cert and rejects non-P-256 keys.
        let custom_key = SlotKey::generate(sftcrd_key::KeyAlg::P256).unwrap();
        let custom = Attestation::from_parts(custom_key, att.cert().clone()).unwrap();
        assert_eq!(custom.cert(), att.cert());

        let ed_key = SlotKey::generate(sftcrd_key::KeyAlg::Ed25519).unwrap();
        assert_eq!(
            Attestation::from_parts(ed_key, att.cert().clone()).unwrap_err(),
            AttestationError::UnsupportedKeyAlgorithm
        );
    }
}
