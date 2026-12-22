//! Configuration parsing and loading for `sftcrd-piv`.
//!
//! Provides structures and deserializers to initialize a [`PivApplet`] from
//! configuration providers (such as TOML files loaded with [`figment`]),
//! including support for PEM-encoded keys and certificates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use figment::Figment;
use figment::providers::{Format, Toml};
use pkcs8::der::{Decode, Encode};
use serde::Deserialize;
use sftcrd_tlv::{BerLength, DecodeValue, Encode as _, EncodeError, EncodeValue, tlv_struct};
use toml_example::TomlExample;
use x509_cert::builder::{Builder as _, Profile};
use x509_cert::der::asn1::Ia5String;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::{Extension, ToExtension as _};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::ObjectIdentifier;
use x509_cert::time::Validity;

use crate::PivApplet;
use crate::piv::{MgmtAlg, PinPolicy, RsaBits, Slot, TouchPolicy};
use crate::slot::{KeyAlg, KeyOrigin, SlotKey};

/// Errors that can occur when reading or applying configuration to a PIV applet.
#[derive(Debug)]
pub enum ConfigError {
    /// A figment configuration error.
    Figment(Box<figment::Error>),
    /// An unknown or invalid slot name/identifier.
    InvalidSlot(String),
    /// An invalid PIN or PUK value.
    InvalidPin(String),
    /// An invalid management key specification.
    InvalidMgmtKey(String),
    /// An invalid policy string.
    InvalidPolicy(String),
    /// An invalid key origin string.
    InvalidKeyOrigin(String),
    /// A PEM decoding error.
    PemError(String),
    /// An unsupported or invalid cryptographic key.
    KeyError(String),
    /// An invalid certificate.
    CertError(String),
    /// An invalid data object tag or value.
    InvalidDataObject(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Figment(e) => write!(f, "configuration error: {e}"),
            ConfigError::InvalidSlot(s) => write!(f, "invalid slot identifier: {s}"),
            ConfigError::InvalidPin(s) => write!(f, "invalid PIN/PUK: {s}"),
            ConfigError::InvalidMgmtKey(s) => write!(f, "invalid management key: {s}"),
            ConfigError::InvalidPolicy(s) => write!(f, "invalid policy: {s}"),
            ConfigError::InvalidKeyOrigin(s) => write!(f, "invalid key origin: {s}"),
            ConfigError::PemError(s) => write!(f, "PEM decode error: {s}"),
            ConfigError::KeyError(s) => write!(f, "key error: {s}"),
            ConfigError::CertError(s) => write!(f, "certificate error: {s}"),
            ConfigError::InvalidDataObject(s) => write!(f, "invalid data object: {s}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::Figment(e) => Some(e),
            _ => None,
        }
    }
}

impl From<figment::Error> for ConfigError {
    fn from(err: figment::Error) -> Self {
        ConfigError::Figment(Box::new(err))
    }
}

/// Configuration for the PIV applet.
#[derive(TomlExample, Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct PivConfig {
    /// Application PIN configuration.
    #[toml_example(nesting, require)]
    pub pin: Option<PinConfig>,
    /// PUK configuration.
    #[toml_example(nesting, require)]
    pub puk: Option<PinConfig>,
    /// Management key configuration.
    #[toml_example(nesting, require)]
    pub management_key: Option<MgmtKeyConfig>,
    #[toml_example(nesting, require)]
    pub attestation: Option<AttestationConfig>,
    /// Slot configurations mapped by slot identifier (e.g. `"9a"`, `"9c"`, `"82"`).
    #[serde(default)]
    #[toml_example(default = "9a", nesting)]
    pub slots: BTreeMap<String, SlotConfig>,
    /// Non-slot PIV data objects mapped by 3-byte hex tag (e.g. `"5fa19a"`, `"5fc121"`),
    /// with hex-encoded raw `0x53` template values.
    ///
    /// Supports CHUID (`5fc102`), PIN-protected data (`5fc109`), Cardholder Iris Images
    /// (`5fc121`), Yubico admin data (`5fff00`), and application data objects
    /// (`5fa100`–`5fa1ff`). Slot certificates (`5fc105`, etc.) and the attestation
    /// certificate (`5fff01`) must be configured via `[piv.slots.<slot>.cert]` and
    /// `[piv.attestation]`.
    #[serde(default)]
    #[toml_example(nesting)]
    pub data: PivDataConfig,
}

/// Map of non-slot PIV data object tags (3-byte hex) to hex-encoded values.
#[derive(Debug, Deserialize, Default, Clone)]
#[serde(transparent)]
pub struct PivDataConfig(pub BTreeMap<String, String>);

impl TomlExample for PivDataConfig {
    fn toml_example() -> String {
        Self::toml_example_with_prefix("", ("", ""), "")
    }

    fn toml_example_with_prefix(_label: &str, _label_format: (&str, &str), prefix: &str) -> String {
        format!("{prefix}[piv.data]\n{prefix}\"5fa19a\" = \"deadbeef\"\n")
    }
}

/// Configuration for a PIN or PUK.
#[derive(TomlExample, Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PinConfig {
    /// PIN or PUK value as a string (6-8 ASCII digits).
    #[toml_example(default = 123456, require)]
    pub value: String,
    /// Maximum number of tries.
    #[toml_example(default = 3, require)]
    pub max_tries: Option<u8>,
}

/// Configuration for the 9B management key.
#[derive(TomlExample, Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct MgmtKeyConfig {
    /// Hex-encoded management key bytes.
    #[toml_example(default = "010203040506070801020304050607080102030405060708", require)]
    pub key: String,
    /// Management key algorithm: `"3des"`, `"aes128"`, `"aes192"`, or `"aes256"`.
    /// If omitted, the algorithm is inferred from the key length (24 bytes -> 3DES, 16 -> AES-128, etc.).
    #[toml_example(default = "3des", require)]
    pub algorithm: Option<String>,
}

/// Configuration for the attestation key and certificate.
/// By default a secret key and self-signed certificate will be generated on startup if none is provided here.
#[derive(TomlExample, Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AttestationConfig {
    /// PEM-encoded NISTP256 elliptic curve private key, i.e: `BEGIN EC PRIVATE KEY`.
    #[toml_example(
        default = """
-----BEGIN EC PRIVATE KEY-----
...
-----END EC PRIVATE KEY-----
""",
        require
    )]
    pub key: String,
    /// PEM-encoded X.509 certificate (`BEGIN CERTIFICATE`).
    #[toml_example(
        default = """
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
""",
        require
    )]
    pub cert: String,
}

/// Configuration for an asymmetric key slot.
#[derive(TomlExample, Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct SlotConfig {
    /// PEM-encoded private key to import (PKCS#8, PKCS#1, or SEC1; sets origin to `"imported"`),
    /// or an algorithm name to generate a random key (`"p256"`, `"p384"`, `"p521"`, `"rsa1024"`, `"rsa2048"`, `"rsa3072"`, `"rsa4096"`; sets origin to `"generated"`).
    #[toml_example(default = "p256", require)]
    pub key: Option<String>,
    /// Certificate for the slot: either a PEM-encoded X.509 certificate (`BEGIN CERTIFICATE`),
    /// or a `[piv.slots.<slot>.cert]` table to generate a certificate on startup.
    #[toml_example(nesting, require)]
    pub cert: Option<SlotCertConfig>,
    /// Override the key's origin, either `"imported"` or `"generated"`.
    #[toml_example(default = "imported", require)]
    pub origin: Option<String>,
    /// PIN policy: `"never"`, `"once"`, or `"always"`.
    #[toml_example(default = "never", require)]
    pub pin_policy: Option<String>,
    /// Touch policy: `"never"`, `"always"`, or `"cached"`.
    #[toml_example(default = "never", require)]
    pub touch_policy: Option<String>,
}

/// Certificate configuration for a PIV slot.
///
/// Accepts either a PEM-encoded X.509 certificate string or a table of
/// parameters to generate a certificate on startup.
#[derive(Debug, Clone)]
pub enum SlotCertConfig {
    /// PEM-encoded X.509 certificate (`BEGIN CERTIFICATE`).
    Pem(String),
    /// Parameters for generating a certificate on startup.
    Generate(CertGenConfig),
}

impl<'de> Deserialize<'de> for SlotCertConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SlotCertVisitor;

        impl<'de> serde::de::Visitor<'de> for SlotCertVisitor {
            type Value = SlotCertConfig;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a PEM-encoded certificate string or a certificate generation table")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SlotCertConfig::Pem(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SlotCertConfig::Pem(value))
            }

            fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                CertGenConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(SlotCertConfig::Generate)
            }
        }

        deserializer.deserialize_any(SlotCertVisitor)
    }
}

impl TomlExample for SlotCertConfig {
    fn toml_example() -> String {
        CertGenConfig::toml_example()
    }

    fn toml_example_with_prefix(label: &str, label_format: (&str, &str), prefix: &str) -> String {
        CertGenConfig::toml_example_with_prefix(label, label_format, prefix)
    }
}

/// Parameters for generating a PIV slot certificate on startup.
#[derive(TomlExample, Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct CertGenConfig {
    /// X.509 Subject Distinguished Name (e.g. `"CN=PIV 9A"`).
    /// Defaults to `"CN=PIV <SLOT>"` when omitted.
    #[toml_example(default = "CN=PIV 9A", require)]
    pub subject: Option<String>,
    /// Certificate validity in days from startup (defaults to `3650`).
    #[toml_example(default = 3650)]
    pub validity_days: Option<u64>,
    /// Explicit positive certificate serial number (random if omitted).
    #[toml_example(default = 1)]
    pub serial: Option<u64>,
    /// Key usage flags (e.g. `["digital_signature", "key_encipherment"]`).
    /// Defaults to standard PIV usage for the slot when omitted.
    #[toml_example(default = ["digital_signature"])]
    pub key_usage: Option<Vec<String>>,
    /// Extended key usage names (`"client_auth"`, `"server_auth"`, `"email_protection"`,
    /// `"code_signing"`, `"time_stamping"`, `"smartcard_logon"`) or dotted OIDs.
    #[toml_example(default = ["client_auth"])]
    pub extended_key_usage: Option<Vec<String>>,
    /// Subject Alternative Name entries (`"email:..."`, `"dns:..."`, `"uri:..."`).
    #[toml_example(default = ["email:user@example.com"])]
    pub san: Option<Vec<String>>,
    /// Whether to mark the certificate as a CA (`BasicConstraints { ca: true }`).
    #[toml_example(default = false)]
    pub is_ca: Option<bool>,
    /// Another configured slot (e.g. `"82"`) whose key and certificate subject
    /// act as the issuer; self-signed when omitted.
    #[toml_example(default = "82")]
    pub issuer_slot: Option<String>,
}

impl FromStr for PinPolicy {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "never" => Ok(PinPolicy::Never),
            "once" => Ok(PinPolicy::Once),
            "always" => Ok(PinPolicy::Always),
            other => Err(ConfigError::InvalidPolicy(format!(
                "invalid pin policy: {other}"
            ))),
        }
    }
}

impl FromStr for Slot {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s_clean = s.trim().to_ascii_lowercase().replace(['-', '_'], "");
        match s_clean.as_str() {
            "9a" | "auth" | "authentication" => Ok(Slot::Authentication),
            "9c" | "sig" | "signature" | "digitalsignature" => Ok(Slot::Signature),
            "9d" | "keymgmt" | "keymanagement" | "management" => Ok(Slot::KeyManagement),
            "9e" | "cardauth" | "cardauthentication" => Ok(Slot::CardAuthentication),
            other => {
                // Check if hex byte in 82..=95
                if let Ok(byte) = u8::from_str_radix(other, 16)
                    && let Some(slot) = Slot::from_u8(byte)
                {
                    return Ok(slot);
                }
                // Check if retired slot index, e.g. "retired1".."retired20" or "r1".."r20"
                let num_str = other
                    .strip_prefix("retired")
                    .or_else(|| other.strip_prefix('r'));
                if let Some(num_str) = num_str
                    && let Ok(n) = num_str.parse::<u8>()
                    && let Some(slot) = Slot::retired(n)
                {
                    return Ok(slot);
                }
                Err(ConfigError::InvalidSlot(s.to_string()))
            }
        }
    }
}

/// Parse a PIN or PUK string into the 8-byte buffer.
pub(crate) fn parse_pin_value(s: &str) -> Result<[u8; 8], ConfigError> {
    let bytes = s.as_bytes();
    if bytes.len() < 6 || bytes.len() > 8 {
        return Err(ConfigError::InvalidPin(format!(
            "PIN/PUK length must be between 6 and 8 characters, got {}",
            bytes.len()
        )));
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(ConfigError::InvalidPin(
            "PIN/PUK must contain only ASCII digits".to_string(),
        ));
    }
    let mut buf = [0xFFu8; 8];
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok(buf)
}

/// Parse a PIN policy string.
fn parse_pin_policy(s: &str) -> Result<PinPolicy, ConfigError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "never" => Ok(PinPolicy::Never),
        "once" => Ok(PinPolicy::Once),
        "always" => Ok(PinPolicy::Always),
        other => Err(ConfigError::InvalidPolicy(format!(
            "invalid pin policy: {other}"
        ))),
    }
}

/// Parse a Touch policy string.
fn parse_touch_policy(s: &str) -> Result<TouchPolicy, ConfigError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "never" => Ok(TouchPolicy::Never),
        "always" => Ok(TouchPolicy::Always),
        "cached" => Ok(TouchPolicy::Cached),
        other => Err(ConfigError::InvalidPolicy(format!(
            "invalid touch policy: {other}"
        ))),
    }
}

/// Parse a Touch policy string.
fn parse_key_origin(s: &str) -> Result<KeyOrigin, ConfigError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "generated" => Ok(KeyOrigin::Generated),
        "imported" => Ok(KeyOrigin::Imported),
        other => Err(ConfigError::InvalidKeyOrigin(format!(
            "invalid touch policy: {other}"
        ))),
    }
}

/// Parse a slot key specification: either an algorithm name to generate a random key
/// (e.g. `"p256"`, `"rsa2048"`) or a PEM-encoded private key.
pub(crate) fn parse_or_generate_slot_key(spec: &str) -> Result<(SlotKey, KeyOrigin), ConfigError> {
    let alg = match spec.trim().to_ascii_lowercase().as_str() {
        "p256" | "eccp256" | "nistp256" => Some(KeyAlg::P256),
        "p384" | "eccp384" | "nistp384" => Some(KeyAlg::P384),
        "p521" | "eccp521" | "nistp521" => Some(KeyAlg::P521),
        "ed25519" => Some(KeyAlg::Ed25519),
        "x25519" => Some(KeyAlg::X25519),
        "rsa1024" => Some(KeyAlg::Rsa(RsaBits::Rsa1024)),
        "rsa2048" => Some(KeyAlg::Rsa(RsaBits::Rsa2048)),
        "rsa3072" => Some(KeyAlg::Rsa(RsaBits::Rsa3072)),
        "rsa4096" => Some(KeyAlg::Rsa(RsaBits::Rsa4096)),
        _ => None,
    };

    if let Some(alg) = alg {
        let key = SlotKey::generate(alg)
            .map_err(|_| ConfigError::KeyError(format!("failed to generate {alg:?} key")))?;
        return Ok((key, KeyOrigin::Generated));
    }

    parse_pem_key(spec).map(|key| (key, KeyOrigin::Imported))
}

/// Parse a PEM-encoded private key into a `SlotKey`.
pub(crate) fn parse_pem_key(pem_str: &str) -> Result<SlotKey, ConfigError> {
    SlotKey::from_pem(pem_str).map_err(|err| match err {
        sftcrd_key::KeyError::Pem(msg) => ConfigError::PemError(msg),
        other => ConfigError::KeyError(other.to_string()),
    })
}

pub(crate) fn parse_attestation_key(
    pem_str: &str,
) -> Result<elliptic_curve::SecretKey<p256::NistP256>, ConfigError> {
    use pem_rfc7468::decode_vec;

    let (label, der) =
        decode_vec(pem_str.as_bytes()).map_err(|e| ConfigError::PemError(e.to_string()))?;

    match label {
        "EC PRIVATE KEY" => elliptic_curve::SecretKey::<p256::NistP256>::from_sec1_der(&der)
            .map_err(|_| {
                ConfigError::KeyError(
                    "failed to parse SEC1 EC private key as P-256, P-384, or P-521".to_string(),
                )
            }),
        other => Err(ConfigError::KeyError(format!(
            "unsupported PEM type '{other}', expected 'EC PRIVATE KEY'"
        ))),
    }
}

/// Parse a PEM-encoded X.509 certificate.
pub(crate) fn parse_pem_cert(pem_str: &str) -> Result<x509_cert::Certificate, ConfigError> {
    use pem_rfc7468::decode_vec;

    let (label, der) =
        decode_vec(pem_str.as_bytes()).map_err(|e| ConfigError::PemError(e.to_string()))?;

    if label != "CERTIFICATE" && label != "X509 CERTIFICATE" {
        return Err(ConfigError::CertError(format!(
            "expected PEM label 'CERTIFICATE', got '{label}'"
        )));
    }

    x509_cert::Certificate::from_der(&der)
        .map_err(|e| ConfigError::CertError(format!("cannot decode certificate: {e:?}")))
}

/// Encode an X.509 certificate into a PIV certificate data object.
fn encode_piv_cert_object(cert: &x509_cert::Certificate) -> Result<Vec<u8>, ConfigError> {
    let cert_data = CertificateData {
        cert: &cert
            .to_der()
            .map_err(|e| ConfigError::CertError(format!("cannot encode certificate: {e:?}")))?,
        cert_info: CertInfo::Uncompressed,
        lrc: &[],
    };

    cert_data
        .encode_tlv()
        .map_err(|e| ConfigError::CertError(format!("cannot encode certificate: {e:?}")))
}

/// Parse a PEM-encoded X.509 certificate and encode it into a PIV certificate data object.
#[cfg(test)]
pub(crate) fn parse_pem_cert_object(pem_str: &str) -> Result<Vec<u8>, ConfigError> {
    let cert = parse_pem_cert(pem_str)?;
    encode_piv_cert_object(&cert)
}

/// X.509 certificate profile for generated PIV slot certificates.
struct SlotCertProfile {
    issuer: Name,
    subject: Name,
    is_ca: bool,
    key_usage: Option<KeyUsage>,
    extended_key_usage: Vec<ObjectIdentifier>,
    san: Vec<GeneralName>,
}

impl Profile for SlotCertProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _subject_public_key_info: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_public_key_info: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = Vec::new();
        extensions.push(
            BasicConstraints {
                ca: self.is_ca,
                path_len_constraint: None,
            }
            .to_extension(tbs.subject(), &extensions)?,
        );
        if let Some(usage) = self.key_usage {
            extensions.push(usage.to_extension(tbs.subject(), &extensions)?);
        }
        if !self.extended_key_usage.is_empty() {
            extensions.push(
                ExtendedKeyUsage(self.extended_key_usage.clone())
                    .to_extension(tbs.subject(), &extensions)?,
            );
        }
        if !self.san.is_empty() {
            extensions
                .push(SubjectAltName(self.san.clone()).to_extension(tbs.subject(), &extensions)?);
        }
        Ok(extensions)
    }
}

fn default_slot_key_usage(slot: Slot, key: &SlotKey) -> KeyUsage {
    match slot {
        Slot::Signature => KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
        Slot::KeyManagement => match key {
            SlotKey::Rsa(_) => KeyUsage(KeyUsages::KeyEncipherment.into()),
            _ => KeyUsage(KeyUsages::KeyAgreement.into()),
        },
        Slot::Authentication | Slot::CardAuthentication => {
            KeyUsage(KeyUsages::DigitalSignature.into())
        }
        Slot::Retired(_) => KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment),
    }
}

fn parse_key_usage_flags(values: &[String]) -> Result<Option<KeyUsage>, ConfigError> {
    let mut usage: Option<KeyUsage> = None;
    for raw in values {
        let flag = match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "digital_signature" | "digitalsignature" => KeyUsages::DigitalSignature,
            "non_repudiation" | "nonrepudiation" | "content_commitment" | "contentcommitment" => {
                KeyUsages::NonRepudiation
            }
            "key_encipherment" | "keyencipherment" => KeyUsages::KeyEncipherment,
            "data_encipherment" | "dataencipherment" => KeyUsages::DataEncipherment,
            "key_agreement" | "keyagreement" => KeyUsages::KeyAgreement,
            "key_cert_sign" | "keycertsign" => KeyUsages::KeyCertSign,
            "crl_sign" | "crlsign" => KeyUsages::CRLSign,
            "encipher_only" | "encipheronly" => KeyUsages::EncipherOnly,
            "decipher_only" | "decipheronly" => KeyUsages::DecipherOnly,
            other => {
                return Err(ConfigError::CertError(format!(
                    "invalid key_usage '{other}'"
                )));
            }
        };
        usage = Some(match usage {
            Some(prev) => KeyUsage(prev.0 | flag),
            None => KeyUsage(flag.into()),
        });
    }
    Ok(usage)
}

fn parse_extended_key_usage(values: &[String]) -> Result<Vec<ObjectIdentifier>, ConfigError> {
    values
        .iter()
        .map(|raw| {
            let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
            match norm.as_str() {
                "server_auth" | "serverauth" => {
                    Ok(ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1"))
                }
                "client_auth" | "clientauth" => {
                    Ok(ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2"))
                }
                "code_signing" | "codesigning" => {
                    Ok(ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"))
                }
                "email_protection" | "emailprotection" => {
                    Ok(ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4"))
                }
                "time_stamping" | "timestamping" => {
                    Ok(ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8"))
                }
                "smartcard_logon" | "smartcardlogon" => {
                    Ok(ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.20.2.2"))
                }
                _ => ObjectIdentifier::new(raw.trim()).map_err(|_| {
                    ConfigError::CertError(format!("invalid extended_key_usage '{raw}'"))
                }),
            }
        })
        .collect()
}

fn parse_san_entries(values: &[String]) -> Result<Vec<GeneralName>, ConfigError> {
    values
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed.strip_prefix("email:") {
                Ia5String::new(rest)
                    .map(GeneralName::Rfc822Name)
                    .map_err(|_| ConfigError::CertError(format!("invalid SAN email '{rest}'")))
            } else if let Some(rest) = trimmed.strip_prefix("dns:") {
                Ia5String::new(rest)
                    .map(GeneralName::DnsName)
                    .map_err(|_| ConfigError::CertError(format!("invalid SAN DNS name '{rest}'")))
            } else if let Some(rest) = trimmed.strip_prefix("uri:") {
                Ia5String::new(rest)
                    .map(GeneralName::UniformResourceIdentifier)
                    .map_err(|_| ConfigError::CertError(format!("invalid SAN URI '{rest}'")))
            } else {
                Err(ConfigError::CertError(format!(
                    "invalid san '{trimmed}' (expected 'email:...', 'dns:...', or 'uri:...')"
                )))
            }
        })
        .collect()
}

fn sign_slot_certificate<P: Profile>(
    builder: x509_cert::builder::CertificateBuilder<P>,
    signing_key: &SlotKey,
) -> Result<x509_cert::Certificate, ConfigError> {
    let err_map = |e| ConfigError::CertError(format!("failed to sign certificate: {e:?}"));
    match signing_key {
        SlotKey::P256(sk) => builder
            .build::<ecdsa::SigningKey<p256::NistP256>, ecdsa::der::Signature<p256::NistP256>>(
                &ecdsa::SigningKey::from(sk),
            )
            .map_err(err_map),
        SlotKey::P384(sk) => builder
            .build::<ecdsa::SigningKey<p384::NistP384>, ecdsa::der::Signature<p384::NistP384>>(
                &ecdsa::SigningKey::from(sk),
            )
            .map_err(err_map),
        SlotKey::P521(sk) => builder
            .build::<ecdsa::SigningKey<p521::NistP521>, ecdsa::der::Signature<p521::NistP521>>(
                &ecdsa::SigningKey::from(sk),
            )
            .map_err(err_map),
        SlotKey::Rsa(sk) => builder
            .build::<rsa::pkcs1v15::SigningKey<sha2::Sha256>, rsa::pkcs1v15::Signature>(
                &rsa::pkcs1v15::SigningKey::new(sk.clone()),
            )
            .map_err(err_map),
        SlotKey::Ed25519(sk) => builder
            .build::<ed25519_dalek::SigningKey, ed25519_dalek::Signature>(sk)
            .map_err(err_map),
        SlotKey::X25519(_) => Err(ConfigError::CertError(
            "X25519 keys cannot sign certificates; specify issuer_slot or import a certificate"
                .to_owned(),
        )),
    }
}

fn build_slot_certificate(
    slot: Slot,
    subject_key: &SlotKey,
    signing_key: &SlotKey,
    issuer_name: Option<Name>,
    cfg: &CertGenConfig,
) -> Result<x509_cert::Certificate, ConfigError> {
    let default_subject = format!("CN=PIV {:02X}", slot.into_u8());
    let subject_str = cfg.subject.as_deref().unwrap_or(&default_subject);
    let subject = Name::from_str(subject_str)
        .map_err(|e| ConfigError::CertError(format!("invalid subject '{subject_str}': {e}")))?;
    let issuer = issuer_name.unwrap_or_else(|| subject.clone());

    let validity_days = cfg.validity_days.unwrap_or(3650);
    if validity_days == 0 {
        return Err(ConfigError::CertError(
            "validity_days must be at least 1".to_owned(),
        ));
    }
    let validity = Validity::from_now(std::time::Duration::from_hours(
        validity_days.saturating_mul(24),
    ))
    .map_err(|e| ConfigError::CertError(format!("invalid validity_days: {e}")))?;

    let serial = match cfg.serial {
        Some(0) => {
            return Err(ConfigError::CertError(
                "certificate serial must be positive".to_owned(),
            ));
        }
        Some(val) => SerialNumber::new(&val.to_be_bytes())
            .map_err(|e| ConfigError::CertError(format!("invalid serial: {e}")))?,
        None => SerialNumber::generate(&mut rand::rng()),
    };

    let spki = subject_key
        .to_spki()
        .ok_or_else(|| ConfigError::CertError("failed to encode slot public key".to_owned()))?;

    let key_usage = match &cfg.key_usage {
        Some(values) => parse_key_usage_flags(values)?,
        None => Some(default_slot_key_usage(slot, subject_key)),
    };
    let extended_key_usage = match &cfg.extended_key_usage {
        Some(values) => parse_extended_key_usage(values)?,
        None => Vec::new(),
    };
    let san = match &cfg.san {
        Some(values) => parse_san_entries(values)?,
        None => Vec::new(),
    };

    let profile = SlotCertProfile {
        issuer,
        subject,
        is_ca: cfg.is_ca.unwrap_or(false),
        key_usage,
        extended_key_usage,
        san,
    };

    let builder = x509_cert::builder::CertificateBuilder::new(profile, serial, validity, spki)
        .map_err(|e| ConfigError::CertError(format!("failed to build certificate: {e:?}")))?;
    sign_slot_certificate(builder, signing_key)
}

fn ensure_generated_slot_cert(
    slot: Slot,
    visiting: &mut BTreeSet<u8>,
    pending: &BTreeMap<u8, &CertGenConfig>,
    parsed_certs: &mut BTreeMap<u8, x509_cert::Certificate>,
    applet: &mut PivApplet,
) -> Result<(), ConfigError> {
    let slot_id = slot.into_u8();
    if parsed_certs.contains_key(&slot_id) {
        return Ok(());
    }
    if !visiting.insert(slot_id) {
        return Err(ConfigError::CertError(format!(
            "cyclic issuer_slot reference involving slot {slot_id:02X}",
        )));
    }

    let cfg = pending[&slot_id];
    let (signing_slot, issuer_name) = if let Some(issuer_id) = &cfg.issuer_slot {
        let issuer_slot = Slot::from_str(issuer_id)?;
        let issuer_u8 = issuer_slot.into_u8();
        if pending.contains_key(&issuer_u8) {
            ensure_generated_slot_cert(issuer_slot, visiting, pending, parsed_certs, applet)?;
        }
        let issuer_dn = parsed_certs.get(&issuer_u8).map_or_else(
            || Name::from_str(&format!("CN=PIV {issuer_u8:02X}")).expect("valid default issuer DN"),
            |c| c.tbs_certificate().subject().clone(),
        );
        (issuer_slot, Some(issuer_dn))
    } else {
        (slot, None)
    };

    let subject_key = applet.slots[slot].key.as_ref().ok_or_else(|| {
        ConfigError::CertError(format!(
            "cannot generate certificate for slot {slot_id:02X} without a configured key",
        ))
    })?;
    let signing_key = applet.slots[signing_slot].key.as_ref().ok_or_else(|| {
        ConfigError::CertError(format!(
            "issuer_slot {:02X} has no configured key",
            signing_slot.into_u8()
        ))
    })?;

    let cert = build_slot_certificate(slot, subject_key, signing_key, issuer_name, cfg)?;
    let cert_bytes = encode_piv_cert_object(&cert)?;
    applet.slots[slot].cert = Some(cert_bytes);
    parsed_certs.insert(slot_id, cert);
    visiting.remove(&slot_id);
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertInfo {
    Uncompressed = 0x00,
    Gzip = 0x01,
}

impl DecodeValue<'_> for CertInfo {
    fn decode_bytes(bytes: &'_ [u8]) -> Result<Self, sftcrd_tlv::DecodeError> {
        let [byte] = bytes else {
            return Err(sftcrd_tlv::DecodeError::InvalidValue);
        };

        match *byte {
            0x00 => Ok(Self::Uncompressed),
            0x01 => Ok(Self::Gzip),
            _ => Err(sftcrd_tlv::DecodeError::InvalidValue),
        }
    }
}

impl EncodeValue for CertInfo {
    fn length(&self) -> usize {
        1
    }

    fn encode_bytes(&self, buf: &mut [u8]) -> Result<(), EncodeError> {
        buf[0] = *self as u8;
        Ok(())
    }
}

tlv_struct! {

    /// A PIV certificate data object is formatted as:
    /// - Tag `0x70`: Certificate bytes (DER or gzipped DER)
    /// - Tag `0x71`: `CertInfo` byte (0x00 for uncompressed)
    /// - Tag `0xFE`: LRC byte (empty)
    #[length(BerLength)]
    struct CertificateData<'a> {
        #[tag(0x70)]
        cert: &'a [u8],
        #[tag(0x71)]
        cert_info: CertInfo,
        #[tag(0xFE)]
        lrc: &'a [u8]
    }
}

/// Parse a hex string into management key bytes and algorithm.
pub(crate) fn parse_mgmt_key(
    hex_str: &str,
    alg_str: Option<&str>,
) -> Result<(MgmtAlg, Vec<u8>), ConfigError> {
    let clean_hex = hex_str.trim().replace([' ', '-', ':'], "");
    let key_bytes = hex::decode(&clean_hex)
        .map_err(|e| ConfigError::InvalidMgmtKey(format!("invalid hex: {e}")))?;

    let alg = if let Some(alg) = alg_str {
        match alg.trim().to_ascii_lowercase().as_str() {
            "3des" | "tdes" | "tripledes" => MgmtAlg::TripleDes,
            "aes128" | "aes-128" => MgmtAlg::Aes128,
            "aes192" | "aes-192" => MgmtAlg::Aes192,
            "aes256" | "aes-256" => MgmtAlg::Aes256,
            other => {
                return Err(ConfigError::InvalidMgmtKey(format!(
                    "unsupported algorithm '{other}', expected 3des, aes128, aes192, or aes256"
                )));
            }
        }
    } else {
        match key_bytes.len() {
            16 => MgmtAlg::Aes128,
            24 => MgmtAlg::TripleDes,
            32 => MgmtAlg::Aes256,
            len => {
                return Err(ConfigError::InvalidMgmtKey(format!(
                    "cannot infer algorithm from key length {len} bytes"
                )));
            }
        }
    };

    if key_bytes.len() != alg.key_len() {
        return Err(ConfigError::InvalidMgmtKey(format!(
            "key length mismatch for {:?}: expected {} bytes, got {}",
            alg,
            alg.key_len(),
            key_bytes.len()
        )));
    }

    Ok((alg, key_bytes))
}

/// Parse a `[piv.data]` entry (3-byte hex object tag and hex-encoded value).
fn parse_data_object(
    tag_str: &str,
    value_hex: &str,
) -> Result<(crate::data::Selector, Vec<u8>), ConfigError> {
    let trimmed = tag_str.trim();
    let tag_no_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean_tag = tag_no_prefix.replace([' ', '-', ':'], "");
    let tag_bytes = hex::decode(&clean_tag)
        .map_err(|e| ConfigError::InvalidDataObject(format!("invalid tag hex '{tag_str}': {e}")))?;

    let selector =
        <crate::data::Selector as DecodeValue<'_>>::decode_bytes(&tag_bytes).map_err(|_| {
            ConfigError::InvalidDataObject(format!("unsupported data object tag '{tag_str}'"))
        })?;
    match selector {
        crate::data::Selector::Slot(_) => {
            return Err(ConfigError::InvalidDataObject(format!(
                "slot certificate tag '{tag_str}' must be configured via [piv.slots.<slot>.cert]"
            )));
        }
        crate::data::Selector::AttestationCert => {
            return Err(ConfigError::InvalidDataObject(format!(
                "attestation certificate tag '{tag_str}' must be configured via [piv.attestation]"
            )));
        }
        _ => {}
    }

    let clean_val = value_hex.trim().replace([' ', '-', ':'], "");
    let value_bytes = hex::decode(&clean_val).map_err(|e| {
        ConfigError::InvalidDataObject(format!("invalid value hex for tag '{tag_str}': {e}"))
    })?;

    Ok((selector, value_bytes))
}

impl PivApplet {
    /// Create a [`PivApplet`] initialized from a [`Figment`] configuration provider.
    ///
    /// The provider can contain either a top-level `[piv]` table (as in `CardConfig`)
    /// or a direct `PivConfig`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if configuration parsing, key decoding, or certificate encoding fails.
    pub fn from_figment(figment: &Figment) -> Result<Self, ConfigError> {
        // Try extracting [piv] first (scoped under piv)
        let piv_config: PivConfig = if figment.find_value("piv").is_ok() {
            figment.extract_inner("piv")?
        } else {
            // Otherwise extract at root as PivConfig
            figment.extract()?
        };

        let root_serial: Option<u32> = figment.extract_inner("serial").ok();
        let serial = root_serial.unwrap_or(crate::DEFAULT_SERIAL);

        Self::from_config(&piv_config, serial)
    }

    /// Convenience method to create a [`PivApplet`] by reading a TOML file.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file cannot be read, decoded, or contains invalid configuration.
    pub fn from_toml_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let figment = Figment::new().merge(Toml::file(path));
        Self::from_figment(&figment)
    }

    /// Convenience method to create a [`PivApplet`] by reading a TOML string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the string cannot be parsed as TOML or contains invalid configuration.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, ConfigError> {
        let figment = Figment::new().merge(Toml::string(toml_str));
        Self::from_figment(&figment)
    }

    /// Construct a [`PivApplet`] from a [`PivConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if PIN/PUK, management key, slot keys, or certificates fail validation.
    pub fn from_config(config: &PivConfig, serial: u32) -> Result<Self, ConfigError> {
        let mut applet = PivApplet::with_serial(serial);

        // Configure PIN
        if let Some(pin_cfg) = &config.pin {
            let pin_val = parse_pin_value(&pin_cfg.value)?;
            let max_tries = pin_cfg.max_tries.unwrap_or(crate::pin::DEFAULT_PIN_TRIES);
            applet.pin = crate::pin::Pin::new(pin_val, max_tries);
        }

        // Configure PUK
        if let Some(puk_cfg) = &config.puk {
            let puk_val = parse_pin_value(&puk_cfg.value)?;
            let max_tries = puk_cfg.max_tries.unwrap_or(crate::pin::DEFAULT_PUK_TRIES);
            applet.puk = crate::pin::Pin::new(puk_val, max_tries);
        }

        // Configure Management Key
        if let Some(mgmt_cfg) = &config.management_key {
            let (alg, key_bytes) = parse_mgmt_key(&mgmt_cfg.key, mgmt_cfg.algorithm.as_deref())?;
            applet.mgmt.set_key(alg, &key_bytes).map_err(|_| {
                ConfigError::InvalidMgmtKey(
                    "failed to initialize management key cipher".to_string(),
                )
            })?;
        }

        // Configure attestation
        if let Some(attest_cfg) = &config.attestation {
            let key = parse_attestation_key(&attest_cfg.key)?;
            let cert = parse_pem_cert(&attest_cfg.cert)?;
            applet.attestation.secret_key = key;
            applet.attestation.cert = Some(cert);
        }

        // Configure Slots
        let mut parsed_certs = BTreeMap::new();
        let mut pending_cert_gens = BTreeMap::new();

        for (slot_id, slot_cfg) in &config.slots {
            let slot = Slot::from_str(slot_id)?;
            let slot_ref = &mut applet.slots[slot];

            if let Some(pin_policy) = &slot_cfg.pin_policy {
                slot_ref.pin_policy = parse_pin_policy(pin_policy)?;
            }
            if let Some(touch_policy) = &slot_cfg.touch_policy {
                slot_ref.touch_policy = parse_touch_policy(touch_policy)?;
            }
            if let Some(key_spec) = &slot_cfg.key {
                let (slot_key, default_origin) = parse_or_generate_slot_key(key_spec)?;
                slot_ref.key = Some(slot_key);
                slot_ref.origin = default_origin;
            }
            if let Some(origin) = &slot_cfg.origin {
                slot_ref.origin = parse_key_origin(origin)?;
            }
            match &slot_cfg.cert {
                Some(SlotCertConfig::Pem(cert_pem)) => {
                    let cert = parse_pem_cert(cert_pem)?;
                    let cert_bytes = encode_piv_cert_object(&cert)?;
                    slot_ref.cert = Some(cert_bytes);
                    parsed_certs.insert(slot.into_u8(), cert);
                }
                Some(SlotCertConfig::Generate(gen_cfg)) => {
                    pending_cert_gens.insert(slot.into_u8(), gen_cfg);
                }
                None => {}
            }
        }

        let mut visiting = BTreeSet::new();
        let slots_to_generate: Vec<Slot> = pending_cert_gens
            .keys()
            .filter_map(|&id| Slot::from_u8(id))
            .collect();
        for slot in slots_to_generate {
            ensure_generated_slot_cert(
                slot,
                &mut visiting,
                &pending_cert_gens,
                &mut parsed_certs,
                &mut applet,
            )?;
        }

        // Configure non-slot data objects
        for (tag_str, value_hex) in &config.data.0 {
            let (selector, value_bytes) = parse_data_object(tag_str, value_hex)?;
            applet
                .store_data_object(selector, &value_bytes)
                .map_err(|sw| {
                    ConfigError::InvalidDataObject(format!(
                        "failed to store data object '{tag_str}': {sw:?}"
                    ))
                })?;
        }

        Ok(applet)
    }
}

#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use super::*;

    const TEST_P256_PKCS8: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYMU8CVjfJeB+70ru
/NHmQO6CQSZFQmisQ79g//CB/4WhRANCAATHXXM5uR7Wo+zCW1bycqXoqy/9wRVQ
v75NJ4SWaIbfBJB1wobcA3M3qcIhRgtE3dxX3MX9yxFBcF7JQ6X/bLfI
-----END PRIVATE KEY-----";

    const TEST_P384_SEC1: &str = "\
-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDCDlYqyUE4s+xlVwfUOU57J/wCW8YREw3RA5CDiKX8BjfgW/LCNKWXE
GWAZ1FBFPcWgBwYFK4EEACKhZANiAASCNFq0Bdkbhp9OXsiZeL40STVXFSZ70gzr
O/hSw0YY7rkQBo8T7r+IqdjWzbhy3N93ya7owpDZpOiF/teztDAPNu/FZv9H/ELg
hIufgaERoMAmoWCzWMxH789ZHedDSBk=
-----END EC PRIVATE KEY-----";

    const TEST_RSA2048_PKCS1: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEA74pEU5KTXCW8d+NWhTks41PwKG4kKMfe1SuErt2OV/JF9+Gq
MDb2UZns4DvSRVNbzH7yhxI8ngqAYx8B0cP8B6UGpwPPcWwpkVoo7jaF32wMmhup
PhxXSXs5YyBf4alCnuoqIHzRmw8VTnAOadWKgkcbx6FKynRIuXdD6B7Y1rKfhYDJ
nOUva5FIWXyRuLsNn1h6yunHkhCltpKHJwLCLfPl5bzv5QISk1XMKGG8aTIJSsUu
Q5ahSWi/wALbqZ7GPzof7iP/yW7saNEveTl6bGZNKWZcK3N5/5DZHhsm7Z9iaPjV
pmPaq30OaNbNzuh1nCoFS5QnR+Dhzc7gBgjS5QIDAQABAoH/Wv7rddP4psivD9wM
wg82PiVk1fcBRXyn6dLeVI9Vw5MFgWT4gdhfOiB/G6+d8Tf5Z3XSK/2BiYfzvbPJ
vSX2V/EY1dlctHmiUNUvN07/DCC/qMtZP38EqaVl54Ik6lSiOjw6RJ0mAwF31pQ6
5Xl5ZIQeyXc8Mix6c/oakdMmDGiShJk9BjX5eYBlYLt2cQJBP9vZSj2QhN/w2KEi
WHv1uqfPUm/uex9FZ83gSVd1IOXbF2IOrvYqNCO8Pnkn1SLwV0uECVrguopH7ang
/VyrLzKEvoCMvIEnxSZf/DNsagtbYfnyhJdAghMhmjbyTYrFIJLZ+71DbKB/Xtnv
RixZAoGBAPwTO4AL1DsZOEkz/fL07QaYTZTgufcUYNN90JWlgFB82rgyaGzIT6KT
sf951THtfu024wA+pqHumju4bkZCWDNVTQ/ZGMsUvPCqUzWDSN75DpuvMSQi+9Aa
WSSK8iW9mBoPjRVFHwFj50AIDLnc29sxyLYRGt/j8lXzec/H+BaJAoGBAPNFEfBm
bG7l0xXW1+IXdVNYWPQAU7wQmjWrvWNsI4gp4nQtFfvCZW9EirVo4CKVFoYPTl/c
FeiLXNNOw5KfwuXktC90zuLhqWcYzCOs6kR1q2VKxToJpAqSJt7+43ybYgtWkbXd
jIdqQy1WAeMzOyLaqxKIjF9PKVKa5QqlwsJ9AoGBAPl+h6vLCXqdEarSvQ2WAmw+
nrs2WpoFH3j01FjpgEEp8snRiq3w7XE6wjjc+3j5WmGrq654VDF+mkV13B/KVsYo
Laf79qA6nG+QBd+3W47l7+GD2x2rSpXFHmoe5GEacMuKjNd6nJ+hpCcqUH497ZXc
ho4+C92CHj+YRv6zLAgRAoGBALDVWWftnA60407xwDXqJW/zPZ4IitWfH+m5sE6Q
Mfftsl4O0/cQ5RkPsuCRnrOkuh2zDJ6j5g0HGO/FRmbT2SGxsMT6XNURgkmd/e5E
6HnhKzjTNDCvB15jxPu+PnC6pndlcz/HDzr0JGbVKUQVXnxEhaxQM/GoInqYe7vU
qJElAoGANlVvAFKxER5CUiOVaOpmhVcswZceb/PWMAQLw1h+brD2TAaiGZ0jRfrh
wAC767xWSAzpXw0+PefV3lM0w6c3BuiZp81Q9pGhYagwqj/jFBtPaICdGKfVOVGw
U+YErUxH46LD3Jz+qlYG5o7XmP78qnA5pFhePHaBykZ7mfw1w/Y=
-----END RSA PRIVATE KEY-----";

    const TEST_CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBfDCCASOgAwIBAgIUMXKZt0dmUfE2X2xvwgS2jme2SlcwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJVGVzdCBQMjU2MB4XDTI2MTExNjIzMjA1NFoXDTI3MTExNjIz
MjA1NFowFDESMBAGA1UEAwwJVGVzdCBQMjU2MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEx11zObke1qPswltW8nKl6Ksv/cEVUL++TSeElmiG3wSQdcKG3ANzN6nC
IUYLRN3cV9zF/csRQXBeyUOl/2y3yKNTMFEwHQYDVR0OBBYEFAKTdKwoRczwK2CM
eWdSjePzTwTgMB8GA1UdIwQYMBaAFAKTdKwoRczwK2CMeWdSjePzTwTgMA8GA1Ud
EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgbr2Vrt04qfVTfniWYaVIZHUT
4sbPin4eBgn48tqnhKECIFmGGFkIJuy8rTq3zdj06vaFQtgf1aNqpWLeWxCxU4hy
-----END CERTIFICATE-----";

    #[test]
    fn parse_slot_names() {
        assert_eq!(Slot::from_str("9a").unwrap(), Slot::Authentication);
        assert_eq!(Slot::from_str("9A").unwrap(), Slot::Authentication);
        assert_eq!(
            Slot::from_str("authentication").unwrap(),
            Slot::Authentication
        );
        assert_eq!(Slot::from_str("9c").unwrap(), Slot::Signature);
        assert_eq!(Slot::from_str("9C").unwrap(), Slot::Signature);
        assert_eq!(Slot::from_str("signature").unwrap(), Slot::Signature);
        assert_eq!(Slot::from_str("9d").unwrap(), Slot::KeyManagement);
        assert_eq!(Slot::from_str("9e").unwrap(), Slot::CardAuthentication);
        assert_eq!(Slot::from_str("82").unwrap(), Slot::retired(1).unwrap());
        assert_eq!(Slot::from_str("95").unwrap(), Slot::retired(20).unwrap());
        assert_eq!(
            Slot::from_str("retired1").unwrap(),
            Slot::retired(1).unwrap()
        );
        assert_eq!(
            Slot::from_str("retired_20").unwrap(),
            Slot::retired(20).unwrap()
        );
        assert_eq!(Slot::from_str("r5").unwrap(), Slot::retired(5).unwrap());
    }

    #[test]
    fn parse_p256_pkcs8_key() {
        let key = parse_pem_key(TEST_P256_PKCS8).expect("valid p256 key");
        assert_eq!(key.alg(), KeyAlg::P256);
    }

    #[test]
    fn parse_p384_sec1_key() {
        let key = parse_pem_key(TEST_P384_SEC1).expect("valid p384 key");
        assert_eq!(key.alg(), KeyAlg::P384);
    }

    #[test]
    fn parse_rsa2048_pkcs1_key() {
        let key = parse_pem_key(TEST_RSA2048_PKCS1).expect("valid rsa key");
        assert_eq!(key.alg(), KeyAlg::Rsa(RsaBits::Rsa2048));
    }

    #[test]
    fn parse_cert_object() {
        let obj = parse_pem_cert_object(TEST_CERT).expect("valid cert");
        assert!(<CertificateData as sftcrd_tlv::Decode>::decode_tlv(&obj).is_ok());
    }

    #[test]
    fn load_piv_applet_from_toml() {
        let toml = format!(
            r#"
serial = 98765432

[piv]
pin = {{ value = "654321", max_tries = 4 }}
puk = {{ value = "87654321", max_tries = 5 }}

[piv.management_key]
key = "01020304050607080102030405060708"
algorithm = "aes128"

[piv.slots.9a]
pin_policy = "once"
touch_policy = "never"
key = """
{TEST_P256_PKCS8}
"""
cert = """
{TEST_CERT}
"""

[piv.slots.9c]
pin_policy = "always"
touch_policy = "never"
key = """
{TEST_RSA2048_PKCS1}
"""
"#
        );

        let applet = PivApplet::from_toml_str(&toml).expect("applet loads from toml");
        assert_eq!(applet.serial, 98_765_432);
        assert_eq!(applet.pin.tries(), 4);
        assert_eq!(applet.pin.max_tries(), 4);
        assert_eq!(applet.puk.tries(), 5);
        assert_eq!(applet.puk.max_tries(), 5);

        // Check slot 9A
        let slot_9a = &applet.slots[Slot::Authentication];
        assert_eq!(slot_9a.origin, KeyOrigin::Imported);
        assert_eq!(slot_9a.pin_policy, PinPolicy::Once);
        assert_eq!(slot_9a.touch_policy, TouchPolicy::Never);
        assert_eq!(slot_9a.key.as_ref().unwrap().alg(), KeyAlg::P256);
        assert!(slot_9a.cert.is_some());

        // Check slot 9C
        let slot_9c = &applet.slots[Slot::Signature];
        assert_eq!(slot_9c.origin, KeyOrigin::Imported);
        assert_eq!(slot_9c.pin_policy, PinPolicy::Always);
        assert_eq!(slot_9c.touch_policy, TouchPolicy::Never);
        assert_eq!(
            slot_9c.key.as_ref().unwrap().alg(),
            KeyAlg::Rsa(RsaBits::Rsa2048)
        );
    }

    #[test]
    fn apdu_operations_on_configured_applet() {
        let toml = format!(
            r#"
[piv]
pin = {{ value = "654321" }}

[piv.slots.9a]
pin_policy = "once"
key = """
{TEST_P256_PKCS8}
"""
cert = """
{TEST_CERT}
"""
"#
        );

        let mut applet = PivApplet::from_toml_str(&toml).expect("applet loads");

        // Verify PIN
        let r = applet.process(&keyroost_piv::verify_pin(b"654321").unwrap());
        assert_eq!(r.status(), iso7816::Status::Success);

        // Read back certificate with GET DATA
        let r = applet.process(&keyroost_piv::get_data(&[0x5F, 0xC1, 0x05]));
        assert_eq!(r.status(), iso7816::Status::Success);
        let inner = keyroost_piv::unwrap_data_object(r.data()).expect("unwrap data object");
        let (cert_der, is_gzip) = keyroost_piv::cert_object_parts(inner).expect("cert parts");
        assert!(!is_gzip);
        assert_eq!(cert_der[0], 0x30); // DER Sequence

        // Sign with slot 9A
        let digest = [0x42u8; 32];
        let r = applet.process(&keyroost_piv::general_auth_sign(
            keyroost_piv::KeyAlg::EccP256.id(),
            0x9A,
            &digest,
        ));
        assert_eq!(r.status(), iso7816::Status::Success);
    }

    #[test]
    fn generate_slot_keys_from_toml() {
        let toml = r#"
[piv.slots.9a]
key = "p256"

[piv.slots.9c]
key = "P384"

[piv.slots.9d]
key = "rsa1024"
"#;

        let applet = PivApplet::from_toml_str(toml).expect("applet loads from toml");

        let slot_9a = &applet.slots[Slot::Authentication];
        assert_eq!(slot_9a.origin, KeyOrigin::Generated);
        assert_eq!(slot_9a.key.as_ref().unwrap().alg(), KeyAlg::P256);

        let slot_9c = &applet.slots[Slot::Signature];
        assert_eq!(slot_9c.origin, KeyOrigin::Generated);
        assert_eq!(slot_9c.key.as_ref().unwrap().alg(), KeyAlg::P384);

        let slot_9d = &applet.slots[Slot::KeyManagement];
        assert_eq!(slot_9d.origin, KeyOrigin::Generated);
        assert_eq!(
            slot_9d.key.as_ref().unwrap().alg(),
            KeyAlg::Rsa(RsaBits::Rsa1024)
        );
    }

    #[test]
    fn generate_and_parse_ed25519_and_x25519_from_toml() {
        let ed_pem = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----";
        let x_pem = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4
-----END PRIVATE KEY-----";

        let toml = format!(
            r#"
[piv.slots.9a]
key = "ed25519"

[piv.slots.9c]
key = """
{ed_pem}
"""

[piv.slots.9d]
key = "x25519"

[piv.slots.9e]
key = """
{x_pem}
"""
"#
        );

        let applet = PivApplet::from_toml_str(&toml).expect("applet loads ed25519/x25519");

        let slot_9a = &applet.slots[Slot::Authentication];
        assert_eq!(slot_9a.origin, KeyOrigin::Generated);
        assert_eq!(slot_9a.key.as_ref().unwrap().alg(), KeyAlg::Ed25519);

        let slot_9c = &applet.slots[Slot::Signature];
        assert_eq!(slot_9c.origin, KeyOrigin::Imported);
        assert_eq!(slot_9c.key.as_ref().unwrap().alg(), KeyAlg::Ed25519);

        let slot_9d = &applet.slots[Slot::KeyManagement];
        assert_eq!(slot_9d.origin, KeyOrigin::Generated);
        assert_eq!(slot_9d.key.as_ref().unwrap().alg(), KeyAlg::X25519);

        let slot_9e = &applet.slots[Slot::CardAuthentication];
        assert_eq!(slot_9e.origin, KeyOrigin::Imported);
        assert_eq!(slot_9e.key.as_ref().unwrap().alg(), KeyAlg::X25519);
    }

    fn decode_slot_x509(applet: &PivApplet, slot: Slot) -> x509_cert::Certificate {
        let raw = applet.slots[slot]
            .cert
            .as_deref()
            .expect("slot has certificate");
        let cert_data = <CertificateData as sftcrd_tlv::Decode>::decode_tlv(raw)
            .expect("valid PIV CertificateData TLV");
        x509_cert::Certificate::from_der(cert_data.cert).expect("valid DER X.509 certificate")
    }

    #[test]
    fn generate_slot_certificates_from_toml() {
        let toml = r#"
[piv.slots.9a]
key = "p256"
[piv.slots.9a.cert]
subject = "CN=Auth 9A,O=sftcrd"
validity_days = 365
serial = 42
key_usage = ["digital_signature", "key_encipherment"]
extended_key_usage = ["client_auth", "smartcard_logon"]
san = ["email:alice@example.com", "dns:workstation.local"]
is_ca = false

[piv.slots.9c]
key = "p384"
[piv.slots.9c.cert]
subject = "CN=Sign 9C"

[piv.slots.9d]
key = "p521"
[piv.slots.9d.cert]
subject = "CN=Decrypt 9D"

[piv.slots.9e]
key = "ed25519"
[piv.slots.9e.cert]

[piv.slots.82]
key = "rsa2048"
[piv.slots.82.cert]
subject = "CN=Retired 82"
"#;

        let applet = PivApplet::from_toml_str(toml).expect("generates slot certificates");

        let cert_9a = decode_slot_x509(&applet, Slot::Authentication);
        assert_eq!(
            cert_9a.tbs_certificate().subject().to_string(),
            "CN=Auth 9A,O=sftcrd"
        );
        assert_eq!(
            cert_9a.tbs_certificate().issuer().to_string(),
            "CN=Auth 9A,O=sftcrd"
        );
        assert_eq!(cert_9a.tbs_certificate().serial_number().as_bytes(), &[42]);
        let exts = cert_9a
            .tbs_certificate()
            .extensions()
            .expect("9A has extensions");
        assert!(
            exts.iter()
                .any(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.19"))
        );
        assert!(
            exts.iter()
                .any(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.15"))
        );
        assert!(
            exts.iter()
                .any(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.37"))
        );
        assert!(
            exts.iter()
                .any(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.17"))
        );

        let cert_9c = decode_slot_x509(&applet, Slot::Signature);
        assert_eq!(
            cert_9c.tbs_certificate().subject().to_string(),
            "CN=Sign 9C"
        );

        let cert_9d = decode_slot_x509(&applet, Slot::KeyManagement);
        assert_eq!(
            cert_9d.tbs_certificate().subject().to_string(),
            "CN=Decrypt 9D"
        );

        let cert_9e = decode_slot_x509(&applet, Slot::CardAuthentication);
        assert_eq!(cert_9e.tbs_certificate().subject().to_string(), "CN=PIV 9E");

        let cert_82 = decode_slot_x509(&applet, Slot::retired(1).unwrap());
        assert_eq!(
            cert_82.tbs_certificate().subject().to_string(),
            "CN=Retired 82"
        );
    }

    #[test]
    fn generate_slot_certificate_with_issuer_slot() {
        let toml = r#"
[piv.slots.9a]
key = "p256"
[piv.slots.9a.cert]
subject = "CN=Leaf 9A"
issuer_slot = "82"

[piv.slots.9d]
key = "x25519"
[piv.slots.9d.cert]
subject = "CN=X25519 9D"
issuer_slot = "82"

[piv.slots.82]
key = "p256"
[piv.slots.82.cert]
subject = "CN=Local PIV CA"
is_ca = true
key_usage = ["key_cert_sign", "crl_sign"]
"#;

        let applet = PivApplet::from_toml_str(toml).expect("generates CA-signed slot certs");
        let ca_cert = decode_slot_x509(&applet, Slot::retired(1).unwrap());
        let leaf_cert = decode_slot_x509(&applet, Slot::Authentication);
        let x25519_cert = decode_slot_x509(&applet, Slot::KeyManagement);

        assert_eq!(
            leaf_cert.tbs_certificate().issuer(),
            ca_cert.tbs_certificate().subject()
        );
        assert_eq!(
            x25519_cert.tbs_certificate().issuer(),
            ca_cert.tbs_certificate().subject()
        );
    }

    #[test]
    fn slot_cert_config_custom_deserialize_and_validation_errors() {
        // Unknown field inside [piv.slots.9a.cert] reports the exact field name.
        let unknown_field = r#"
[piv.slots.9a]
key = "p256"
[piv.slots.9a.cert]
subject = "CN=Test"
bogus_option = true
"#;
        let err = PivApplet::from_toml_str(unknown_field)
            .err()
            .expect("expected error for unknown field");
        let msg = err.to_string();
        assert!(
            msg.contains("bogus_option"),
            "expected field-specific error, got: {msg}"
        );

        // Wrong type for `cert` reports the custom visitor expecting message.
        let wrong_type = r#"
[piv.slots.9a]
key = "p256"
cert = 12345
"#;
        let err = PivApplet::from_toml_str(wrong_type)
            .err()
            .expect("expected error for wrong cert type");
        let msg = err.to_string();
        assert!(
            msg.contains("PEM-encoded certificate string or a certificate generation table"),
            "expected custom visitor message, got: {msg}"
        );

        // X25519 cannot self-sign.
        let x25519_self = r#"
[piv.slots.9d]
key = "x25519"
[piv.slots.9d.cert]
subject = "CN=Self X25519"
"#;
        let err = PivApplet::from_toml_str(x25519_self)
            .err()
            .expect("expected error for self-signed x25519");
        assert!(err.to_string().contains("X25519"));

        // Cyclic issuer_slot is rejected.
        let cyclic = r#"
[piv.slots.9a]
key = "p256"
[piv.slots.9a.cert]
issuer_slot = "9c"

[piv.slots.9c]
key = "p256"
[piv.slots.9c.cert]
issuer_slot = "9a"
"#;
        let err = PivApplet::from_toml_str(cyclic)
            .err()
            .expect("expected error for cyclic issuer_slot");
        assert!(err.to_string().contains("cyclic issuer_slot"));
    }

    #[test]
    fn configure_piv_data_objects_from_toml() {
        let toml = r#"
[piv.data]
"5fa19a" = "dead beef"
"0x5FA100" = "01:02:03:04"
"5fc102" = "aa-bb-cc"
"5fc109" = "112233"
"5fc121" = "e122c120"
"5fff00" = "feedface"
"5fa1ff" = ""
"#;
        let mut applet = PivApplet::from_toml_str(toml).expect("loads [piv.data]");

        // Public objects read back byte-identically without PIN.
        for (tag, expected) in [
            ([0x5F, 0xA1, 0x9A], &[0xDE, 0xAD, 0xBE, 0xEF][..]),
            ([0x5F, 0xA1, 0x00], &[0x01, 0x02, 0x03, 0x04][..]),
            ([0x5F, 0xC1, 0x02], &[0xAA, 0xBB, 0xCC][..]),
            ([0x5F, 0xFF, 0x00], &[0xFE, 0xED, 0xFA, 0xCE][..]),
        ] {
            let r = applet.process(&keyroost_piv::get_data(&tag));
            assert_eq!(r.status(), iso7816::Status::Success, "GET {tag:02X?}");
            let inner = keyroost_piv::unwrap_data_object(r.data()).expect("53 template");
            assert_eq!(inner, expected);
        }

        // Empty value leaves entry absent (6A82).
        let r = applet.process(&keyroost_piv::get_data(&[0x5F, 0xA1, 0xFF]));
        assert_eq!(r.status(), iso7816::Status::NotFound);

        // PIN-protected objects still require PIN verification.
        for tag in [[0x5F, 0xC1, 0x09], [0x5F, 0xC1, 0x21]] {
            let r = applet.process(&keyroost_piv::get_data(&tag));
            assert_eq!(r.status(), iso7816::Status::SecurityStatusNotSatisfied);
        }
        assert_eq!(
            applet
                .process(&keyroost_piv::verify_pin(b"123456").expect("valid PIN"))
                .status(),
            iso7816::Status::Success
        );
        for (tag, expected) in [
            ([0x5F, 0xC1, 0x09], &[0x11, 0x22, 0x33][..]),
            ([0x5F, 0xC1, 0x21], &[0xE1, 0x22, 0xC1, 0x20][..]),
        ] {
            let r = applet.process(&keyroost_piv::get_data(&tag));
            assert_eq!(r.status(), iso7816::Status::Success);
            let inner = keyroost_piv::unwrap_data_object(r.data()).expect("53 template");
            assert_eq!(inner, expected);
        }
    }

    #[test]
    fn piv_data_config_rejects_invalid_entries() {
        for (label, toml, needle) in [
            (
                "unknown tag",
                "[piv.data]\n\"5fc199\" = \"aa\"",
                "unsupported data object tag",
            ),
            (
                "wrong tag length",
                "[piv.data]\n\"5fa1\" = \"aa\"",
                "unsupported data object tag",
            ),
            (
                "slot cert tag",
                "[piv.data]\n\"5fc105\" = \"aa\"",
                "[piv.slots.<slot>.cert]",
            ),
            (
                "attestation cert tag",
                "[piv.data]\n\"5fff01\" = \"aa\"",
                "[piv.attestation]",
            ),
            (
                "invalid value hex",
                "[piv.data]\n\"5fa19a\" = \"zz\"",
                "invalid value hex",
            ),
            (
                "invalid tag hex",
                "[piv.data]\n\"nothex\" = \"aa\"",
                "invalid tag hex",
            ),
        ] {
            let err = PivApplet::from_toml_str(toml)
                .err()
                .unwrap_or_else(|| panic!("expected error for {label}"));
            assert!(
                err.to_string().contains(needle),
                "{label}: expected '{needle}' in '{err}'"
            );
        }
    }
}
