//! Declarative TOML configuration loading for `sftcrd-fido`.
//!
//! Provides [`FidoConfig`] and related structures to initialize a [`FidoApplet`]
//! from TOML files or [`Figment`] providers, including custom PINs, AAGUID,
//! attestation keys/certificates, and pre-provisioned discoverable credentials.

use std::fmt;
use std::path::Path;

use figment::Figment;
use figment::providers::{Format, Toml};
use serde::Deserialize;
use sftcrd_key::{KeyAlg, RsaBits, SlotKey};
use toml_example::TomlExample;
use x509_cert::der::Decode as _;

use crate::attest::Attestation;
use crate::cose::CoseAlg;
use crate::credential::{CredProtect, CredentialStore, RpEntity, UserEntity};
use crate::fido::{
    Aaguid, DEFAULT_FIRMWARE_VERSION, DEFAULT_MAX_DISCOVERABLE_CREDENTIALS, FidoApplet,
    UserPresencePolicy,
};
use crate::pin::{DEFAULT_MAX_PIN_RETRIES, DEFAULT_MIN_PIN_LENGTH, MAX_PIN_BYTES};

const MAX_USER_ID_BYTES: usize = 64;

/// Errors that can occur when reading or applying configuration to a FIDO2 applet.
#[derive(Debug)]
pub enum ConfigError {
    /// A figment configuration error.
    Figment(Box<figment::Error>),
    /// An invalid PIN, minimum PIN length, or retry count.
    InvalidPin(String),
    /// An invalid AAGUID hex string.
    InvalidAaguid(String),
    /// An invalid authenticator policy or capacity setting.
    InvalidPolicy(String),
    /// An invalid pre-provisioned credential specification.
    InvalidCredential(String),
    /// A PEM decoding error.
    PemError(String),
    /// An unsupported or invalid cryptographic key.
    KeyError(String),
    /// An invalid attestation certificate.
    CertError(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Figment(e) => write!(f, "configuration error: {e}"),
            Self::InvalidPin(s) => write!(f, "invalid PIN configuration: {s}"),
            Self::InvalidAaguid(s) => write!(f, "invalid AAGUID: {s}"),
            Self::InvalidPolicy(s) => write!(f, "invalid policy: {s}"),
            Self::InvalidCredential(s) => write!(f, "invalid credential configuration: {s}"),
            Self::PemError(s) => write!(f, "PEM decode error: {s}"),
            Self::KeyError(s) => write!(f, "key error: {s}"),
            Self::CertError(s) => write!(f, "certificate error: {s}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Figment(e) => Some(e),
            _ => None,
        }
    }
}

impl From<figment::Error> for ConfigError {
    fn from(err: figment::Error) -> Self {
        Self::Figment(Box::new(err))
    }
}

/// Configuration for the FIDO2 (CTAP 2.0/2.1) applet (`[fido]`).
#[derive(TomlExample, Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct FidoConfig {
    /// Initial Client PIN (4–63 UTF-8 bytes). When set, `clientPin` is enabled on startup.
    #[toml_example(default = "123456", require)]
    pub pin: Option<String>,
    /// Minimum PIN length in UTF-8 bytes (4–63). Defaults to `4`.
    #[toml_example(default = 4, require)]
    pub min_pin_length: Option<usize>,
    /// Maximum PIN retry count before blocking (1–255). Defaults to `8`.
    #[toml_example(default = 8, require)]
    pub max_pin_retries: Option<u8>,
    /// Require user verification on all operations (`alwaysUv`). Defaults to `false`.
    #[toml_example(default = false, require)]
    pub always_uv: Option<bool>,
    /// Authenticator Attestation GUID as a 16-byte (32 hex char) string.
    #[toml_example(default = "53465443524446328000000000000001", require)]
    pub aaguid: Option<String>,
    /// Firmware version advertised in `authenticatorGetInfo`. Defaults to `0x050700` (`YubiKey` 5.7).
    #[toml_example(default = 0x0005_0700, require)]
    pub firmware_version: Option<u32>,
    /// Maximum number of discoverable (resident) credentials. Defaults to `25`.
    #[toml_example(default = 25, require)]
    pub max_resident_credentials: Option<usize>,
    /// User presence policy: `"accept"` (default), `"deny"`, or `"timeout"`.
    #[toml_example(default = "accept", require)]
    pub user_presence: Option<UserPresencePolicy>,
    /// Optional custom P-256 attestation key and X.509 certificate.
    #[toml_example(nesting, require)]
    pub attestation: Option<AttestationConfig>,
    /// Optional pre-provisioned discoverable (resident) credentials.
    #[toml_example(nesting)]
    pub credentials: Option<Vec<CredentialConfig>>,
}

/// Configuration for the FIDO2 attestation key and X.509 certificate.
///
/// By default a fresh P-256 key and self-signed FIDO2 X.509 certificate are generated on startup.
#[derive(TomlExample, Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AttestationConfig {
    /// PEM-encoded NIST P-256 private key (`PRIVATE KEY` or `EC PRIVATE KEY`).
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

/// Configuration for a pre-provisioned discoverable (resident) FIDO2 credential.
#[derive(TomlExample, Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// Relying Party identifier (e.g. `"example.com"`).
    #[toml_example(default = "example.com", require)]
    pub rp_id: String,
    /// Optional Relying Party display name.
    #[toml_example(default = "Example Corp", require)]
    pub rp_name: Option<String>,
    /// User handle (1–64 bytes). Prefix with `"hex:"` or `"0x"` for raw hex bytes;
    /// otherwise interpreted as UTF-8 bytes.
    #[toml_example(default = "alice", require)]
    pub user_id: String,
    /// Optional user account name (e.g. `"alice@example.com"`).
    #[toml_example(default = "alice@example.com", require)]
    pub user_name: Option<String>,
    /// Optional user display name (e.g. `"Alice"`).
    #[toml_example(default = "Alice", require)]
    pub user_display_name: Option<String>,
    /// Algorithm name to generate on startup (`"p256"`, `"p384"`, `"ed25519"`, `"rsa2048"`)
    /// or a PEM-encoded private key (`PRIVATE KEY`, `EC PRIVATE KEY`, or `RSA PRIVATE KEY`).
    #[toml_example(default = "ed25519", require)]
    pub key: String,
    /// Optional hex-encoded credential ID. Randomly generated (32 bytes) when omitted.
    #[toml_example(default = "0102030405060708090a0b0c0d0e0f10", require)]
    pub credential_id: Option<String>,
    /// Optional CTAP 2.1 `credProtect` level (`1`, `2`, or `3`). Defaults to `1`.
    #[toml_example(default = 1, require)]
    pub cred_protect: Option<u8>,
}

impl FidoApplet {
    /// Create a [`FidoApplet`] initialized from a [`Figment`] configuration provider.
    ///
    /// The provider may contain either a top-level `[fido]` table or a direct [`FidoConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if configuration parsing, PIN/AAGUID validation,
    /// attestation loading, or credential provisioning fails.
    pub fn from_figment(figment: &Figment) -> Result<Self, ConfigError> {
        let fido_config: FidoConfig = if figment.find_value("fido").is_ok() {
            figment.extract_inner("fido")?
        } else {
            figment.extract()?
        };
        Self::from_config(&fido_config)
    }

    /// Convenience method to create a [`FidoApplet`] by reading a TOML file.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file cannot be read, decoded, or contains invalid configuration.
    pub fn from_toml_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let figment = Figment::new().merge(Toml::file(path));
        Self::from_figment(&figment)
    }

    /// Convenience method to create a [`FidoApplet`] by reading a TOML string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the string cannot be parsed as TOML or contains invalid configuration.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, ConfigError> {
        let figment = Figment::new().merge(Toml::string(toml_str));
        Self::from_figment(&figment)
    }

    /// Construct a [`FidoApplet`] from a declarative [`FidoConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any configured PIN, AAGUID, policy, attestation
    /// key/certificate, or pre-provisioned credential is invalid.
    pub fn from_config(config: &FidoConfig) -> Result<Self, ConfigError> {
        let aaguid = match &config.aaguid {
            Some(hex_str) => parse_aaguid(hex_str)?,
            None => Aaguid::DEFAULT,
        };

        let attestation = match &config.attestation {
            Some(att_cfg) => parse_attestation(att_cfg)?,
            None => Attestation::generate(aaguid)
                .map_err(|e| ConfigError::CertError(e.to_string()))?,
        };

        let max_resident = match config.max_resident_credentials {
            Some(0) => {
                return Err(ConfigError::InvalidPolicy(
                    "max_resident_credentials must be at least 1".to_string(),
                ));
            }
            Some(n) => u32::try_from(n).map_err(|_| {
                ConfigError::InvalidPolicy(format!("max_resident_credentials out of range: {n}"))
            })?,
            None => DEFAULT_MAX_DISCOVERABLE_CREDENTIALS,
        };

        let firmware_version = config.firmware_version.unwrap_or(DEFAULT_FIRMWARE_VERSION);
        let up_policy = config.user_presence.unwrap_or_default();
        let always_uv = config.always_uv.unwrap_or(false);

        let mut applet = Self::new()
            .with_aaguid(aaguid)
            .with_firmware_version(firmware_version)
            .with_attestation(attestation)
            .with_up_policy(up_policy);
        applet.set_always_uv(always_uv);
        applet.set_credential_store(CredentialStore::new(max_resident));

        configure_pin(&mut applet, config)?;

        if let Some(creds) = &config.credentials {
            for cred_cfg in creds {
                provision_credential(&mut applet, cred_cfg)?;
            }
        }

        Ok(applet)
    }
}

fn configure_pin(applet: &mut FidoApplet, config: &FidoConfig) -> Result<(), ConfigError> {
    let min_pin_len = match config.min_pin_length {
        Some(n) if n < usize::from(DEFAULT_MIN_PIN_LENGTH) || n > MAX_PIN_BYTES => {
            return Err(ConfigError::InvalidPin(format!(
                "min_pin_length must be between {DEFAULT_MIN_PIN_LENGTH} and {MAX_PIN_BYTES}, got {n}"
            )));
        }
        Some(n) => u8::try_from(n).expect("validated within 4..=63"),
        None => DEFAULT_MIN_PIN_LENGTH,
    };

    let max_retries = match config.max_pin_retries {
        Some(0) => {
            return Err(ConfigError::InvalidPin(
                "max_pin_retries must be at least 1".to_string(),
            ));
        }
        Some(n) => n,
        None => DEFAULT_MAX_PIN_RETRIES,
    };

    let pin_state = applet.pin_state_mut();
    pin_state
        .set_min_pin_length(min_pin_len)
        .map_err(|_| ConfigError::InvalidPin(format!("invalid min_pin_length: {min_pin_len}")))?;
    pin_state.set_max_retries(max_retries);

    if let Some(pin) = &config.pin {
        let len = pin.len();
        if len < usize::from(min_pin_len) || len > MAX_PIN_BYTES {
            return Err(ConfigError::InvalidPin(format!(
                "PIN length must be between {min_pin_len} and {MAX_PIN_BYTES} UTF-8 bytes, got {len}"
            )));
        }
        if pin.as_bytes().contains(&0) {
            return Err(ConfigError::InvalidPin(
                "PIN must not contain NUL bytes".to_string(),
            ));
        }
        pin_state.set_initial_pin(pin);
    }

    Ok(())
}

fn parse_aaguid(hex_str: &str) -> Result<Aaguid, ConfigError> {
    let clean = hex_str.trim().replace([' ', '-', ':'], "");
    let bytes = hex::decode(&clean)
        .map_err(|e| ConfigError::InvalidAaguid(format!("invalid hex: {e}")))?;
    let arr: [u8; 16] = bytes.try_into().map_err(|v: Vec<u8>| {
        ConfigError::InvalidAaguid(format!(
            "expected 16-byte (32 hex char) AAGUID, got {} bytes",
            v.len()
        ))
    })?;
    Ok(Aaguid::new(arr))
}

fn parse_attestation(cfg: &AttestationConfig) -> Result<Attestation, ConfigError> {
    let key = SlotKey::from_pem(cfg.key.trim()).map_err(|err| match err {
        sftcrd_key::KeyError::Pem(msg) => ConfigError::PemError(msg),
        other => ConfigError::KeyError(other.to_string()),
    })?;

    let (label, cert_der) = pem_rfc7468::decode_vec(cfg.cert.trim().as_bytes())
        .map_err(|e| ConfigError::PemError(e.to_string()))?;
    if label != "CERTIFICATE" && label != "X509 CERTIFICATE" {
        return Err(ConfigError::CertError(format!(
            "expected PEM label 'CERTIFICATE', got '{label}'"
        )));
    }

    let cert = x509_cert::Certificate::from_der(&cert_der)
        .map_err(|e| ConfigError::CertError(format!("invalid attestation certificate DER: {e}")))?;

    Attestation::from_parts(key, cert).map_err(|e| match e {
        crate::attest::AttestationError::UnsupportedKeyAlgorithm => {
            ConfigError::KeyError(e.to_string())
        }
        crate::attest::AttestationError::CertificateGeneration(_) => {
            ConfigError::CertError(e.to_string())
        }
    })
}

fn parse_user_id(spec: &str) -> Result<Vec<u8>, ConfigError> {
    let bytes = if let Some(hex_part) = spec
        .strip_prefix("hex:")
        .or_else(|| spec.strip_prefix("0x"))
    {
        let clean = hex_part.trim().replace([' ', '-', ':'], "");
        hex::decode(&clean)
            .map_err(|e| ConfigError::InvalidCredential(format!("invalid user_id hex: {e}")))?
    } else {
        spec.as_bytes().to_vec()
    };

    if bytes.is_empty() || bytes.len() > MAX_USER_ID_BYTES {
        return Err(ConfigError::InvalidCredential(format!(
            "user_id length must be 1..={MAX_USER_ID_BYTES} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn parse_or_generate_credential_key(spec: &str) -> Result<(SlotKey, CoseAlg), ConfigError> {
    let generated = match spec.trim().to_ascii_lowercase().as_str() {
        "p256" | "eccp256" | "nistp256" | "es256" => Some((KeyAlg::P256, CoseAlg::Es256)),
        "p384" | "eccp384" | "nistp384" | "es384" => Some((KeyAlg::P384, CoseAlg::Es384)),
        "ed25519" | "eddsa" => Some((KeyAlg::Ed25519, CoseAlg::EdDsa)),
        "rsa2048" | "rs256" => Some((KeyAlg::Rsa(RsaBits::Rsa2048), CoseAlg::Rs256)),
        _ => None,
    };

    if let Some((key_alg, cose_alg)) = generated {
        let key = SlotKey::generate(key_alg)
            .map_err(|_| ConfigError::KeyError(format!("failed to generate {key_alg:?} key")))?;
        return Ok((key, cose_alg));
    }

    let key = SlotKey::from_pem(spec.trim()).map_err(|err| match err {
        sftcrd_key::KeyError::Pem(msg) => ConfigError::PemError(msg),
        other => ConfigError::KeyError(other.to_string()),
    })?;

    let cose_alg = match key.alg() {
        KeyAlg::P256 => CoseAlg::Es256,
        KeyAlg::P384 => CoseAlg::Es384,
        KeyAlg::Ed25519 => CoseAlg::EdDsa,
        KeyAlg::Rsa(_) => CoseAlg::Rs256,
        unsupported => {
            return Err(ConfigError::KeyError(format!(
                "unsupported FIDO2 credential key algorithm: {unsupported:?}"
            )));
        }
    };

    Ok((key, cose_alg))
}

fn provision_credential(
    applet: &mut FidoApplet,
    cfg: &CredentialConfig,
) -> Result<(), ConfigError> {
    if cfg.rp_id.trim().is_empty() {
        return Err(ConfigError::InvalidCredential(
            "rp_id must not be empty".to_string(),
        ));
    }

    let user_id = parse_user_id(&cfg.user_id)?;
    let (key, cose_alg) = parse_or_generate_credential_key(&cfg.key)?;

    let credential_id = cfg
        .credential_id
        .as_deref()
        .map(|hex_str| {
            let clean = hex_str.trim().replace([' ', '-', ':'], "");
            let bytes = hex::decode(&clean).map_err(|e| {
                ConfigError::InvalidCredential(format!("invalid credential_id hex: {e}"))
            })?;
            if bytes.is_empty() {
                return Err(ConfigError::InvalidCredential(
                    "credential_id must not be empty".to_string(),
                ));
            }
            Ok(bytes)
        })
        .transpose()?;

    let cred_protect = match cfg.cred_protect {
        Some(level) => CredProtect::from_u8(level).map_err(|_| {
            ConfigError::InvalidCredential(format!(
                "cred_protect must be 1, 2, or 3, got {level}"
            ))
        })?,
        None => CredProtect::Optional,
    };

    applet
        .credential_store_mut()
        .new_credential_with_id(
            credential_id,
            RpEntity {
                id: cfg.rp_id.clone(),
                name: cfg.rp_name.clone(),
            },
            UserEntity {
                id: user_id,
                name: cfg.user_name.clone(),
                display_name: cfg.user_display_name.clone(),
            },
            key,
            cose_alg,
            cred_protect,
        )
        .map(|_| ())
        .map_err(|_| {
            ConfigError::InvalidCredential(
                "pre-provisioned credentials exceed max_resident_credentials".to_string(),
            )
        })
}

#[cfg(test)]
mod tests {
    use ciborium::Value;
    use elliptic_curve::Generate as _;
    use hkdf::Hkdf;
    use pem_rfc7468::LineEnding;
    use sftcrd_key::{KeyAlg, PublicKey, SlotKey};
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::cbor;
    use crate::cose::{CoseAlg, CoseKey};
    use crate::credential::RpIdHash;
    use crate::pin::{PinPermissions, hmac_sha256};
    use crate::status::CtapStatus;

    const TEST_ED25519_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----";

    const TEST_P256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgevZzL1gdAow8UVG2
+5129047254029384750293847502938oRANCAASp26k2+059482736451928374
65019283746501928374650192837465019283746501928374650192
-----END PRIVATE KEY-----";

    const TEST_X25519_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4
-----END PRIVATE KEY-----";

    fn map_entries(value: &Value) -> &[(Value, Value)] {
        value.as_map().expect("expected CBOR map")
    }

    fn generate_test_attestation_pem() -> (String, String, x509_cert::Certificate) {
        use elliptic_curve::pkcs8::EncodePrivateKey as _;
        use x509_cert::der::Encode as _;

        let att = Attestation::generate(Aaguid::DEFAULT).unwrap();
        let cert_der = att.cert().to_der().unwrap();
        let cert_pem =
            pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der).unwrap();
        let sk = elliptic_curve::SecretKey::<p256::NistP256>::generate_from_rng(&mut rand::rng());
        let key_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        (key_pem, cert_pem, att.cert().clone())
    }

    fn acquire_pin_token_v2(applet: &mut FidoApplet, pin: &str, permissions: u8) -> Vec<u8> {
        use aes::Aes256;
        use cipher::block_padding::NoPadding;
        use cipher::{BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _};

        let ka_req = cbor::encode_canonical(&Value::Map(vec![
            (Value::from(1), Value::from(2)),
            (Value::from(2), Value::from(2)),
        ]))
        .unwrap();
        let mut frame = vec![0x06];
        frame.extend_from_slice(&ka_req);
        let ka_resp = applet.handle_ctap2(&frame);
        assert_eq!(ka_resp[0], CtapStatus::Ok.as_u8());
        let ka_val = cbor::decode_value(&ka_resp[1..]).unwrap();
        let auth_cose: CoseKey =
            cbor::from_value(cbor::map_get(map_entries(&ka_val), &Value::from(1)).unwrap())
                .unwrap();
        let PublicKey::Point(auth_point) = auth_cose.public_key else {
            panic!("expected EC point");
        };

        let plat_key = SlotKey::generate(KeyAlg::P256).unwrap();
        let plat_cose = Value::serialized(
            &CoseKey::from_slot_key_with_alg(&plat_key, CoseAlg::EcdhEsHkdf256).unwrap(),
        )
        .unwrap();
        let z = plat_key.ecdh(&auth_point).unwrap();
        let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &z);
        let mut aes_key = [0u8; 32];
        hk.expand(b"CTAP2 AES key", &mut aes_key).unwrap();

        let pin_hash = &Sha256::digest(pin.as_bytes())[..16];
        let iv = [0x42u8; 16];
        let ct = cbc::Encryptor::<Aes256>::new((&aes_key).into(), (&iv).into())
            .encrypt_padded_vec::<NoPadding>(pin_hash);
        let mut pin_hash_enc = iv.to_vec();
        pin_hash_enc.extend_from_slice(&ct);

        let tok_req = cbor::encode_canonical(&Value::Map(vec![
            (Value::from(1), Value::from(2)),
            (Value::from(2), Value::from(9)),
            (Value::from(3), plat_cose),
            (Value::from(6), Value::Bytes(pin_hash_enc)),
            (Value::from(9), Value::from(permissions)),
        ]))
        .unwrap();
        let mut tok_frame = vec![0x06];
        tok_frame.extend_from_slice(&tok_req);
        let tok_resp = applet.handle_ctap2(&tok_frame);
        assert_eq!(tok_resp[0], CtapStatus::Ok.as_u8());
        let tok_val = cbor::decode_value(&tok_resp[1..]).unwrap();
        let enc_tok = cbor::map_get(map_entries(&tok_val), &Value::from(2))
            .unwrap()
            .as_bytes()
            .unwrap();
        let (tok_iv, tok_ct) = enc_tok.split_at(16);
        let tok_iv: &[u8; 16] = tok_iv.try_into().unwrap();
        cbc::Decryptor::<Aes256>::new((&aes_key).into(), tok_iv.into())
            .decrypt_padded_vec::<NoPadding>(tok_ct)
            .unwrap()
    }

    #[test]
    fn fido_config_toml_deserialization_and_custom_attestation() {
        assert_ne!(FidoConfig::toml_example(), "");

        let (att_key_pem, att_cert_pem, att_cert) = generate_test_attestation_pem();
        let toml = format!(
            r#"
[fido]
pin = "654321"
min_pin_length = 6
max_pin_retries = 5
always_uv = true
aaguid = "00112233-4455-6677-8899-aabbccddeeff"
firmware_version = 0x050701
max_resident_credentials = 10
user_presence = "deny"

[fido.attestation]
key = """
{att_key_pem}
"""
cert = """
{att_cert_pem}
"""

[[fido.credentials]]
rp_id = "example.com"
rp_name = "Example"
user_id = "hex:01020304"
user_name = "alice@example.com"
user_display_name = "Alice"
key = """
{TEST_ED25519_PEM}
"""
credential_id = "aabbccdd"
cred_protect = 2

[[fido.credentials]]
rp_id = "ssh.example"
user_id = "bob"
key = "p256"
"#
        );

        let mut applet = FidoApplet::from_toml_str(&toml).unwrap();
        assert_eq!(
            applet.aaguid(),
            Aaguid::new([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                0xDD, 0xEE, 0xFF
            ])
        );
        assert_eq!(applet.firmware_version(), 0x0005_0701);
        assert_eq!(applet.up_policy(), UserPresencePolicy::AlwaysDeny);
        assert_eq!(applet.attestation().cert(), &att_cert);

        // Verify GetInfo reflects configured fields
        let info_resp = applet.handle_ctap2(&[0x04]);
        assert_eq!(info_resp[0], CtapStatus::Ok.as_u8());
        let info_val = cbor::decode_value(&info_resp[1..]).unwrap();
        let info = map_entries(&info_val);
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(info, &Value::from(0x0D)).unwrap()).unwrap(),
            6
        );
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(info, &Value::from(0x0E)).unwrap()).unwrap(),
            0x0005_0701
        );
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(info, &Value::from(0x14)).unwrap()).unwrap(),
            8
        );
        let opts = map_entries(cbor::map_get(info, &Value::from(0x04)).unwrap());
        assert!(cbor::map_get(opts, &Value::from("clientPin")).unwrap().as_bool().unwrap());
        assert!(cbor::map_get(opts, &Value::from("alwaysUv")).unwrap().as_bool().unwrap());
        assert!(
            cbor::map_get(opts, &Value::from("credentialMgmtPreview"))
                .unwrap()
                .as_bool()
                .unwrap()
        );
    }

    #[test]
    fn pre_provisioned_toml_credentials_assert_and_enumerate() {
        let toml = format!(
            r#"
[fido]
pin = "123456"

[[fido.credentials]]
rp_id = "corp.example"
rp_name = "Corp"
user_id = "hex:deadbeef"
user_name = "alice@corp.example"
user_display_name = "Alice"
key = """
{TEST_ED25519_PEM}
"""
credential_id = "0102030405060708"
cred_protect = 2

[[fido.credentials]]
rp_id = "corp.example"
user_id = "bob"
key = "p256"
"#
        );

        let mut applet = FidoApplet::from_toml_str(&toml).unwrap();

        // Assert pre-provisioned credentials immediately with GetAssertion
        let ga_token = acquire_pin_token_v2(&mut applet, "123456", PinPermissions::GA.bits());
        let cdh = [0xAAu8; 32];
        let auth_param = hmac_sha256(&ga_token, &cdh).to_vec();
        let ga_req = cbor::encode_canonical(&Value::Map(vec![
            (Value::from(1), Value::from("corp.example")),
            (Value::from(2), Value::Bytes(cdh.to_vec())),
            (Value::from(6), Value::Bytes(auth_param)),
            (Value::from(7), Value::from(2)),
        ]))
        .unwrap();
        let mut ga_frame = vec![0x02];
        ga_frame.extend_from_slice(&ga_req);
        let ga_resp = applet.handle_ctap2(&ga_frame);
        assert_eq!(ga_resp[0], CtapStatus::Ok.as_u8());
        let ga_val = cbor::decode_value(&ga_resp[1..]).unwrap();
        let ga_map = map_entries(&ga_val);
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(ga_map, &Value::from(5)).unwrap()).unwrap(),
            2
        );

        // Enumerate pre-provisioned credentials with CredentialManagement (0x0A)
        let cm_token = acquire_pin_token_v2(&mut applet, "123456", PinPermissions::CM.bits());
        let rp_hash = RpIdHash::from_rp_id("corp.example");
        let sub_params = Value::Map(vec![(
            Value::from(1),
            Value::Bytes(rp_hash.as_bytes().to_vec()),
        )]);
        let mut cm_auth_msg = vec![0x04];
        cm_auth_msg.extend_from_slice(&cbor::encode_canonical(&sub_params).unwrap());
        let cm_req = cbor::encode_canonical(&Value::Map(vec![
            (Value::from(1), Value::from(0x04)),
            (Value::from(2), sub_params),
            (Value::from(3), Value::from(2)),
            (
                Value::from(4),
                Value::Bytes(hmac_sha256(&cm_token, &cm_auth_msg).to_vec()),
            ),
        ]))
        .unwrap();
        let mut cm_frame = vec![0x0A];
        cm_frame.extend_from_slice(&cm_req);
        let cm_resp = applet.handle_ctap2(&cm_frame);
        assert_eq!(cm_resp[0], CtapStatus::Ok.as_u8());
        let cm_val = cbor::decode_value(&cm_resp[1..]).unwrap();
        let cm_map = map_entries(&cm_val);
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(cm_map, &Value::from(9)).unwrap()).unwrap(),
            2
        );

        // Fetch second credential (the PEM Ed25519 one with explicit credential_id)
        let next_req = cbor::encode_canonical(&Value::Map(vec![(
            Value::from(1),
            Value::from(0x05),
        )]))
        .unwrap();
        let mut next_frame = vec![0x0A];
        next_frame.extend_from_slice(&next_req);
        let next_resp = applet.handle_ctap2(&next_frame);
        assert_eq!(next_resp[0], CtapStatus::Ok.as_u8());
        let next_val = cbor::decode_value(&next_resp[1..]).unwrap();
        let next_map = map_entries(&next_val);
        let desc = map_entries(cbor::map_get(next_map, &Value::from(7)).unwrap());
        assert_eq!(
            cbor::map_get(desc, &Value::from("id")).unwrap().as_bytes().unwrap(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
        assert_eq!(
            cbor::from_value::<u8>(cbor::map_get(next_map, &Value::from(10)).unwrap()).unwrap(),
            2
        );
    }

    #[test]
    fn fido_config_rejects_invalid_configs() {
        // Unknown field rejected
        assert!(matches!(
            FidoApplet::from_toml_str("[fido]\nunknown_field = true\n"),
            Err(ConfigError::Figment(_))
        ));

        // Invalid PIN / min_pin_length / max_pin_retries
        assert!(matches!(
            FidoApplet::from_toml_str("[fido]\npin = \"123\"\n"),
            Err(ConfigError::InvalidPin(_))
        ));
        assert!(matches!(
            FidoApplet::from_toml_str("[fido]\nmin_pin_length = 3\n"),
            Err(ConfigError::InvalidPin(_))
        ));
        assert!(matches!(
            FidoApplet::from_toml_str("[fido]\nmax_pin_retries = 0\n"),
            Err(ConfigError::InvalidPin(_))
        ));

        // Invalid AAGUID
        assert!(matches!(
            FidoApplet::from_toml_str("[fido]\naaguid = \"abcd\"\n"),
            Err(ConfigError::InvalidAaguid(_))
        ));

        // Invalid max_resident_credentials
        assert!(matches!(
            FidoApplet::from_toml_str("[fido]\nmax_resident_credentials = 0\n"),
            Err(ConfigError::InvalidPolicy(_))
        ));

        // Non-P256 attestation key rejected
        let (_, att_cert_pem, _) = generate_test_attestation_pem();
        let bad_att = format!(
            "[fido.attestation]\nkey = \"\"\"\n{TEST_ED25519_PEM}\n\"\"\"\ncert = \"\"\"\n{att_cert_pem}\n\"\"\"\n"
        );
        assert!(matches!(
            FidoApplet::from_toml_str(&bad_att),
            Err(ConfigError::KeyError(_))
        ));

        // Invalid credential fields
        assert!(matches!(
            FidoApplet::from_toml_str(
                "[[fido.credentials]]\nrp_id = \"\"\nuser_id = \"u\"\nkey = \"p256\"\n"
            ),
            Err(ConfigError::InvalidCredential(_))
        ));
        assert!(matches!(
            FidoApplet::from_toml_str(
                "[[fido.credentials]]\nrp_id = \"ex.com\"\nuser_id = \"u\"\nkey = \"p256\"\ncred_protect = 9\n"
            ),
            Err(ConfigError::InvalidCredential(_))
        ));
        let bad_key = format!(
            "[[fido.credentials]]\nrp_id = \"ex.com\"\nuser_id = \"u\"\nkey = \"\"\"\n{TEST_X25519_PEM}\n\"\"\"\n"
        );
        assert!(matches!(
            FidoApplet::from_toml_str(&bad_key),
            Err(ConfigError::KeyError(_))
        ));

        // Unused P256 PEM sanity check (bad PEM error path)
        let bad_pem = format!(
            "[[fido.credentials]]\nrp_id = \"ex.com\"\nuser_id = \"u\"\nkey = \"\"\"\n{TEST_P256_PEM}\n\"\"\"\n"
        );
        assert!(matches!(
            FidoApplet::from_toml_str(&bad_pem),
            Err(ConfigError::KeyError(_) | ConfigError::PemError(_))
        ));
    }
}
