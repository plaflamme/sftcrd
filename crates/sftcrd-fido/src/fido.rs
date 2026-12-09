//! Core CTAP2 authenticator state machine and command dispatcher.

use rand::Rng as _;
use serde::Serialize;
use serde_indexed::SerializeIndexed;
use zeroize::Zeroizing;

use crate::attest::Attestation;
use crate::cbor;
use crate::cose::CoseAlg;
use crate::status::{CtapResult, CtapStatus};

const DEFAULT_FIRMWARE_VERSION: u32 = 0x0001_0000;
const DEFAULT_MAX_MSG_SIZE: u32 = 2048;
const DEFAULT_MAX_CREDENTIAL_COUNT_IN_LIST: u32 = 16;
const DEFAULT_MAX_CREDENTIAL_ID_LENGTH: u32 = 256;
const DEFAULT_MIN_PIN_LENGTH: u8 = 4;
const DEFAULT_MAX_DISCOVERABLE_CREDENTIALS: u32 = 64;

/// 16-byte Authenticator Attestation GUID (AAGUID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Aaguid([u8; 16]);

impl Aaguid {
    /// Default `sftcrd` FIDO2 AAGUID.
    pub const DEFAULT: Self = Self([
        0x53, 0x46, 0x54, 0x43, 0x52, 0x44, 0x46, 0x32, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ]);

    /// Construct an [`Aaguid`] from 16 raw bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow the 16 raw AAGUID bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Default for Aaguid {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl From<[u8; 16]> for Aaguid {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct GetInfoOptions {
    rk: bool,
    up: bool,
    plat: bool,
    #[serde(rename = "alwaysUv")]
    always_uv: bool,
    #[serde(rename = "credMgmt")]
    cred_mgmt: bool,
    #[serde(rename = "authnrCfg")]
    authnr_cfg: bool,
    #[serde(rename = "clientPin")]
    client_pin: bool,
}

#[derive(Serialize)]
struct PubKeyCredParamEntry {
    alg: CoseAlg,
    #[serde(rename = "type")]
    cred_type: &'static str,
}

#[derive(SerializeIndexed)]
struct GetInfoResponse<'a> {
    #[serde(index = 0x01)]
    versions: Vec<&'static str>,
    #[serde(index = 0x02)]
    extensions: Vec<&'static str>,
    #[serde(index = 0x03, serialize_with = "serde_bytes::serialize")]
    aaguid: &'a [u8],
    #[serde(index = 0x04)]
    options: GetInfoOptions,
    #[serde(index = 0x05)]
    max_msg_size: u32,
    #[serde(index = 0x06)]
    pin_uv_auth_protocols: Vec<u8>,
    #[serde(index = 0x07)]
    max_credential_count_in_list: u32,
    #[serde(index = 0x08)]
    max_credential_id_length: u32,
    #[serde(index = 0x09)]
    transports: Vec<&'static str>,
    #[serde(index = 0x0A)]
    algorithms: Vec<PubKeyCredParamEntry>,
    #[serde(index = 0x0D)]
    min_pin_length: u8,
    #[serde(index = 0x0E)]
    firmware_version: u32,
    #[serde(index = 0x14)]
    remaining_discoverable_credentials: u32,
}

/// Policy controlling how the authenticator responds to user-presence checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserPresencePolicy {
    /// Automatically approve user-presence checks.
    #[default]
    AlwaysAccept,
    /// Reject user-presence checks with [`CtapStatus::OperationDenied`].
    AlwaysDeny,
    /// Fail user-presence checks with [`CtapStatus::UserActionTimeout`].
    Timeout,
}

impl UserPresencePolicy {
    pub(crate) const fn check(self) -> CtapResult<()> {
        match self {
            Self::AlwaysAccept => Ok(()),
            Self::AlwaysDeny => Err(CtapStatus::OperationDenied),
            Self::Timeout => Err(CtapStatus::UserActionTimeout),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CtapCommand {
    GetInfo = 0x04,
    Reset = 0x07,
    Selection = 0x0B,
}

impl CtapCommand {
    const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x04 => Some(Self::GetInfo),
            0x07 => Some(Self::Reset),
            0x0B => Some(Self::Selection),
            _ => None,
        }
    }
}

/// Mutable factory-resettable authenticator configuration options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct AuthenticatorOptions {
    client_pin: bool,
    always_uv: bool,
}

/// Pure-Rust CTAP2 authenticator state machine.
pub struct FidoApplet {
    aaguid: Aaguid,
    firmware_version: u32,
    attestation: Attestation,
    up_policy: UserPresencePolicy,
    wrapping_secret: Zeroizing<[u8; 32]>,
    options: AuthenticatorOptions,
    min_pin_length: u8,
    discoverable_credential_count: u32,
}

impl Default for FidoApplet {
    fn default() -> Self {
        Self::new()
    }
}

impl FidoApplet {
    /// Create a factory-fresh FIDO2 authenticator with default AAGUID, self-signed
    /// P-256 attestation certificate, [`UserPresencePolicy::AlwaysAccept`], and a
    /// random 32-byte credential wrapping secret.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn new() -> Self {
        let aaguid = Aaguid::DEFAULT;
        let attestation =
            Attestation::generate(aaguid).expect("self-signed P-256 attestation generation");
        Self {
            aaguid,
            firmware_version: DEFAULT_FIRMWARE_VERSION,
            attestation,
            up_policy: UserPresencePolicy::AlwaysAccept,
            wrapping_secret: generate_wrapping_secret(),
            options: AuthenticatorOptions::default(),
            min_pin_length: DEFAULT_MIN_PIN_LENGTH,
            discoverable_credential_count: 0,
        }
    }

    /// Override the authenticator's [`Aaguid`].
    #[must_use]
    pub const fn with_aaguid(mut self, aaguid: Aaguid) -> Self {
        self.aaguid = aaguid;
        self
    }

    /// Override the firmware version advertised in `authenticatorGetInfo`.
    #[must_use]
    pub const fn with_firmware_version(mut self, firmware_version: u32) -> Self {
        self.firmware_version = firmware_version;
        self
    }

    /// Install a custom [`Attestation`] key and certificate.
    #[must_use]
    pub fn with_attestation(mut self, attestation: Attestation) -> Self {
        self.attestation = attestation;
        self
    }

    /// Configure the [`UserPresencePolicy`].
    #[must_use]
    pub const fn with_up_policy(mut self, up_policy: UserPresencePolicy) -> Self {
        self.up_policy = up_policy;
        self
    }

    /// Return the authenticator's [`Aaguid`].
    #[must_use]
    pub const fn aaguid(&self) -> Aaguid {
        self.aaguid
    }

    /// Return the firmware version advertised in `authenticatorGetInfo`.
    #[must_use]
    pub const fn firmware_version(&self) -> u32 {
        self.firmware_version
    }

    /// Return the active [`UserPresencePolicy`].
    #[must_use]
    pub const fn up_policy(&self) -> UserPresencePolicy {
        self.up_policy
    }

    /// Update the active [`UserPresencePolicy`].
    pub const fn set_up_policy(&mut self, up_policy: UserPresencePolicy) {
        self.up_policy = up_policy;
    }

    /// Borrow the authenticator's [`Attestation`] material.
    #[must_use]
    pub const fn attestation(&self) -> &Attestation {
        &self.attestation
    }

    /// Borrow the 32-byte credential wrapping secret.
    #[must_use]
    #[allow(dead_code)] // Used by upcoming MakeCredential / GetAssertion modules.
    pub(crate) fn wrapping_secret(&self) -> &[u8; 32] {
        &self.wrapping_secret
    }

    /// Dispatch a single CTAP2 request (`[cmd_byte, cbor_params...]`) and return the
    /// encoded response (`[status_byte, cbor_payload...]`).
    pub fn handle_ctap2(&mut self, request: &[u8]) -> Vec<u8> {
        let Some((&cmd_byte, params)) = request.split_first() else {
            return vec![CtapStatus::InvalidLength.as_u8()];
        };

        let result = match CtapCommand::from_u8(cmd_byte) {
            Some(CtapCommand::GetInfo) => self.handle_get_info(params).map(Some),
            Some(CtapCommand::Selection) => self.handle_selection(params).map(|()| None),
            Some(CtapCommand::Reset) => self.handle_reset(params).map(|()| None),
            None => Err(CtapStatus::InvalidCommand),
        };

        match result {
            Ok(Some(payload)) => {
                let mut out = Vec::with_capacity(1 + payload.len());
                out.push(CtapStatus::Ok.as_u8());
                out.extend_from_slice(&payload);
                out
            }
            Ok(None) => vec![CtapStatus::Ok.as_u8()],
            Err(status) => vec![status.as_u8()],
        }
    }

    fn handle_get_info(&self, params: &[u8]) -> CtapResult<Vec<u8>> {
        if !params.is_empty() {
            return Err(CtapStatus::InvalidLength);
        }

        tracing::debug!("ctap2 authenticatorGetInfo");

        let remaining =
            DEFAULT_MAX_DISCOVERABLE_CREDENTIALS.saturating_sub(self.discoverable_credential_count);

        let response = GetInfoResponse {
            versions: vec!["FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"],
            extensions: vec!["credProtect", "hmac-secret", "minPinLength"],
            aaguid: self.aaguid.as_bytes(),
            options: GetInfoOptions {
                rk: true,
                up: true,
                plat: false,
                always_uv: self.options.always_uv,
                cred_mgmt: true,
                authnr_cfg: true,
                client_pin: self.options.client_pin,
            },
            max_msg_size: DEFAULT_MAX_MSG_SIZE,
            pin_uv_auth_protocols: vec![2, 1],
            max_credential_count_in_list: DEFAULT_MAX_CREDENTIAL_COUNT_IN_LIST,
            max_credential_id_length: DEFAULT_MAX_CREDENTIAL_ID_LENGTH,
            transports: vec!["usb", "nfc"],
            algorithms: CoseAlg::SUPPORTED_CREDENTIAL_ALGS
                .into_iter()
                .map(|alg| PubKeyCredParamEntry {
                    alg,
                    cred_type: "public-key",
                })
                .collect(),
            min_pin_length: self.min_pin_length,
            firmware_version: self.firmware_version,
            remaining_discoverable_credentials: remaining,
        };

        cbor::encode(&response)
    }

    fn handle_selection(&self, params: &[u8]) -> CtapResult<()> {
        if !params.is_empty() {
            return Err(CtapStatus::InvalidLength);
        }
        tracing::debug!("ctap2 authenticatorSelection");
        self.up_policy.check()
    }

    fn handle_reset(&mut self, params: &[u8]) -> CtapResult<()> {
        if !params.is_empty() {
            return Err(CtapStatus::InvalidLength);
        }
        tracing::debug!("ctap2 authenticatorReset");
        self.up_policy.check()?;

        self.discoverable_credential_count = 0;
        self.options = AuthenticatorOptions::default();
        self.min_pin_length = DEFAULT_MIN_PIN_LENGTH;
        self.wrapping_secret = generate_wrapping_secret();
        Ok(())
    }
}

fn generate_wrapping_secret() -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(secret.as_mut());
    secret
}

#[cfg(test)]
mod tests {
    use ciborium::Value;

    use super::*;

    #[test]
    fn get_info_returns_expected_canonical_fields() {
        let mut applet = FidoApplet::new();
        let response = applet.handle_ctap2(&[0x04]);
        assert_eq!(response[0], CtapStatus::Ok.as_u8());

        let Value::Map(entries) = cbor::decode_value(&response[1..]).unwrap() else {
            panic!("GetInfo response must be a CBOR map");
        };

        // Versions (0x01)
        let versions: Vec<&str> = cbor::map_get(&entries, &Value::from(0x01))
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_text().unwrap())
            .collect();
        assert_eq!(versions, vec!["FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"]);

        // Extensions (0x02)
        let extensions: Vec<&str> = cbor::map_get(&entries, &Value::from(0x02))
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_text().unwrap())
            .collect();
        assert_eq!(extensions, vec!["credProtect", "hmac-secret", "minPinLength"]);

        // AAGUID (0x03)
        assert_eq!(
            cbor::map_get(&entries, &Value::from(0x03))
                .unwrap()
                .as_bytes()
                .unwrap(),
            Aaguid::DEFAULT.as_bytes()
        );

        // Options (0x04)
        let options = cbor::map_get(&entries, &Value::from(0x04))
            .unwrap()
            .as_map()
            .unwrap();
        let opt_val = |name: &str| {
            cbor::map_get(options, &Value::from(name))
                .unwrap()
                .as_bool()
                .unwrap()
        };
        assert!(opt_val("rk"));
        assert!(opt_val("up"));
        assert!(!opt_val("clientPin"));
        assert!(opt_val("credMgmt"));
        assert!(opt_val("authnrCfg"));
        assert!(!opt_val("alwaysUv"));

        // pinUvAuthProtocols (0x06)
        let protocols: Vec<i32> = cbor::map_get(&entries, &Value::from(0x06))
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| cbor::from_value::<i32>(v).unwrap())
            .collect();
        assert_eq!(protocols, vec![2, 1]);

        // Algorithms (0x0A)
        let algs: Vec<i32> = cbor::map_get(&entries, &Value::from(0x0A))
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let m = entry.as_map().unwrap();
                cbor::from_value::<i32>(cbor::map_get(m, &Value::from("alg")).unwrap()).unwrap()
            })
            .collect();
        assert_eq!(algs, vec![-7, -8, -35, -257]);

        // minPinLength (0x0D), firmwareVersion (0x0E), remainingDiscoverableCredentials (0x14)
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(&entries, &Value::from(0x0D)).unwrap()).unwrap(),
            i32::from(DEFAULT_MIN_PIN_LENGTH)
        );
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(&entries, &Value::from(0x0E)).unwrap()).unwrap(),
            i32::try_from(DEFAULT_FIRMWARE_VERSION).unwrap()
        );
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(&entries, &Value::from(0x14)).unwrap()).unwrap(),
            i32::try_from(DEFAULT_MAX_DISCOVERABLE_CREDENTIALS).unwrap()
        );
    }

    #[test]
    fn selection_respects_user_presence_policy() {
        let mut applet = FidoApplet::new();
        assert_eq!(applet.handle_ctap2(&[0x0B]), vec![CtapStatus::Ok.as_u8()]);

        applet.set_up_policy(UserPresencePolicy::AlwaysDeny);
        assert_eq!(
            applet.handle_ctap2(&[0x0B]),
            vec![CtapStatus::OperationDenied.as_u8()]
        );

        applet.set_up_policy(UserPresencePolicy::Timeout);
        assert_eq!(
            applet.handle_ctap2(&[0x0B]),
            vec![CtapStatus::UserActionTimeout.as_u8()]
        );
    }

    #[test]
    fn reset_checks_up_and_restores_factory_state() {
        let mut applet = FidoApplet::new();
        let original_secret = *applet.wrapping_secret();
        applet.options.client_pin = true;
        applet.options.always_uv = true;
        applet.min_pin_length = 8;
        applet.discoverable_credential_count = 3;

        // Denied when UP fails
        applet.set_up_policy(UserPresencePolicy::AlwaysDeny);
        assert_eq!(
            applet.handle_ctap2(&[0x07]),
            vec![CtapStatus::OperationDenied.as_u8()]
        );
        assert!(applet.options.client_pin);

        // Succeeds when UP accepted and clears state + rotates secret
        applet.set_up_policy(UserPresencePolicy::AlwaysAccept);
        assert_eq!(applet.handle_ctap2(&[0x07]), vec![CtapStatus::Ok.as_u8()]);
        assert!(!applet.options.client_pin);
        assert!(!applet.options.always_uv);
        assert_eq!(applet.min_pin_length, DEFAULT_MIN_PIN_LENGTH);
        assert_eq!(applet.discoverable_credential_count, 0);
        assert_ne!(*applet.wrapping_secret(), original_secret);
    }

    #[test]
    fn unknown_and_empty_commands_return_errors() {
        let mut applet = FidoApplet::new();
        assert_eq!(
            applet.handle_ctap2(&[]),
            vec![CtapStatus::InvalidLength.as_u8()]
        );
        assert_eq!(
            applet.handle_ctap2(&[0xFE]),
            vec![CtapStatus::InvalidCommand.as_u8()]
        );
    }
}
