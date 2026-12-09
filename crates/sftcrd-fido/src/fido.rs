//! Core CTAP2 authenticator state machine and command dispatcher.

use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_indexed::SerializeIndexed;
use zeroize::Zeroizing;

use crate::apdu::ApduState;
use crate::attest::Attestation;
use crate::auth_config;
use crate::cbor;
use crate::cose::CoseAlg;
use crate::cred_mgmt::{self, CredMgmtEnumeration};
use crate::credential::CredentialStore;
use crate::get_assertion::{self, PendingAssertions};
use crate::make_credential;
use crate::pin::{PinProtocol, PinState};
use crate::status::{CtapResult, CtapStatus};

/// Default firmware version advertised in `authenticatorGetInfo` (`YubiKey` 5.7).
pub(crate) const DEFAULT_FIRMWARE_VERSION: u32 = 0x0005_0700;
pub(crate) const DEFAULT_MAX_MSG_SIZE: u32 = 2048;
const DEFAULT_MAX_CREDENTIAL_COUNT_IN_LIST: u32 = 16;
const DEFAULT_MAX_CREDENTIAL_ID_LENGTH: u32 = 512;
pub(crate) const DEFAULT_MAX_DISCOVERABLE_CREDENTIALS: u32 = 25;

const VENDOR_CMD_FIRST: u8 = 0x40;
const VENDOR_CMD_LAST: u8 = 0xBF;

/// 16-byte Authenticator Attestation GUID (AAGUID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Aaguid([u8; 16]);

impl Aaguid {
    /// Default `sftcrd` FIDO2 AAGUID.
    pub(crate) const DEFAULT: Self = Self([
        0x53, 0x46, 0x54, 0x43, 0x52, 0x44, 0x46, 0x32, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ]);

    /// Construct an [`Aaguid`] from 16 raw bytes.
    #[must_use]
    pub(crate) const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow the 16 raw AAGUID bytes.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; 16] {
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
    #[serde(rename = "credentialMgmtPreview")]
    credential_mgmt_preview: bool,
    #[serde(rename = "authnrCfg")]
    authnr_cfg: bool,
    #[serde(rename = "clientPin")]
    client_pin: bool,
    #[serde(rename = "pinUvAuthToken")]
    pin_uv_auth_token: bool,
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
    pin_uv_auth_protocols: Vec<PinProtocol>,
    #[serde(index = 0x07)]
    max_credential_count_in_list: u32,
    #[serde(index = 0x08)]
    max_credential_id_length: u32,
    #[serde(index = 0x09)]
    transports: Vec<&'static str>,
    #[serde(index = 0x0A)]
    algorithms: Vec<PubKeyCredParamEntry>,
    #[serde(index = 0x0C)]
    force_pin_change: bool,
    #[serde(index = 0x0D)]
    min_pin_length: u8,
    #[serde(index = 0x0E)]
    firmware_version: u32,
    #[serde(index = 0x14)]
    remaining_discoverable_credentials: u32,
}

/// Policy controlling how the authenticator responds to user-presence checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum UserPresencePolicy {
    /// Automatically approve user-presence checks.
    #[default]
    #[serde(rename = "accept", alias = "always_accept")]
    AlwaysAccept,
    /// Reject user-presence checks with `CTAP2_ERR_OPERATION_DENIED` (`0x27`).
    #[serde(rename = "deny", alias = "always_deny")]
    AlwaysDeny,
    /// Fail user-presence checks with `CTAP2_ERR_USER_ACTION_TIMEOUT` (`0x2F`).
    #[serde(rename = "timeout")]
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

/// Hook for handling CTAP2 vendor-specific commands (`0x40..=0xBF`).
///
/// Command `0x41` (CTAP 2.1\_PRE `credentialMgmtPreview`) is handled natively
/// by [`FidoApplet`] before consulting a registered [`VendorHandler`].
pub(crate) trait VendorHandler: Send {
    /// Handle a vendor command byte in `0x40..=0xBF` with its raw parameter bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`CtapStatus`] error code to send back as the single-byte CTAP2 response.
    fn handle_vendor_command(
        &mut self,
        cmd: u8,
        params: &[u8],
    ) -> Result<Option<Vec<u8>>, CtapStatus>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CtapCommand {
    MakeCredential = 0x01,
    GetAssertion = 0x02,
    GetInfo = 0x04,
    ClientPin = 0x06,
    Reset = 0x07,
    GetNextAssertion = 0x08,
    CredentialManagement = 0x0A,
    Selection = 0x0B,
    AuthenticatorConfig = 0x0D,
    CredentialManagementPreview = 0x41,
}

impl CtapCommand {
    const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::MakeCredential),
            0x02 => Some(Self::GetAssertion),
            0x04 => Some(Self::GetInfo),
            0x06 => Some(Self::ClientPin),
            0x07 => Some(Self::Reset),
            0x08 => Some(Self::GetNextAssertion),
            0x0A => Some(Self::CredentialManagement),
            0x0B => Some(Self::Selection),
            0x0D => Some(Self::AuthenticatorConfig),
            0x41 => Some(Self::CredentialManagementPreview),
            _ => None,
        }
    }

    const fn is_cred_mgmt(self) -> bool {
        matches!(
            self,
            Self::CredentialManagement | Self::CredentialManagementPreview
        )
    }
}

/// Pure-Rust CTAP2 authenticator state machine.
pub struct FidoApplet {
    aaguid: Aaguid,
    firmware_version: u32,
    attestation: Attestation,
    up_policy: UserPresencePolicy,
    wrapping_secret: Zeroizing<[u8; 32]>,
    pin: PinState,
    always_uv: bool,
    credentials: CredentialStore,
    pending_assertions: Option<PendingAssertions>,
    cred_mgmt_state: Option<CredMgmtEnumeration>,
    vendor_handler: Option<Box<dyn VendorHandler>>,
    apdu: ApduState,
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
            pin: PinState::new(),
            always_uv: false,
            credentials: CredentialStore::new(DEFAULT_MAX_DISCOVERABLE_CREDENTIALS),
            pending_assertions: None,
            cred_mgmt_state: None,
            vendor_handler: None,
            apdu: ApduState::default(),
        }
    }

    /// Override the authenticator's [`Aaguid`].
    #[must_use]
    pub(crate) const fn with_aaguid(mut self, aaguid: Aaguid) -> Self {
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
    pub(crate) fn with_attestation(mut self, attestation: Attestation) -> Self {
        self.attestation = attestation;
        self
    }

    /// Configure the [`UserPresencePolicy`].
    #[must_use]
    pub const fn with_up_policy(mut self, up_policy: UserPresencePolicy) -> Self {
        self.up_policy = up_policy;
        self
    }

    /// Register a [`VendorHandler`] for CTAP2 vendor commands (`0x40..=0xBF`, excluding `0x41`).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_vendor_handler(mut self, handler: impl VendorHandler + 'static) -> Self {
        self.vendor_handler = Some(Box::new(handler));
        self
    }

    pub(crate) const fn set_always_uv(&mut self, always_uv: bool) {
        self.always_uv = always_uv;
    }

    pub(crate) fn set_credential_store(&mut self, store: CredentialStore) {
        self.credentials = store;
    }

    pub(crate) const fn credential_store_mut(&mut self) -> &mut CredentialStore {
        &mut self.credentials
    }

    pub(crate) const fn pin_state_mut(&mut self) -> &mut PinState {
        &mut self.pin
    }

    pub(crate) const fn apdu_state(&self) -> &ApduState {
        &self.apdu
    }

    pub(crate) const fn apdu_state_mut(&mut self) -> &mut ApduState {
        &mut self.apdu
    }

    /// Return the authenticator's [`Aaguid`].
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn aaguid(&self) -> Aaguid {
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

    /// Clear transient power-cycle state (PIN soft-lockout, active PIN token,
    /// ephemeral key-agreement key, APDU chaining buffer, and pending queues)
    /// without disturbing persistent credentials or PIN configuration.
    pub fn power_cycle(&mut self) {
        self.pin.power_cycle();
        self.apdu.reset();
        self.pending_assertions = None;
        self.cred_mgmt_state = None;
    }

    /// Borrow the authenticator's [`Attestation`] material.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn attestation(&self) -> &Attestation {
        &self.attestation
    }

    /// Borrow the 32-byte credential wrapping secret.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn wrapping_secret(&self) -> &[u8; 32] {
        &self.wrapping_secret
    }

    /// Dispatch a single CTAP2 request (`[cmd_byte, cbor_params...]`) and return the
    /// encoded response (`[status_byte, cbor_payload...]`).
    pub fn handle_ctap2(&mut self, request: &[u8]) -> Vec<u8> {
        let Some((&cmd_byte, params)) = request.split_first() else {
            return vec![CtapStatus::InvalidLength.as_u8()];
        };

        let cmd = CtapCommand::from_u8(cmd_byte);
        if cmd != Some(CtapCommand::GetNextAssertion) {
            self.pending_assertions = None;
        }
        if !cmd.is_some_and(CtapCommand::is_cred_mgmt) {
            self.cred_mgmt_state = None;
        }

        let result = match cmd {
            Some(CtapCommand::MakeCredential) => make_credential::handle_make_credential(
                params,
                self.aaguid,
                &self.attestation,
                self.up_policy,
                &self.wrapping_secret,
                &self.pin,
                self.always_uv,
                &mut self.credentials,
            )
            .map(Some),
            Some(CtapCommand::GetAssertion) => get_assertion::handle_get_assertion(
                params,
                self.up_policy,
                &self.wrapping_secret,
                &self.pin,
                self.always_uv,
                &mut self.credentials,
                &mut self.pending_assertions,
            )
            .map(Some),
            Some(CtapCommand::GetInfo) => self.handle_get_info(params).map(Some),
            Some(CtapCommand::ClientPin) => self.pin.handle_client_pin(params),
            Some(CtapCommand::Selection) => self.handle_selection(params).map(|()| None),
            Some(CtapCommand::Reset) => self.handle_reset(params).map(|()| None),
            Some(CtapCommand::GetNextAssertion) => {
                get_assertion::handle_get_next_assertion(params, &mut self.pending_assertions)
                    .map(Some)
            }
            Some(CtapCommand::CredentialManagement | CtapCommand::CredentialManagementPreview) => {
                cred_mgmt::handle_credential_management(
                    params,
                    &self.pin,
                    &mut self.credentials,
                    &mut self.cred_mgmt_state,
                )
            }
            Some(CtapCommand::AuthenticatorConfig) => {
                auth_config::handle_authenticator_config(params, &mut self.pin, &mut self.always_uv)
                    .map(|()| None)
            }
            None if (VENDOR_CMD_FIRST..=VENDOR_CMD_LAST).contains(&cmd_byte) => {
                match &mut self.vendor_handler {
                    Some(handler) => handler.handle_vendor_command(cmd_byte, params),
                    None => Err(CtapStatus::InvalidCommand),
                }
            }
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

        let response = GetInfoResponse {
            versions: vec!["FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"],
            extensions: vec!["credProtect", "hmac-secret", "minPinLength"],
            aaguid: self.aaguid.as_bytes(),
            options: GetInfoOptions {
                rk: true,
                up: true,
                plat: false,
                always_uv: self.always_uv,
                cred_mgmt: true,
                credential_mgmt_preview: true,
                authnr_cfg: true,
                client_pin: self.pin.is_pin_set(),
                pin_uv_auth_token: true,
            },
            max_msg_size: DEFAULT_MAX_MSG_SIZE,
            pin_uv_auth_protocols: vec![PinProtocol::V2, PinProtocol::V1],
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
            force_pin_change: self.pin.force_pin_change(),
            min_pin_length: self.pin.min_pin_length(),
            firmware_version: self.firmware_version,
            remaining_discoverable_credentials: self.credentials.remaining_discoverable(),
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

        self.credentials.clear();
        self.pending_assertions = None;
        self.cred_mgmt_state = None;
        self.apdu.reset();
        self.pin.reset();
        self.always_uv = false;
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
        assert!(opt_val("pinUvAuthToken"));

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

        // forcePINChange (0x0C), minPinLength (0x0D), firmwareVersion (0x0E),
        // remainingDiscoverableCredentials (0x14)
        assert!(!cbor::from_value::<bool>(cbor::map_get(&entries, &Value::from(0x0C)).unwrap()).unwrap());
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(&entries, &Value::from(0x0D)).unwrap()).unwrap(),
            i32::from(crate::pin::DEFAULT_MIN_PIN_LENGTH)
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
        applet.always_uv = true;
        applet.pin.set_min_pin_length(8).unwrap();

        // Denied when UP fails
        applet.set_up_policy(UserPresencePolicy::AlwaysDeny);
        assert_eq!(
            applet.handle_ctap2(&[0x07]),
            vec![CtapStatus::OperationDenied.as_u8()]
        );
        assert!(applet.always_uv);

        // Succeeds when UP accepted and clears state + rotates secret
        applet.set_up_policy(UserPresencePolicy::AlwaysAccept);
        assert_eq!(applet.handle_ctap2(&[0x07]), vec![CtapStatus::Ok.as_u8()]);
        assert!(!applet.pin.is_pin_set());
        assert!(!applet.always_uv);
        assert_eq!(
            applet.pin.min_pin_length(),
            crate::pin::DEFAULT_MIN_PIN_LENGTH
        );
        assert!(!applet.pin.force_pin_change());
        assert_eq!(
            applet.credentials.remaining_discoverable(),
            DEFAULT_MAX_DISCOVERABLE_CREDENTIALS
        );
        assert_ne!(*applet.wrapping_secret(), original_secret);
    }

    fn send_ctap(applet: &mut FidoApplet, cmd: u8, map: Vec<(Value, Value)>) -> Vec<u8> {
        let mut frame = vec![cmd];
        frame.extend_from_slice(&cbor::encode_canonical(&Value::Map(map)).unwrap());
        applet.handle_ctap2(&frame)
    }

    fn get_info_summary(applet: &mut FidoApplet) -> (bool, bool, u8, bool) {
        let resp = applet.handle_ctap2(&[0x04]);
        assert_eq!(resp[0], CtapStatus::Ok.as_u8());
        let Value::Map(entries) = cbor::decode_value(&resp[1..]).unwrap() else {
            panic!("expected CBOR map");
        };
        let options = cbor::map_get(&entries, &Value::from(0x04))
            .unwrap()
            .as_map()
            .unwrap();
        let opt = |name: &str| {
            cbor::map_get(options, &Value::from(name))
                .unwrap()
                .as_bool()
                .unwrap()
        };
        let min_pin: u8 =
            cbor::from_value(cbor::map_get(&entries, &Value::from(0x0D)).unwrap()).unwrap();
        let force_change: bool =
            cbor::from_value(cbor::map_get(&entries, &Value::from(0x0C)).unwrap()).unwrap();
        (opt("clientPin"), opt("alwaysUv"), min_pin, force_change)
    }

    fn key_agreement_v2(applet: &mut FidoApplet) -> (Value, [u8; 32], [u8; 32]) {
        use crate::cose::CoseKey;
        use hkdf::Hkdf;
        use sftcrd_key::{KeyAlg, PublicKey, SlotKey};
        use sha2::Sha256;

        let resp = send_ctap(
            applet,
            0x06,
            vec![
                (Value::from(1), Value::from(2)),
                (Value::from(2), Value::from(2)),
            ],
        );
        assert_eq!(resp[0], CtapStatus::Ok.as_u8());
        let Value::Map(entries) = cbor::decode_value(&resp[1..]).unwrap() else {
            panic!("expected CBOR map");
        };
        let auth_key: CoseKey =
            cbor::from_value(cbor::map_get(&entries, &Value::from(1)).unwrap()).unwrap();
        let PublicKey::Point(auth_pt) = &auth_key.public_key else {
            panic!("expected P-256 point");
        };
        let plat = SlotKey::generate(KeyAlg::P256).unwrap();
        let z = plat.ecdh(auth_pt).unwrap();
        let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &z);
        let mut hmac_key = [0u8; 32];
        let mut aes_key = [0u8; 32];
        hk.expand(b"CTAP2 HMAC key", &mut hmac_key).unwrap();
        hk.expand(b"CTAP2 AES key", &mut aes_key).unwrap();
        let plat_cose = Value::serialized(
            &CoseKey::from_slot_key_with_alg(&plat, CoseAlg::EcdhEsHkdf256).unwrap(),
        )
        .unwrap();
        (plat_cose, hmac_key, aes_key)
    }

    fn v2_encrypt(aes_key: &[u8; 32], pt: &[u8]) -> Vec<u8> {
        use aes::Aes256;
        use cipher::block_padding::NoPadding;
        use cipher::{BlockModeEncrypt as _, KeyIvInit as _};

        let iv = [0x42u8; 16];
        let ct = cbc::Encryptor::<Aes256>::new(aes_key.into(), (&iv).into())
            .encrypt_padded_vec::<NoPadding>(pt);
        [iv.as_slice(), ct.as_slice()].concat()
    }

    fn v2_mac(key: &[u8], msg: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        use sha2::Sha256;

        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }

    fn send_config(
        applet: &mut FidoApplet,
        subcmd: u8,
        sub_params: Option<Value>,
        token: &[u8],
    ) -> Vec<u8> {
        let mut auth_msg = vec![0xFF; 32];
        auth_msg.extend_from_slice(&[0x0D, subcmd]);
        let mut req = vec![(Value::from(1), Value::from(subcmd))];
        if let Some(params) = sub_params {
            auth_msg.extend_from_slice(&cbor::encode_canonical(&params).unwrap());
            req.push((Value::from(2), params));
        }
        let param = PinProtocol::V2.authenticate_token(token, &auth_msg);
        req.push((Value::from(3), Value::from(2)));
        req.push((Value::from(4), Value::Bytes(param)));
        send_ctap(applet, 0x0D, req)
    }

    fn set_pin_v2(applet: &mut FidoApplet, pin: &str) {
        let (plat_cose, hmac_key, aes_key) = key_agreement_v2(applet);
        let mut padded = [0u8; 64];
        padded[..pin.len()].copy_from_slice(pin.as_bytes());
        let new_pin_enc = v2_encrypt(&aes_key, &padded);
        let auth_param = v2_mac(&hmac_key, &new_pin_enc);
        assert_eq!(
            send_ctap(
                applet,
                0x06,
                vec![
                    (Value::from(1), Value::from(2)),
                    (Value::from(2), Value::from(3)),
                    (Value::from(3), plat_cose),
                    (Value::from(4), Value::Bytes(auth_param)),
                    (Value::from(5), Value::Bytes(new_pin_enc)),
                ],
            ),
            vec![CtapStatus::Ok.as_u8()]
        );
    }

    fn acquire_token_v2(applet: &mut FidoApplet, pin: &str, perms: u8) -> Vec<u8> {
        use aes::Aes256;
        use cipher::block_padding::NoPadding;
        use cipher::{BlockModeDecrypt as _, KeyIvInit as _};
        use sha2::{Digest as _, Sha256};

        let (plat_cose, _, aes_key) = key_agreement_v2(applet);
        let pin_hash = &Sha256::digest(pin.as_bytes())[..16];
        let resp = send_ctap(
            applet,
            0x06,
            vec![
                (Value::from(1), Value::from(2)),
                (Value::from(2), Value::from(9)),
                (Value::from(3), plat_cose),
                (Value::from(6), Value::Bytes(v2_encrypt(&aes_key, pin_hash))),
                (Value::from(9), Value::from(perms)),
            ],
        );
        assert_eq!(resp[0], CtapStatus::Ok.as_u8());
        let Value::Map(entries) = cbor::decode_value(&resp[1..]).unwrap() else {
            panic!("expected CBOR map");
        };
        let enc_token = cbor::map_get(&entries, &Value::from(2))
            .unwrap()
            .as_bytes()
            .unwrap();
        let (iv, ct) = enc_token.split_at(16);
        let iv: &[u8; 16] = iv.try_into().unwrap();
        cbc::Decryptor::<Aes256>::new((&aes_key).into(), iv.into())
            .decrypt_padded_vec::<NoPadding>(ct)
            .unwrap()
    }

    #[test]
    fn authenticator_config_and_get_info_reflection() {
        use crate::pin::PinPermissions;
        use sha2::{Digest as _, Sha256};

        let mut applet = FidoApplet::new();
        assert_eq!(get_info_summary(&mut applet), (false, false, 4, false));

        // Before PIN is set, toggleAlwaysUv succeeds without pinUvAuthParam
        assert_eq!(
            send_ctap(&mut applet, 0x0D, vec![(Value::from(1), Value::from(2))]),
            vec![CtapStatus::Ok.as_u8()]
        );
        assert_eq!(get_info_summary(&mut applet), (false, true, 4, false));

        // Set PIN; afterwards authenticatorConfig without auth returns PinRequired
        set_pin_v2(&mut applet, "1234");
        assert_eq!(get_info_summary(&mut applet), (true, true, 4, false));
        assert_eq!(
            send_ctap(&mut applet, 0x0D, vec![(Value::from(1), Value::from(2))]),
            vec![CtapStatus::PinRequired.as_u8()]
        );

        let token = acquire_token_v2(&mut applet, "1234", PinPermissions::ACFG.bits());

        // toggleAlwaysUv back to false
        assert_eq!(send_config(&mut applet, 0x02, None, &token), vec![0x00]);
        assert_eq!(get_info_summary(&mut applet), (true, false, 4, false));

        // setMinPINLength (newMinPINLength=6, minPinLengthRPIDs, forceChangePin=true)
        let sub_params = Value::Map(vec![
            (Value::from(1), Value::from(6)),
            (
                Value::from(2),
                Value::Array(vec![Value::from("corp.example")]),
            ),
            (Value::from(3), Value::from(true)),
        ]);
        assert_eq!(
            send_config(&mut applet, 0x03, Some(sub_params), &token),
            vec![0x00]
        );
        assert_eq!(get_info_summary(&mut applet), (true, false, 6, true));
        assert_eq!(applet.pin.min_pin_length_rp_ids(), &["corp.example"]);

        // Decreasing minPinLength below 6 is rejected
        let bad_params = Value::Map(vec![(Value::from(1), Value::from(5))]);
        assert_eq!(
            send_config(&mut applet, 0x03, Some(bad_params), &token),
            vec![CtapStatus::PinPolicyViolation.as_u8()]
        );

        // While forcePINChange is active, getPinToken (mc|ga) is rejected
        let pin_hash = &Sha256::digest(b"1234")[..16];
        let (plat_cose, _, aes_key) = key_agreement_v2(&mut applet);
        assert_eq!(
            send_ctap(
                &mut applet,
                0x06,
                vec![
                    (Value::from(1), Value::from(2)),
                    (Value::from(2), Value::from(5)),
                    (Value::from(3), plat_cose),
                    (Value::from(6), Value::Bytes(v2_encrypt(&aes_key, pin_hash))),
                ],
            ),
            vec![CtapStatus::PinPolicyViolation.as_u8()]
        );

        // changePIN with a 6-byte PIN clears forcePINChange
        let (plat_cose, hmac_key, aes_key) = key_agreement_v2(&mut applet);
        let pin_hash_enc = v2_encrypt(&aes_key, pin_hash);
        let mut new_padded = [0u8; 64];
        new_padded[..6].copy_from_slice(b"654321");
        let new_pin_enc = v2_encrypt(&aes_key, &new_padded);
        let auth_param = v2_mac(
            &hmac_key,
            &[new_pin_enc.as_slice(), pin_hash_enc.as_slice()].concat(),
        );
        assert_eq!(
            send_ctap(
                &mut applet,
                0x06,
                vec![
                    (Value::from(1), Value::from(2)),
                    (Value::from(2), Value::from(4)),
                    (Value::from(3), plat_cose),
                    (Value::from(4), Value::Bytes(auth_param)),
                    (Value::from(5), Value::Bytes(new_pin_enc)),
                    (Value::from(6), Value::Bytes(pin_hash_enc)),
                ],
            ),
            vec![CtapStatus::Ok.as_u8()]
        );
        assert_eq!(get_info_summary(&mut applet), (true, false, 6, false));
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

    struct ParsedMakeCred {
        cred_id: Vec<u8>,
        cose_key: crate::cose::CoseKey,
        auth_data: Vec<u8>,
        flags: u8,
        att_sig: Vec<u8>,
        att_cert_der: Vec<u8>,
        extensions: Option<Value>,
    }

    fn map_entries(value: &Value) -> &[(Value, Value)] {
        let Value::Map(entries) = value else {
            panic!("expected CBOR map");
        };
        entries
    }

    fn parse_make_cred_response(resp: &[u8]) -> ParsedMakeCred {
        assert_eq!(resp[0], CtapStatus::Ok.as_u8());
        let decoded = cbor::decode_value(&resp[1..]).unwrap();
        let entries = map_entries(&decoded);
        assert_eq!(
            cbor::map_get(entries, &Value::from(1))
                .unwrap()
                .as_text()
                .unwrap(),
            "packed"
        );
        let auth_data = cbor::map_get(entries, &Value::from(2))
            .unwrap()
            .as_bytes()
            .unwrap()
            .clone();
        let att_stmt = map_entries(cbor::map_get(entries, &Value::from(3)).unwrap());
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(att_stmt, &Value::from("alg")).unwrap()).unwrap(),
            -7
        );
        let att_sig = cbor::map_get(att_stmt, &Value::from("sig"))
            .unwrap()
            .as_bytes()
            .unwrap()
            .clone();
        let x5c: Vec<serde_bytes::ByteBuf> =
            cbor::from_value(cbor::map_get(att_stmt, &Value::from("x5c")).unwrap()).unwrap();
        let att_cert_der = x5c[0].to_vec();

        let flags = auth_data[32];
        assert_ne!(flags & 0x40, 0, "AT flag must be set");
        let id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let cred_id = auth_data[55..55 + id_len].to_vec();
        let mut tail = &auth_data[55 + id_len..];
        let cose_val: Value = ciborium::de::from_reader(&mut tail).unwrap();
        let cose_key: crate::cose::CoseKey = cbor::from_value(&cose_val).unwrap();
        let extensions = if tail.is_empty() {
            None
        } else {
            assert_ne!(flags & 0x80, 0, "ED flag must be set when extensions present");
            Some(cbor::decode_value(tail).unwrap())
        };

        ParsedMakeCred {
            cred_id,
            cose_key,
            auth_data,
            flags,
            att_sig,
            att_cert_der,
            extensions,
        }
    }

    fn verify_assertion_sig(
        cose_key: &crate::cose::CoseKey,
        auth_data: &[u8],
        client_data_hash: &[u8],
        sig: &[u8],
    ) {
        use ecdsa::signature::hazmat::PrehashVerifier as _;
        use rsa::Pkcs1v15Sign;
        use sftcrd_key::PublicKey;
        use sha2::{Digest as _, Sha256, Sha384};

        let msg = [auth_data, client_data_hash].concat();
        match (cose_key.alg, &cose_key.public_key) {
            (CoseAlg::Es256, PublicKey::Point(pt)) => {
                let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pt).unwrap();
                let parsed = p256::ecdsa::Signature::from_der(sig).unwrap();
                vk.verify_prehash(&Sha256::digest(&msg), &parsed).unwrap();
            }
            (CoseAlg::Es384, PublicKey::Point(pt)) => {
                let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(pt).unwrap();
                let parsed = p384::ecdsa::Signature::from_der(sig).unwrap();
                vk.verify_prehash(&Sha384::digest(&msg), &parsed).unwrap();
            }
            (CoseAlg::EdDsa, PublicKey::Point(pt)) => {
                let vk = ed25519_dalek::VerifyingKey::from_bytes(pt.as_slice().try_into().unwrap())
                    .unwrap();
                let parsed = ed25519_dalek::Signature::from_slice(sig).unwrap();
                vk.verify_strict(&msg, &parsed).unwrap();
            }
            (CoseAlg::Rs256, PublicKey::Rsa { n, e }) => {
                let pk = rsa::PublicKey::new(
                    rsa::BoxedUint::from_be_slice_vartime(n),
                    rsa::BoxedUint::from_be_slice_vartime(e),
                )
                .unwrap();
                pk.verify(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&msg), sig)
                    .unwrap();
            }
            other => panic!("unexpected COSE key: {other:?}"),
        }
    }

    fn make_cred_request(
        rp_id: &str,
        user_id: &[u8],
        alg: CoseAlg,
        rk: bool,
        extensions: Option<Value>,
        exclude_ids: Option<&[&[u8]]>,
        pin_token: Option<&[u8]>,
    ) -> (Vec<u8>, Vec<(Value, Value)>) {
        let cdh = vec![0xAAu8; 32];
        let mut req = vec![
            (Value::from(1), Value::Bytes(cdh.clone())),
            (
                Value::from(2),
                Value::Map(vec![
                    (Value::from("id"), Value::from(rp_id)),
                    (Value::from("name"), Value::from("Test RP")),
                ]),
            ),
            (
                Value::from(3),
                Value::Map(vec![
                    (Value::from("id"), Value::Bytes(user_id.to_vec())),
                    (Value::from("name"), Value::from("alice")),
                    (Value::from("displayName"), Value::from("Alice")),
                ]),
            ),
            (
                Value::from(4),
                Value::Array(vec![Value::Map(vec![
                    (Value::from("alg"), Value::from(alg.as_i32())),
                    (Value::from("type"), Value::from("public-key")),
                ])]),
            ),
            (
                Value::from(7),
                Value::Map(vec![(Value::from("rk"), Value::from(rk))]),
            ),
        ];
        if let Some(ids) = exclude_ids {
            req.push((
                Value::from(5),
                Value::Array(
                    ids.iter()
                        .map(|id| {
                            Value::Map(vec![
                                (Value::from("id"), Value::Bytes(id.to_vec())),
                                (Value::from("type"), Value::from("public-key")),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        if let Some(ext) = extensions {
            req.push((Value::from(6), ext));
        }
        if let Some(token) = pin_token {
            req.push((
                Value::from(8),
                Value::Bytes(PinProtocol::V2.authenticate_token(token, &cdh)),
            ));
            req.push((Value::from(9), Value::from(2)));
        }
        (cdh, req)
    }

    fn get_assertion_request(
        rp_id: &str,
        allow_ids: Option<&[&[u8]]>,
        extensions: Option<Value>,
        up: Option<bool>,
        pin_token: Option<&[u8]>,
    ) -> (Vec<u8>, Vec<(Value, Value)>) {
        let cdh = vec![0xBBu8; 32];
        let mut req = vec![
            (Value::from(1), Value::from(rp_id)),
            (Value::from(2), Value::Bytes(cdh.clone())),
        ];
        if let Some(ids) = allow_ids {
            req.push((
                Value::from(3),
                Value::Array(
                    ids.iter()
                        .map(|id| {
                            Value::Map(vec![
                                (Value::from("id"), Value::Bytes(id.to_vec())),
                                (Value::from("type"), Value::from("public-key")),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        if let Some(ext) = extensions {
            req.push((Value::from(4), ext));
        }
        if let Some(up_flag) = up {
            req.push((
                Value::from(5),
                Value::Map(vec![(Value::from("up"), Value::from(up_flag))]),
            ));
        }
        if let Some(token) = pin_token {
            req.push((
                Value::from(6),
                Value::Bytes(PinProtocol::V2.authenticate_token(token, &cdh)),
            ));
            req.push((Value::from(7), Value::from(2)));
        }
        (cdh, req)
    }

    #[test]
    fn make_credential_and_get_assertion_all_algorithms() {
        use ecdsa::signature::hazmat::PrehashVerifier as _;
        use sha2::{Digest as _, Sha256};
        use x509_cert::der::Decode as _;

        let mut applet = FidoApplet::new();
        for (idx, alg) in CoseAlg::SUPPORTED_CREDENTIAL_ALGS.into_iter().enumerate() {
            for rk in [false, true] {
                let rp_id = format!("rp-{idx}-{rk}.example");
                let (mc_cdh, mc_req) =
                    make_cred_request(&rp_id, b"user-1", alg, rk, None, None, None);
                let mc_resp = send_ctap(&mut applet, 0x01, mc_req);
                let parsed = parse_make_cred_response(&mc_resp);
                assert_eq!(parsed.cose_key.alg, alg);
                assert_eq!(parsed.flags & 0x01, 0x01);

                // Verify packed attestation signature against embedded X.509 cert SPKI
                let cert = x509_cert::Certificate::from_der(&parsed.att_cert_der).unwrap();
                let att_vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(
                    cert.tbs_certificate()
                        .subject_public_key_info()
                        .subject_public_key
                        .raw_bytes(),
                )
                .unwrap();
                let att_msg = [parsed.auth_data.as_slice(), mc_cdh.as_slice()].concat();
                att_vk
                    .verify_prehash(
                        &Sha256::digest(&att_msg),
                        &p256::ecdsa::Signature::from_der(&parsed.att_sig).unwrap(),
                    )
                    .unwrap();

                // Assert: wrapped uses allowList, resident uses discoverable lookup
                let allow_slice = [parsed.cred_id.as_slice()];
                let (ga_cdh, ga_req) = get_assertion_request(
                    &rp_id,
                    if rk { None } else { Some(&allow_slice) },
                    None,
                    None,
                    None,
                );
                let ga_resp = send_ctap(&mut applet, 0x02, ga_req);
                assert_eq!(ga_resp[0], CtapStatus::Ok.as_u8());
                let ga_val = cbor::decode_value(&ga_resp[1..]).unwrap();
                let ga_map = map_entries(&ga_val);
                let auth_data = cbor::map_get(ga_map, &Value::from(2))
                    .unwrap()
                    .as_bytes()
                    .unwrap();
                let sig = cbor::map_get(ga_map, &Value::from(3))
                    .unwrap()
                    .as_bytes()
                    .unwrap();
                assert_eq!(&auth_data[..32], Sha256::digest(rp_id.as_bytes()).as_slice());
                assert!(u32::from_be_bytes(auth_data[33..37].try_into().unwrap()) >= 1);
                verify_assertion_sig(&parsed.cose_key, auth_data, &ga_cdh, sig);
            }
        }

        // Reset invalidates wrapped keys (rotates wrapping secret) and clears discoverable store
        let (_, mc_req) =
            make_cred_request("reset.example", b"u", CoseAlg::Es256, false, None, None, None);
        let wrapped = parse_make_cred_response(&send_ctap(&mut applet, 0x01, mc_req));
        assert_eq!(applet.handle_ctap2(&[0x07]), vec![CtapStatus::Ok.as_u8()]);
        let allow = [wrapped.cred_id.as_slice()];
        let (_, ga_req) = get_assertion_request("reset.example", Some(&allow), None, None, None);
        assert_eq!(
            send_ctap(&mut applet, 0x02, ga_req),
            vec![CtapStatus::NoCredentials.as_u8()]
        );
    }

    #[test]
    fn exclude_list_and_discoverable_overwrite_and_capacity() {
        let mut applet = FidoApplet::new();

        // Create one wrapped and one discoverable credential
        let (_, req_w) =
            make_cred_request("ex.example", b"u1", CoseAlg::EdDsa, false, None, None, None);
        let wrapped = parse_make_cred_response(&send_ctap(&mut applet, 0x01, req_w));
        let (_, req_r) =
            make_cred_request("ex.example", b"u2", CoseAlg::Es256, true, None, None, None);
        let resident = parse_make_cred_response(&send_ctap(&mut applet, 0x01, req_r));

        // excludeList rejects both wrapped and discoverable IDs for same RP
        let excl_w = [wrapped.cred_id.as_slice()];
        let (_, req) = make_cred_request(
            "ex.example",
            b"u3",
            CoseAlg::Es256,
            false,
            None,
            Some(&excl_w),
            None,
        );
        assert_eq!(
            send_ctap(&mut applet, 0x01, req),
            vec![CtapStatus::CredentialExcluded.as_u8()]
        );
        let excl_r = [resident.cred_id.as_slice()];
        let (_, req) = make_cred_request(
            "ex.example",
            b"u3",
            CoseAlg::Es256,
            false,
            None,
            Some(&excl_r),
            None,
        );
        assert_eq!(
            send_ctap(&mut applet, 0x01, req),
            vec![CtapStatus::CredentialExcluded.as_u8()]
        );

        // Overwriting same (rp_id, user_id) keeps remaining count unchanged
        let before = applet.credentials.remaining_discoverable();
        let (_, req_dup) =
            make_cred_request("ex.example", b"u2", CoseAlg::EdDsa, true, None, None, None);
        assert_eq!(send_ctap(&mut applet, 0x01, req_dup)[0], CtapStatus::Ok.as_u8());
        assert_eq!(applet.credentials.remaining_discoverable(), before);

        // Fill remaining capacity and verify KeyStoreFull
        for i in 0..before {
            let uid = format!("fill-{i}");
            let (_, req) = make_cred_request(
                "fill.example",
                uid.as_bytes(),
                CoseAlg::EdDsa,
                true,
                None,
                None,
                None,
            );
            assert_eq!(send_ctap(&mut applet, 0x01, req)[0], CtapStatus::Ok.as_u8());
        }
        let (_, overflow) =
            make_cred_request("fill.example", b"overflow", CoseAlg::EdDsa, true, None, None, None);
        assert_eq!(
            send_ctap(&mut applet, 0x01, overflow),
            vec![CtapStatus::KeyStoreFull.as_u8()]
        );
    }

    #[test]
    fn multi_credential_get_next_assertion_and_queue_clearing() {
        let mut applet = FidoApplet::new();
        let mut cred_ids = Vec::new();
        for uid in [b"u1".as_slice(), b"u2".as_slice(), b"u3".as_slice()] {
            let (_, req) =
                make_cred_request("multi.example", uid, CoseAlg::EdDsa, true, None, None, None);
            cred_ids.push(parse_make_cred_response(&send_ctap(&mut applet, 0x01, req)).cred_id);
        }

        // First assertion reports numberOfCredentials = 3 and returns most-recently-created first
        let (_, ga_req) = get_assertion_request("multi.example", None, None, None, None);
        let r1 = send_ctap(&mut applet, 0x02, ga_req);
        assert_eq!(r1[0], CtapStatus::Ok.as_u8());
        let v1 = cbor::decode_value(&r1[1..]).unwrap();
        let m1 = map_entries(&v1);
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(m1, &Value::from(5)).unwrap()).unwrap(),
            3
        );
        let cred1 = map_entries(cbor::map_get(m1, &Value::from(1)).unwrap());
        let id1 = cbor::map_get(cred1, &Value::from("id"))
            .unwrap()
            .as_bytes()
            .unwrap();
        assert_eq!(id1, cred_ids[2].as_slice());

        // GetNextAssertion returns remaining 2 in reverse creation order, then NotAllowed
        for expected_id in [&cred_ids[1], &cred_ids[0]] {
            let rn = applet.handle_ctap2(&[0x08]);
            assert_eq!(rn[0], CtapStatus::Ok.as_u8());
            let vn = cbor::decode_value(&rn[1..]).unwrap();
            let mn = map_entries(&vn);
            assert!(cbor::map_get(mn, &Value::from(5)).is_none());
            let cred_n = map_entries(cbor::map_get(mn, &Value::from(1)).unwrap());
            let id = cbor::map_get(cred_n, &Value::from("id"))
                .unwrap()
                .as_bytes()
                .unwrap();
            assert_eq!(id, expected_id.as_slice());
        }
        assert_eq!(
            applet.handle_ctap2(&[0x08]),
            vec![CtapStatus::NotAllowed.as_u8()]
        );

        // Intervening command (GetInfo) clears pending assertions
        let (_, ga_req) = get_assertion_request("multi.example", None, None, None, None);
        assert_eq!(send_ctap(&mut applet, 0x02, ga_req)[0], CtapStatus::Ok.as_u8());
        assert_eq!(applet.handle_ctap2(&[0x04])[0], CtapStatus::Ok.as_u8());
        assert_eq!(
            applet.handle_ctap2(&[0x08]),
            vec![CtapStatus::NotAllowed.as_u8()]
        );
    }

    #[test]
    fn cred_protect_levels_and_openssh_ed25519_sk_flow() {
        use crate::pin::PinPermissions;

        let mut applet = FidoApplet::new();
        set_pin_v2(&mut applet, "1234");
        let mc_token = acquire_token_v2(&mut applet, "1234", PinPermissions::MC.bits());

        // Create discoverable credentials at credProtect levels 1, 2, 3
        let mut rk_ids = Vec::new();
        for (level, uid) in [(1u8, b"lvl1".as_slice()), (2, b"lvl2"), (3, b"lvl3")] {
            let ext = Value::Map(vec![(Value::from("credProtect"), Value::from(level))]);
            let (_, req) = make_cred_request(
                "ssh.example",
                uid,
                CoseAlg::EdDsa,
                true,
                Some(ext),
                None,
                Some(&mc_token),
            );
            let parsed = parse_make_cred_response(&send_ctap(&mut applet, 0x01, req));
            let ext_map = map_entries(parsed.extensions.as_ref().unwrap());
            assert_eq!(
                cbor::from_value::<u8>(cbor::map_get(ext_map, &Value::from("credProtect")).unwrap())
                    .unwrap(),
                level
            );
            rk_ids.push(parsed.cred_id);
        }

        // Also create a wrapped non-resident EdDSA key (default credProtect=2 because UV performed)
        let (_, req_ssh) = make_cred_request(
            "ssh.example",
            b"ssh",
            CoseAlg::EdDsa,
            false,
            None,
            None,
            Some(&mc_token),
        );
        let wrapped_lvl2 = parse_make_cred_response(&send_ctap(&mut applet, 0x01, req_ssh));

        // 1. Discoverable lookup WITHOUT UV: only level 1 is returned (level 2 & 3 hidden)
        let (_, ga_no_uv) = get_assertion_request("ssh.example", None, None, None, None);
        let resp = send_ctap(&mut applet, 0x02, ga_no_uv);
        assert_eq!(resp[0], CtapStatus::Ok.as_u8());
        let val = cbor::decode_value(&resp[1..]).unwrap();
        let map = map_entries(&val);
        assert!(cbor::map_get(map, &Value::from(5)).is_none());
        let cred_map = map_entries(cbor::map_get(map, &Value::from(1)).unwrap());
        let returned_id = cbor::map_get(cred_map, &Value::from("id")).unwrap().as_bytes().unwrap();
        assert_eq!(returned_id, rk_ids[0].as_slice());

        // 2. OpenSSH ed25519-sk flow: level 2 WITH allowList + UP only (NO UV) MUST succeed
        for id in [&rk_ids[1], &wrapped_lvl2.cred_id] {
            let allow = [id.as_slice()];
            let (_, ga_req) = get_assertion_request("ssh.example", Some(&allow), None, None, None);
            assert_eq!(send_ctap(&mut applet, 0x02, ga_req)[0], CtapStatus::Ok.as_u8());
        }

        // 3. Level 3 WITH allowList but WITHOUT UV MUST fail (NoCredentials)
        let allow_lvl3 = [rk_ids[2].as_slice()];
        let (_, ga_lvl3_no_uv) =
            get_assertion_request("ssh.example", Some(&allow_lvl3), None, None, None);
        assert_eq!(
            send_ctap(&mut applet, 0x02, ga_lvl3_no_uv),
            vec![CtapStatus::NoCredentials.as_u8()]
        );

        // 4. WITH UV: level 3 succeeds and discoverable lookup returns all 3
        let ga_token = acquire_token_v2(&mut applet, "1234", PinPermissions::GA.bits());
        let (_, ga_lvl3_uv) = get_assertion_request(
            "ssh.example",
            Some(&allow_lvl3),
            None,
            None,
            Some(&ga_token),
        );
        assert_eq!(
            send_ctap(&mut applet, 0x02, ga_lvl3_uv)[0],
            CtapStatus::Ok.as_u8()
        );
        let (_, ga_all_uv) =
            get_assertion_request("ssh.example", None, None, None, Some(&ga_token));
        let resp_all = send_ctap(&mut applet, 0x02, ga_all_uv);
        let val_all = cbor::decode_value(&resp_all[1..]).unwrap();
        assert_eq!(
            cbor::from_value::<i32>(cbor::map_get(map_entries(&val_all), &Value::from(5)).unwrap())
                .unwrap(),
            3
        );

        // 5. Silent probe (up=false) sets UP=0; empty pinUvAuthParam returns PinAuthInvalid
        let allow_lvl1 = [rk_ids[0].as_slice()];
        let (_, silent_req) =
            get_assertion_request("ssh.example", Some(&allow_lvl1), None, Some(false), None);
        let silent_resp = send_ctap(&mut applet, 0x02, silent_req);
        assert_eq!(silent_resp[0], CtapStatus::Ok.as_u8());
        let silent_val = cbor::decode_value(&silent_resp[1..]).unwrap();
        let silent_auth = cbor::map_get(map_entries(&silent_val), &Value::from(2))
            .unwrap()
            .as_bytes()
            .unwrap();
        assert_eq!(silent_auth[32] & 0x01, 0);

        let probe_resp = send_ctap(
            &mut applet,
            0x02,
            vec![
                (Value::from(1), Value::from("ssh.example")),
                (Value::from(2), Value::Bytes(vec![0xCC; 32])),
                (Value::from(6), Value::Bytes(Vec::new())),
            ],
        );
        assert_eq!(probe_resp, vec![CtapStatus::PinAuthInvalid.as_u8()]);
    }

    #[test]
    fn hmac_secret_salt1_salt2_and_min_pin_length() {
        use crate::pin::PinPermissions;
        use aes::Aes256;
        use cipher::block_padding::NoPadding;
        use cipher::{BlockModeDecrypt as _, KeyIvInit as _};

        let mut applet = FidoApplet::new();
        set_pin_v2(&mut applet, "123456");
        let acfg_token = acquire_token_v2(&mut applet, "123456", PinPermissions::ACFG.bits());
        let sub = Value::Map(vec![
            (Value::from(1), Value::from(6)),
            (
                Value::from(2),
                Value::Array(vec![Value::from("corp.example")]),
            ),
        ]);
        assert_eq!(
            send_config(&mut applet, 0x03, Some(sub), &acfg_token),
            vec![CtapStatus::Ok.as_u8()]
        );

        let mc_token = acquire_token_v2(&mut applet, "123456", PinPermissions::MC.bits());
        let ext = Value::Map(vec![
            (Value::from("hmac-secret"), Value::from(true)),
            (Value::from("minPinLength"), Value::from(true)),
        ]);

        // Authorized RP receives both hmac-secret and minPinLength in authData extensions
        let (_, req_corp) = make_cred_request(
            "corp.example",
            b"u1",
            CoseAlg::Es256,
            false,
            Some(ext.clone()),
            None,
            Some(&mc_token),
        );
        let cred = parse_make_cred_response(&send_ctap(&mut applet, 0x01, req_corp));
        let ext_map = map_entries(cred.extensions.as_ref().unwrap());
        assert!(cbor::map_get(ext_map, &Value::from("hmac-secret")).unwrap().as_bool().unwrap());
        assert_eq!(
            cbor::from_value::<u8>(cbor::map_get(ext_map, &Value::from("minPinLength")).unwrap())
                .unwrap(),
            6
        );

        // Unauthorized RP does NOT receive minPinLength
        let (_, req_other) = make_cred_request(
            "other.example",
            b"u1",
            CoseAlg::Es256,
            false,
            Some(ext),
            None,
            Some(&mc_token),
        );
        let other = parse_make_cred_response(&send_ctap(&mut applet, 0x01, req_other));
        let other_ext = map_entries(other.extensions.as_ref().unwrap());
        assert!(cbor::map_get(other_ext, &Value::from("minPinLength")).is_none());

        // Evaluate hmac-secret with salt1 (32 bytes) and salt1 || salt2 (64 bytes)
        let salt1 = [0x11u8; 32];
        let salt2 = [0x22u8; 32];
        let eval_hmac = |applet: &mut FidoApplet, salts: &[u8]| -> Vec<u8> {
            let (plat_cose, hmac_key, aes_key) = key_agreement_v2(applet);
            let salt_enc = v2_encrypt(&aes_key, salts);
            let salt_auth = v2_mac(&hmac_key, &salt_enc);
            let hs_ext = Value::Map(vec![(
                Value::from("hmac-secret"),
                Value::Map(vec![
                    (Value::from(1), plat_cose),
                    (Value::from(2), Value::Bytes(salt_enc)),
                    (Value::from(3), Value::Bytes(salt_auth)),
                    (Value::from(4), Value::from(2)),
                ]),
            )]);
            let allow = [cred.cred_id.as_slice()];
            let (_, ga_req) =
                get_assertion_request("corp.example", Some(&allow), Some(hs_ext), None, None);
            let resp = send_ctap(applet, 0x02, ga_req);
            assert_eq!(resp[0], CtapStatus::Ok.as_u8());
            let val = cbor::decode_value(&resp[1..]).unwrap();
            let auth_data = cbor::map_get(map_entries(&val), &Value::from(2))
                .unwrap()
                .as_bytes()
                .unwrap();
            assert_ne!(auth_data[32] & 0x80, 0);
            let ext_out = cbor::decode_value(&auth_data[37..]).unwrap();
            let enc_out = cbor::map_get(map_entries(&ext_out), &Value::from("hmac-secret"))
                .unwrap()
                .as_bytes()
                .unwrap();
            let (iv, ct) = enc_out.split_at(16);
            let iv: &[u8; 16] = iv.try_into().unwrap();
            cbc::Decryptor::<Aes256>::new((&aes_key).into(), iv.into())
                .decrypt_padded_vec::<NoPadding>(ct)
                .unwrap()
        };

        let out_single = eval_hmac(&mut applet, &salt1);
        assert_eq!(out_single.len(), 32);

        let both_salts = [salt1.as_slice(), salt2.as_slice()].concat();
        let out_double = eval_hmac(&mut applet, &both_salts);
        assert_eq!(out_double.len(), 64);
        assert_eq!(&out_double[..32], out_single.as_slice());
        assert_ne!(&out_double[32..], &out_double[..32]);
    }

    fn send_cred_mgmt(
        applet: &mut FidoApplet,
        cmd: u8,
        subcmd: u8,
        subcmd_params: Option<&Value>,
        token: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut entries = vec![(Value::from(1), Value::from(subcmd))];
        if let Some(sub) = subcmd_params {
            entries.push((Value::from(2), sub.clone()));
        }
        if let Some(tok) = token {
            let mut auth_msg = vec![subcmd];
            if let Some(sub) = subcmd_params {
                auth_msg.extend_from_slice(&cbor::encode_canonical(sub).unwrap());
            }
            entries.push((Value::from(3), Value::from(2)));
            entries.push((Value::from(4), Value::Bytes(v2_mac(tok, &auth_msg))));
        }
        send_ctap(applet, cmd, entries)
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn credential_management_subcommands_via_0x0a_and_0x41() {
        use crate::credential::RpIdHash;
        use crate::pin::PinPermissions;

        for cmd in [0x0A_u8, 0x41_u8] {
            let mut applet = FidoApplet::new();

            // Requires PIN to be set
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x01, None, None),
                vec![CtapStatus::PinNotSet.as_u8()]
            );

            set_pin_v2(&mut applet, "123456");

            // Missing auth param -> PinRequired; wrong permission (MC) -> UnauthorizedPermission
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x01, None, None),
                vec![CtapStatus::PinRequired.as_u8()]
            );
            let mc_token = acquire_token_v2(&mut applet, "123456", PinPermissions::MC.bits());
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x01, None, Some(&mc_token)),
                vec![CtapStatus::UnauthorizedPermission.as_u8()]
            );

            // Provision 3 discoverable credentials across 2 RPs
            let mut ids = Vec::new();
            for (rp, uid) in [
                ("alpha.example", b"u1".as_slice()),
                ("alpha.example", b"u2".as_slice()),
                ("beta.example", b"u3".as_slice()),
            ] {
                let (_, req) = make_cred_request(
                    rp,
                    uid,
                    CoseAlg::EdDsa,
                    true,
                    None,
                    None,
                    Some(&mc_token),
                );
                ids.push(parse_make_cred_response(&send_ctap(&mut applet, 0x01, req)).cred_id);
            }

            let cm_token = acquire_token_v2(&mut applet, "123456", PinPermissions::CM.bits());

            // 0x01 getCredsMetadata
            let meta_resp = send_cred_mgmt(&mut applet, cmd, 0x01, None, Some(&cm_token));
            assert_eq!(meta_resp[0], CtapStatus::Ok.as_u8());
            let meta_val = cbor::decode_value(&meta_resp[1..]).unwrap();
            let meta = map_entries(&meta_val);
            assert_eq!(
                cbor::from_value::<i32>(cbor::map_get(meta, &Value::from(1)).unwrap()).unwrap(),
                3
            );
            assert_eq!(
                cbor::from_value::<i32>(cbor::map_get(meta, &Value::from(2)).unwrap()).unwrap(),
                i32::try_from(DEFAULT_MAX_DISCOVERABLE_CREDENTIALS - 3).unwrap()
            );

            // 0x02 enumerateRPsBegin & 0x03 enumerateRPsGetNextRP
            let rp1_resp = send_cred_mgmt(&mut applet, cmd, 0x02, None, Some(&cm_token));
            assert_eq!(rp1_resp[0], CtapStatus::Ok.as_u8());
            let rp1_val = cbor::decode_value(&rp1_resp[1..]).unwrap();
            let rp1 = map_entries(&rp1_val);
            assert_eq!(
                cbor::from_value::<i32>(cbor::map_get(rp1, &Value::from(5)).unwrap()).unwrap(),
                2
            );

            let rp2_resp = send_cred_mgmt(&mut applet, cmd, 0x03, None, None);
            assert_eq!(rp2_resp[0], CtapStatus::Ok.as_u8());
            let rp2_val = cbor::decode_value(&rp2_resp[1..]).unwrap();
            assert!(cbor::map_get(map_entries(&rp2_val), &Value::from(5)).is_none());

            // Exhausted RP enumeration returns NotAllowed
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x03, None, None),
                vec![CtapStatus::NotAllowed.as_u8()]
            );

            // 0x04 enumerateCredentialsBegin & 0x05 enumerateCredentialsGetNextCredential
            let alpha_hash = RpIdHash::from_rp_id("alpha.example");
            let enum_params = Value::Map(vec![(
                Value::from(1),
                Value::Bytes(alpha_hash.as_bytes().to_vec()),
            )]);
            let c1_resp =
                send_cred_mgmt(&mut applet, cmd, 0x04, Some(&enum_params), Some(&cm_token));
            assert_eq!(c1_resp[0], CtapStatus::Ok.as_u8());
            let c1_val = cbor::decode_value(&c1_resp[1..]).unwrap();
            let c1 = map_entries(&c1_val);
            assert_eq!(
                cbor::from_value::<i32>(cbor::map_get(c1, &Value::from(9)).unwrap()).unwrap(),
                2
            );
            assert!(cbor::map_get(c1, &Value::from(8)).is_some()); // COSE_Key publicKey
            assert_eq!(
                cbor::from_value::<u8>(cbor::map_get(c1, &Value::from(10)).unwrap()).unwrap(),
                2
            ); // credProtect

            let c2_resp = send_cred_mgmt(&mut applet, cmd, 0x05, None, None);
            assert_eq!(c2_resp[0], CtapStatus::Ok.as_u8());
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x05, None, None),
                vec![CtapStatus::NotAllowed.as_u8()]
            );

            // 0x07 updateUserInformation
            let update_params = Value::Map(vec![
                (
                    Value::from(2),
                    Value::Map(vec![
                        (Value::from("id"), Value::Bytes(ids[1].clone())),
                        (Value::from("type"), Value::from("public-key")),
                    ]),
                ),
                (
                    Value::from(3),
                    Value::Map(vec![
                        (Value::from("id"), Value::Bytes(b"u2".to_vec())),
                        (Value::from("name"), Value::from("updated@alpha.example")),
                        (Value::from("displayName"), Value::from("Updated User")),
                    ]),
                ),
            ]);
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x07, Some(&update_params), Some(&cm_token)),
                vec![CtapStatus::Ok.as_u8()]
            );
            let updated_resp =
                send_cred_mgmt(&mut applet, cmd, 0x04, Some(&enum_params), Some(&cm_token));
            let updated_val = cbor::decode_value(&updated_resp[1..]).unwrap();
            let updated_user = map_entries(
                cbor::map_get(map_entries(&updated_val), &Value::from(6)).unwrap(),
            );
            assert_eq!(
                cbor::map_get(updated_user, &Value::from("name"))
                    .unwrap()
                    .as_text()
                    .unwrap(),
                "updated@alpha.example"
            );
            assert_eq!(
                cbor::map_get(updated_user, &Value::from("displayName"))
                    .unwrap()
                    .as_text()
                    .unwrap(),
                "Updated User"
            );

            // 0x06 deleteCredential
            let del_params = Value::Map(vec![(
                Value::from(2),
                Value::Map(vec![
                    (Value::from("id"), Value::Bytes(ids[0].clone())),
                    (Value::from("type"), Value::from("public-key")),
                ]),
            )]);
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x06, Some(&del_params), Some(&cm_token)),
                vec![CtapStatus::Ok.as_u8()]
            );
            assert_eq!(
                send_cred_mgmt(&mut applet, cmd, 0x06, Some(&del_params), Some(&cm_token)),
                vec![CtapStatus::NoCredentials.as_u8()]
            );

            let after_del_resp = send_cred_mgmt(&mut applet, cmd, 0x01, None, Some(&cm_token));
            let after_del_val = cbor::decode_value(&after_del_resp[1..]).unwrap();
            assert_eq!(
                cbor::from_value::<i32>(
                    cbor::map_get(map_entries(&after_del_val), &Value::from(1)).unwrap()
                )
                .unwrap(),
                2
            );
        }
    }

    #[test]
    fn vendor_handler_dispatches_vendor_range_without_shadowing_0x41() {
        struct EchoVendor;
        impl VendorHandler for EchoVendor {
            fn handle_vendor_command(
                &mut self,
                cmd: u8,
                params: &[u8],
            ) -> Result<Option<Vec<u8>>, CtapStatus> {
                let mut out = vec![cmd];
                out.extend_from_slice(params);
                Ok(Some(out))
            }
        }

        let mut plain = FidoApplet::new();
        assert_eq!(
            plain.handle_ctap2(&[0x40]),
            vec![CtapStatus::InvalidCommand.as_u8()]
        );

        let mut applet = FidoApplet::new().with_vendor_handler(EchoVendor);
        assert_eq!(
            applet.handle_ctap2(&[0x40, 0xAB, 0xCD]),
            vec![0x00, 0x40, 0xAB, 0xCD]
        );
        assert_eq!(applet.handle_ctap2(&[0xBF, 0x01]), vec![0x00, 0xBF, 0x01]);
        // 0x41 remains handled natively as CredentialManagementPreview
        assert_eq!(
            applet.handle_ctap2(&[0x41]),
            vec![CtapStatus::InvalidCbor.as_u8()]
        );
    }
}
