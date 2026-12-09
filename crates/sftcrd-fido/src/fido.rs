//! Core CTAP2 authenticator state machine and command dispatcher.

use rand::Rng as _;
use serde::Serialize;
use serde_indexed::SerializeIndexed;
use zeroize::Zeroizing;

use crate::attest::Attestation;
use crate::auth_config;
use crate::cbor;
use crate::cose::CoseAlg;
use crate::pin::{PinProtocol, PinState};
use crate::status::{CtapResult, CtapStatus};

const DEFAULT_FIRMWARE_VERSION: u32 = 0x0001_0000;
const DEFAULT_MAX_MSG_SIZE: u32 = 2048;
const DEFAULT_MAX_CREDENTIAL_COUNT_IN_LIST: u32 = 16;
const DEFAULT_MAX_CREDENTIAL_ID_LENGTH: u32 = 256;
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
    ClientPin = 0x06,
    Reset = 0x07,
    Selection = 0x0B,
    AuthenticatorConfig = 0x0D,
}

impl CtapCommand {
    const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x04 => Some(Self::GetInfo),
            0x06 => Some(Self::ClientPin),
            0x07 => Some(Self::Reset),
            0x0B => Some(Self::Selection),
            0x0D => Some(Self::AuthenticatorConfig),
            _ => None,
        }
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
            pin: PinState::new(),
            always_uv: false,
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
            Some(CtapCommand::ClientPin) => self.pin.handle_client_pin(params),
            Some(CtapCommand::Selection) => self.handle_selection(params).map(|()| None),
            Some(CtapCommand::Reset) => self.handle_reset(params).map(|()| None),
            Some(CtapCommand::AuthenticatorConfig) => {
                auth_config::handle_authenticator_config(params, &mut self.pin, &mut self.always_uv)
                    .map(|()| None)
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
                always_uv: self.always_uv,
                cred_mgmt: true,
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
        applet.discoverable_credential_count = 3;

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
        assert_eq!(applet.discoverable_credential_count, 0);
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
}
