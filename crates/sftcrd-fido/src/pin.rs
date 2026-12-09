//! CTAP 2.0 / 2.1 `authenticatorClientPIN` (`0x06`) and PIN/UV Auth Protocols 1 & 2.
//!
//! Implements CTAP 2.1 Section 6.5 with strongly typed protocol selection
//! ([`PinProtocol`]), permission bitmasks ([`PinPermissions`]), and
//! protocol-bound key material ([`SharedSecret`]) so v1 and v2 cryptographic
//! primitives cannot be mixed up.

use aes::Aes256;
use cipher::block_padding::NoPadding;
use cipher::{BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use rand::Rng as _;
use serde::{Deserialize, Deserializer};
use serde_indexed::{DeserializeIndexed, SerializeIndexed};
use serde_repr::{Deserialize_repr, Serialize_repr};
use sftcrd_key::{KeyAlg, PublicKey, SlotKey};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::cbor;
use crate::cose::{CoseAlg, CoseKey};
use crate::fido::FidoApplet;
use crate::status::{CtapResult, CtapStatus};

const AES_BLOCK_LEN: usize = 16;
const PIN_HASH_LEN: usize = 16;
const PIN_TOKEN_LEN: usize = 32;
const PADDED_PIN_MIN_LEN: usize = 64;
pub(crate) const MAX_PIN_BYTES: usize = 63;

pub(crate) const DEFAULT_MIN_PIN_LENGTH: u8 = 4;
pub(crate) const DEFAULT_MAX_PIN_RETRIES: u8 = 8;
const MAX_CONSECUTIVE_FAILURES: u8 = 3;

const HKDF_INFO_HMAC: &[u8] = b"CTAP2 HMAC key";
const HKDF_INFO_AES: &[u8] = b"CTAP2 AES key";

/// CTAP 2.0 / 2.1 PIN/UV Auth Protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub(crate) enum PinProtocol {
    /// PIN/UV Auth Protocol One (CTAP 2.0 / 2.1 Section 6.5.6).
    V1 = 1,
    /// PIN/UV Auth Protocol Two (CTAP 2.1 Section 6.5.7).
    V2 = 2,
}

impl PinProtocol {
    /// Compute `authenticate(pinUvAuthToken, message)` for this protocol version.
    ///
    /// - Protocol 1: `HMAC-SHA-256(token, message)[..16]`
    /// - Protocol 2: `HMAC-SHA-256(token, message)` (full 32 bytes)
    pub(crate) fn authenticate_token(self, token: &[u8], message: &[u8]) -> Vec<u8> {
        let mac = hmac_sha256(token, message);
        match self {
            Self::V1 => mac[..16].to_vec(),
            Self::V2 => mac.to_vec(),
        }
    }

    /// Verify a `pinUvAuthParam` against `token` and `message` in constant time.
    pub(crate) fn verify_token_auth(self, token: &[u8], message: &[u8], param: &[u8]) -> bool {
        let expected = self.authenticate_token(token, message);
        expected.as_slice().ct_eq(param).into()
    }
}

/// Bitmask of CTAP 2.1 `pinUvAuthToken` permissions (Section 6.5.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PinPermissions(u8);

impl PinPermissions {
    /// `mc` (`0x01`) — `authenticatorMakeCredential`.
    pub(crate) const MC: Self = Self(0x01);
    /// `ga` (`0x02`) — `authenticatorGetAssertion`.
    pub(crate) const GA: Self = Self(0x02);
    /// `cm` (`0x04`) — `authenticatorCredentialManagement`.
    pub(crate) const CM: Self = Self(0x04);
    /// `be` (`0x08`) — `authenticatorBioEnrollment`.
    pub(crate) const BE: Self = Self(0x08);
    /// `lbw` (`0x10`) — `authenticatorLargeBlobs` write.
    pub(crate) const LBW: Self = Self(0x10);
    /// `acfg` (`0x20`) — `authenticatorConfig`.
    pub(crate) const ACFG: Self = Self(0x20);

    const ALL_KNOWN: Self =
        Self(Self::MC.0 | Self::GA.0 | Self::CM.0 | Self::BE.0 | Self::LBW.0 | Self::ACFG.0);

    /// Parse a non-zero wire permission bitmask, rejecting unknown bits.
    pub(crate) fn from_bits(bits: u8) -> CtapResult<Self> {
        if bits == 0 || (bits & !Self::ALL_KNOWN.0) != 0 {
            return Err(CtapStatus::InvalidParameter);
        }
        Ok(Self(bits))
    }

    /// Combine two permission sets.
    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Return the raw wire bitmask.
    #[cfg(test)]
    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    /// Return `true` if `self` grants every bit in `required`.
    pub(crate) const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Return `true` if `self` grants any bit outside `allowed`.
    const fn has_other_than(self, allowed: Self) -> bool {
        (self.0 & !allowed.0) != 0
    }

    /// Return `true` if the permission requires RP ID enforcement when bound.
    const fn is_rp_scoped(self) -> bool {
        (self.0 & (Self::MC.0 | Self::GA.0)) != 0
    }
}

impl<'de> Deserialize<'de> for PinPermissions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bits = u8::deserialize(deserializer)?;
        Self::from_bits(bits).map_err(|_| serde::de::Error::custom("invalid PIN permissions"))
    }
}

/// Protocol-bound ECDH shared secret encapsulating v1 and v2 crypto primitives.
pub(crate) enum SharedSecret {
    V1 {
        key: Zeroizing<[u8; 32]>,
    },
    V2 {
        hmac_key: Zeroizing<[u8; 32]>,
        aes_key: Zeroizing<[u8; 32]>,
    },
}

impl SharedSecret {
    pub(crate) fn derive(protocol: PinProtocol, ecdh_z: &[u8]) -> CtapResult<Self> {
        match protocol {
            PinProtocol::V1 => {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&Sha256::digest(ecdh_z));
                Ok(Self::V1 { key })
            }
            PinProtocol::V2 => {
                let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), ecdh_z);
                let mut hmac_key = Zeroizing::new([0u8; 32]);
                let mut aes_key = Zeroizing::new([0u8; 32]);
                hk.expand(HKDF_INFO_HMAC, hmac_key.as_mut())
                    .map_err(|_| CtapStatus::Other)?;
                hk.expand(HKDF_INFO_AES, aes_key.as_mut())
                    .map_err(|_| CtapStatus::Other)?;
                Ok(Self::V2 { hmac_key, aes_key })
            }
        }
    }

    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> CtapResult<Vec<u8>> {
        if plaintext.is_empty() || !plaintext.len().is_multiple_of(AES_BLOCK_LEN) {
            return Err(CtapStatus::InvalidParameter);
        }
        match self {
            Self::V1 { key } => {
                let iv = [0u8; AES_BLOCK_LEN];
                let enc = cbc::Encryptor::<Aes256>::new((&**key).into(), (&iv).into());
                Ok(enc.encrypt_padded_vec::<NoPadding>(plaintext))
            }
            Self::V2 { aes_key, .. } => {
                let mut iv = [0u8; AES_BLOCK_LEN];
                rand::rng().fill_bytes(&mut iv);
                let enc = cbc::Encryptor::<Aes256>::new((&**aes_key).into(), (&iv).into());
                let ct = enc.encrypt_padded_vec::<NoPadding>(plaintext);
                let mut out = Vec::with_capacity(AES_BLOCK_LEN + ct.len());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }

    pub(crate) fn decrypt(&self, ciphertext: &[u8]) -> CtapResult<Zeroizing<Vec<u8>>> {
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(AES_BLOCK_LEN) {
            return Err(CtapStatus::InvalidParameter);
        }
        match self {
            Self::V1 { key } => {
                let iv = [0u8; AES_BLOCK_LEN];
                let dec = cbc::Decryptor::<Aes256>::new((&**key).into(), (&iv).into());
                let pt = dec
                    .decrypt_padded_vec::<NoPadding>(ciphertext)
                    .map_err(|_| CtapStatus::InvalidParameter)?;
                Ok(Zeroizing::new(pt))
            }
            Self::V2 { aes_key, .. } => {
                if ciphertext.len() < 2 * AES_BLOCK_LEN {
                    return Err(CtapStatus::InvalidParameter);
                }
                let (iv_slice, ct) = ciphertext.split_at(AES_BLOCK_LEN);
                let iv: &[u8; AES_BLOCK_LEN] = iv_slice
                    .try_into()
                    .map_err(|_| CtapStatus::InvalidParameter)?;
                let dec = cbc::Decryptor::<Aes256>::new((&**aes_key).into(), iv.into());
                let pt = dec
                    .decrypt_padded_vec::<NoPadding>(ct)
                    .map_err(|_| CtapStatus::InvalidParameter)?;
                Ok(Zeroizing::new(pt))
            }
        }
    }

    pub(crate) fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::V1 { key } => hmac_sha256(key.as_ref(), message)[..16].to_vec(),
            Self::V2 { hmac_key, .. } => hmac_sha256(hmac_key.as_ref(), message).to_vec(),
        }
    }

    pub(crate) fn verify(&self, message: &[u8], param: &[u8]) -> bool {
        let expected = self.authenticate(message);
        expected.as_slice().ct_eq(param).into()
    }
}

/// Active `pinUvAuthToken` issued by `getPinToken` or `getPinUvAuthTokenUsingPinWithPermissions`.
struct PinToken {
    value: Zeroizing<[u8; PIN_TOKEN_LEN]>,
    protocol: PinProtocol,
    permissions: PinPermissions,
    rp_id: Option<String>,
}

/// Supported `authenticatorClientPIN` subcommands (CTAP 2.1 Section 6.5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize_repr)]
#[repr(u8)]
enum ClientPinSubCommand {
    GetPinRetries = 0x01,
    GetKeyAgreement = 0x02,
    SetPin = 0x03,
    ChangePin = 0x04,
    GetPinToken = 0x05,
    GetPinUvAuthTokenUsingPinWithPermissions = 0x09,
}

#[derive(DeserializeIndexed)]
struct ClientPinRequest {
    #[serde(index = 0x01)]
    protocol: PinProtocol,
    #[serde(index = 0x02)]
    subcommand: ClientPinSubCommand,
    #[serde(index = 0x03, skip_serializing_if = "Option::is_none")]
    key_agreement: Option<CoseKey>,
    #[serde(
        index = 0x04,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pin_uv_auth_param: Option<Vec<u8>>,
    #[serde(
        index = 0x05,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    new_pin_enc: Option<Vec<u8>>,
    #[serde(
        index = 0x06,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pin_hash_enc: Option<Vec<u8>>,
    #[serde(index = 0x09, skip_serializing_if = "Option::is_none")]
    permissions: Option<PinPermissions>,
    #[serde(index = 0x0A, skip_serializing_if = "Option::is_none")]
    rp_id: Option<String>,
}

#[derive(Default, SerializeIndexed)]
struct ClientPinResponse {
    #[serde(index = 0x01, skip_serializing_if = "Option::is_none")]
    key_agreement: Option<CoseKey>,
    #[serde(
        index = 0x02,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pin_uv_auth_token: Option<Vec<u8>>,
    #[serde(index = 0x03, skip_serializing_if = "Option::is_none")]
    pin_retries: Option<u8>,
    #[serde(index = 0x04, skip_serializing_if = "Option::is_none")]
    power_cycle_state: Option<bool>,
}

/// Authenticator PIN state, ephemeral key agreement key, and active `pinUvAuthToken`.
pub(crate) struct PinState {
    key_agreement_key: SlotKey,
    pin_hash: Option<Zeroizing<[u8; PIN_HASH_LEN]>>,
    max_retries: u8,
    retries: u8,
    consecutive_failures: u8,
    min_pin_length: u8,
    min_pin_length_rp_ids: Vec<String>,
    force_pin_change: bool,
    active_token: Option<PinToken>,
}

impl FidoApplet {
    /// Dispatch a CTAP2 `authenticatorClientPIN` (`0x06`) request.
    pub(crate) fn handle_client_pin(&mut self, params: &[u8]) -> CtapResult<Option<Vec<u8>>> {
        self.pending.clear();
        self.pin.handle_client_pin(params)
    }
}

impl PinState {
    /// Initialize factory-fresh PIN state with a freshly generated ephemeral P-256 keypair.
    pub(crate) fn new() -> Self {
        Self {
            key_agreement_key: generate_key_agreement_key(),
            pin_hash: None,
            max_retries: DEFAULT_MAX_PIN_RETRIES,
            retries: DEFAULT_MAX_PIN_RETRIES,
            consecutive_failures: 0,
            min_pin_length: DEFAULT_MIN_PIN_LENGTH,
            min_pin_length_rp_ids: Vec::new(),
            force_pin_change: false,
            active_token: None,
        }
    }

    /// Restore factory-fresh PIN state (called on `authenticatorReset`).
    pub(crate) fn reset(&mut self) {
        self.key_agreement_key = generate_key_agreement_key();
        self.pin_hash = None;
        self.retries = self.max_retries;
        self.consecutive_failures = 0;
        self.min_pin_length = DEFAULT_MIN_PIN_LENGTH;
        self.min_pin_length_rp_ids.clear();
        self.force_pin_change = false;
        self.active_token = None;
    }

    /// Configure initial `max_retries` from [`crate::config::FidoConfig`].
    pub(crate) const fn set_max_retries(&mut self, max_retries: u8) {
        self.max_retries = max_retries;
        self.retries = max_retries;
    }

    /// Configure an initial Client PIN from [`crate::config::FidoConfig`].
    pub(crate) fn set_initial_pin(&mut self, pin: &str) {
        let digest = Sha256::digest(pin.as_bytes());
        let mut hash = Zeroizing::new([0u8; PIN_HASH_LEN]);
        hash.copy_from_slice(&digest[..PIN_HASH_LEN]);
        self.pin_hash = Some(hash);
        self.retries = self.max_retries;
        self.consecutive_failures = 0;
        self.force_pin_change = false;
    }

    /// Clear transient power-cycle lockout state, active token, and rotate the ephemeral key.
    pub(crate) fn power_cycle(&mut self) {
        self.consecutive_failures = 0;
        self.active_token = None;
        self.key_agreement_key = generate_key_agreement_key();
    }

    /// Return `true` if a Client PIN is currently configured.
    pub(crate) const fn is_pin_set(&self) -> bool {
        self.pin_hash.is_some()
    }

    /// Return the configured minimum PIN length in UTF-8 bytes.
    pub(crate) const fn min_pin_length(&self) -> u8 {
        self.min_pin_length
    }

    /// Return the RP IDs permitted to query the `minPinLength` extension.
    pub(crate) fn min_pin_length_rp_ids(&self) -> &[String] {
        &self.min_pin_length_rp_ids
    }

    /// Return `true` if the user is forced to change the PIN before normal operations.
    pub(crate) const fn force_pin_change(&self) -> bool {
        self.force_pin_change
    }

    /// Update the minimum PIN length (called by `authenticatorConfig::setMinPINLength`).
    ///
    /// Rejects decreasing below the current minimum or exceeding 63 bytes.
    pub(crate) fn set_min_pin_length(&mut self, new_min: u8) -> CtapResult<()> {
        if new_min < self.min_pin_length || usize::from(new_min) > MAX_PIN_BYTES {
            return Err(CtapStatus::PinPolicyViolation);
        }
        self.min_pin_length = new_min;
        Ok(())
    }

    /// Replace the list of RP IDs permitted to query the `minPinLength` extension.
    pub(crate) fn set_min_pin_length_rp_ids(&mut self, rp_ids: Vec<String>) {
        self.min_pin_length_rp_ids = rp_ids;
    }

    /// Mark that the PIN must be changed before further non-config token use.
    pub(crate) fn set_force_pin_change(&mut self) -> CtapResult<()> {
        if !self.is_pin_set() {
            return Err(CtapStatus::PinNotSet);
        }
        self.force_pin_change = true;
        Ok(())
    }

    /// Verify a `pinUvAuthParam` against the active `pinUvAuthToken`, checking
    /// protocol match, constant-time MAC validity, required permission, optional
    /// RP ID binding, and `forcePinChange` policy.
    pub(crate) fn verify_pin_uv_auth_param(
        &self,
        protocol: PinProtocol,
        param: &[u8],
        message: &[u8],
        required_perm: PinPermissions,
        rp_id: Option<&str>,
    ) -> CtapResult<()> {
        let token = self
            .active_token
            .as_ref()
            .ok_or(CtapStatus::PinAuthInvalid)?;
        if token.protocol != protocol {
            return Err(CtapStatus::PinAuthInvalid);
        }
        if !protocol.verify_token_auth(token.value.as_ref(), message, param) {
            return Err(CtapStatus::PinAuthInvalid);
        }
        if !token.permissions.contains(required_perm) {
            return Err(CtapStatus::UnauthorizedPermission);
        }
        if let Some(bound_rp) = token.rp_id.as_deref() {
            match rp_id {
                Some(req_rp) if req_rp == bound_rp => {}
                Some(_) => return Err(CtapStatus::UnauthorizedPermission),
                None if required_perm.is_rp_scoped() => {
                    return Err(CtapStatus::UnauthorizedPermission);
                }
                None => {}
            }
        }
        if self.force_pin_change && required_perm != PinPermissions::ACFG {
            return Err(CtapStatus::PinPolicyViolation);
        }
        Ok(())
    }

    /// Dispatch a CTAP2 `authenticatorClientPIN` (`0x06`) request.
    fn handle_client_pin(&mut self, params: &[u8]) -> CtapResult<Option<Vec<u8>>> {
        let req: ClientPinRequest = cbor::decode(params)?;

        tracing::debug!(protocol = ?req.protocol, subcmd = ?req.subcommand, "ctap2 authenticatorClientPIN");

        match req.subcommand {
            ClientPinSubCommand::GetPinRetries => self.handle_get_pin_retries().map(Some),
            ClientPinSubCommand::GetKeyAgreement => self.handle_get_key_agreement().map(Some),
            ClientPinSubCommand::SetPin => self.handle_set_pin(&req).map(|()| None),
            ClientPinSubCommand::ChangePin => self.handle_change_pin(&req).map(|()| None),
            ClientPinSubCommand::GetPinToken => self.handle_get_pin_token(&req).map(Some),
            ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions => {
                self.handle_get_pin_token_with_permissions(&req).map(Some)
            }
        }
    }

    fn handle_get_pin_retries(&self) -> CtapResult<Vec<u8>> {
        let power_cycle_state =
            self.retries > 0 && self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES;
        cbor::encode(&ClientPinResponse {
            pin_retries: Some(self.retries),
            power_cycle_state: Some(power_cycle_state),
            ..ClientPinResponse::default()
        })
    }

    fn handle_get_key_agreement(&self) -> CtapResult<Vec<u8>> {
        let cose_key =
            CoseKey::from_slot_key_with_alg(&self.key_agreement_key, CoseAlg::EcdhEsHkdf256)?;
        cbor::encode(&ClientPinResponse {
            key_agreement: Some(cose_key),
            ..ClientPinResponse::default()
        })
    }

    fn handle_set_pin(&mut self, req: &ClientPinRequest) -> CtapResult<()> {
        if self.pin_hash.is_some() {
            return Err(CtapStatus::NotAllowed);
        }

        let shared = self.derive_shared_secret(req.protocol, req.key_agreement.as_ref())?;
        let pin_uv_auth_param = req
            .pin_uv_auth_param
            .as_deref()
            .ok_or(CtapStatus::MissingParameter)?;
        let new_pin_enc = req
            .new_pin_enc
            .as_deref()
            .ok_or(CtapStatus::MissingParameter)?;

        if !shared.verify(new_pin_enc, pin_uv_auth_param) {
            return Err(CtapStatus::PinAuthInvalid);
        }

        let decrypted = shared.decrypt(new_pin_enc)?;
        let pin_hash = self.validate_and_hash_new_pin(&decrypted)?;

        self.pin_hash = Some(pin_hash);
        self.retries = self.max_retries;
        self.consecutive_failures = 0;
        self.force_pin_change = false;
        Ok(())
    }

    fn handle_change_pin(&mut self, req: &ClientPinRequest) -> CtapResult<()> {
        self.check_pin_usable()?;

        let shared = self.derive_shared_secret(req.protocol, req.key_agreement.as_ref())?;
        let pin_uv_auth_param = req
            .pin_uv_auth_param
            .as_deref()
            .ok_or(CtapStatus::MissingParameter)?;
        let new_pin_enc = req
            .new_pin_enc
            .as_deref()
            .ok_or(CtapStatus::MissingParameter)?;
        let pin_hash_enc = req
            .pin_hash_enc
            .as_deref()
            .ok_or(CtapStatus::MissingParameter)?;

        let mut auth_msg = Vec::with_capacity(new_pin_enc.len() + pin_hash_enc.len());
        auth_msg.extend_from_slice(new_pin_enc);
        auth_msg.extend_from_slice(pin_hash_enc);
        if !shared.verify(&auth_msg, pin_uv_auth_param) {
            return Err(CtapStatus::PinAuthInvalid);
        }

        self.verify_pin_hash_enc(&shared, pin_hash_enc)?;

        let decrypted_new = shared.decrypt(new_pin_enc)?;
        let new_hash = self.validate_and_hash_new_pin(&decrypted_new)?;

        self.pin_hash = Some(new_hash);
        self.retries = self.max_retries;
        self.consecutive_failures = 0;
        self.force_pin_change = false;
        self.active_token = None;
        Ok(())
    }

    fn handle_get_pin_token(&mut self, req: &ClientPinRequest) -> CtapResult<Vec<u8>> {
        self.issue_pin_token(
            req,
            PinPermissions::MC
                .union(PinPermissions::GA)
                .union(PinPermissions::CM),
            None,
        )
    }

    fn handle_get_pin_token_with_permissions(
        &mut self,
        req: &ClientPinRequest,
    ) -> CtapResult<Vec<u8>> {
        let permissions = req.permissions.ok_or(CtapStatus::MissingParameter)?;
        self.issue_pin_token(req, permissions, req.rp_id.clone())
    }

    fn issue_pin_token(
        &mut self,
        req: &ClientPinRequest,
        permissions: PinPermissions,
        rp_id: Option<String>,
    ) -> CtapResult<Vec<u8>> {
        self.check_pin_usable()?;

        let shared = self.derive_shared_secret(req.protocol, req.key_agreement.as_ref())?;
        let pin_hash_enc = req
            .pin_hash_enc
            .as_deref()
            .ok_or(CtapStatus::MissingParameter)?;

        self.verify_pin_hash_enc(&shared, pin_hash_enc)?;

        self.retries = self.max_retries;
        self.consecutive_failures = 0;

        if self.force_pin_change && permissions.has_other_than(PinPermissions::ACFG) {
            return Err(CtapStatus::PinPolicyViolation);
        }

        let mut token_bytes = Zeroizing::new([0u8; PIN_TOKEN_LEN]);
        rand::rng().fill_bytes(token_bytes.as_mut());

        let encrypted_token = shared.encrypt(token_bytes.as_ref())?;
        self.active_token = Some(PinToken {
            value: token_bytes,
            protocol: req.protocol,
            permissions,
            rp_id,
        });

        cbor::encode(&ClientPinResponse {
            pin_uv_auth_token: Some(encrypted_token),
            ..ClientPinResponse::default()
        })
    }

    fn check_pin_usable(&self) -> CtapResult<()> {
        if self.pin_hash.is_none() {
            return Err(CtapStatus::PinNotSet);
        }
        if self.retries == 0 {
            return Err(CtapStatus::PinBlocked);
        }
        if self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
            return Err(CtapStatus::PinAuthBlocked);
        }
        Ok(())
    }

    /// Derive a protocol-bound [`SharedSecret`] from a peer `COSE_Key` using the
    /// authenticator's current key-agreement key.
    pub(crate) fn derive_shared_secret_from_cose(
        &self,
        protocol: PinProtocol,
        peer_cose: &CoseKey,
    ) -> CtapResult<SharedSecret> {
        if peer_cose.alg != CoseAlg::EcdhEsHkdf256 {
            return Err(CtapStatus::InvalidParameter);
        }
        let PublicKey::Point(peer_point) = &peer_cose.public_key else {
            return Err(CtapStatus::InvalidParameter);
        };
        let z = Zeroizing::new(
            self.key_agreement_key
                .ecdh(peer_point)
                .map_err(|_| CtapStatus::InvalidParameter)?,
        );
        SharedSecret::derive(protocol, &z)
    }

    fn derive_shared_secret(
        &self,
        protocol: PinProtocol,
        key_agreement: Option<&CoseKey>,
    ) -> CtapResult<SharedSecret> {
        let peer_cose = key_agreement.ok_or(CtapStatus::MissingParameter)?;
        self.derive_shared_secret_from_cose(protocol, peer_cose)
    }

    fn verify_pin_hash_enc(
        &mut self,
        shared: &SharedSecret,
        pin_hash_enc: &[u8],
    ) -> CtapResult<()> {
        let decrypted = shared.decrypt(pin_hash_enc)?;
        if decrypted.len() != PIN_HASH_LEN {
            return Err(CtapStatus::PinInvalid);
        }
        let expected = self.pin_hash.as_ref().ok_or(CtapStatus::PinNotSet)?;
        let matched: bool = expected.as_ref().ct_eq(decrypted.as_slice()).into();
        if !matched {
            self.retries = self.retries.saturating_sub(1);
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.key_agreement_key = generate_key_agreement_key();
            self.active_token = None;
            if self.retries == 0 {
                return Err(CtapStatus::PinBlocked);
            }
            if self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                return Err(CtapStatus::PinAuthBlocked);
            }
            return Err(CtapStatus::PinInvalid);
        }
        Ok(())
    }

    fn validate_and_hash_new_pin(
        &self,
        padded: &[u8],
    ) -> CtapResult<Zeroizing<[u8; PIN_HASH_LEN]>> {
        if padded.len() < PADDED_PIN_MIN_LEN {
            return Err(CtapStatus::PinPolicyViolation);
        }
        let trimmed_len = padded
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |last| last + 1);
        let pin_bytes = &padded[..trimmed_len];

        if core::str::from_utf8(pin_bytes).is_err() {
            return Err(CtapStatus::InvalidParameter);
        }
        if pin_bytes.len() < usize::from(self.min_pin_length) || pin_bytes.len() > MAX_PIN_BYTES {
            return Err(CtapStatus::PinPolicyViolation);
        }

        let digest = Sha256::digest(pin_bytes);
        let mut hash = Zeroizing::new([0u8; PIN_HASH_LEN]);
        hash.copy_from_slice(&digest[..PIN_HASH_LEN]);
        Ok(hash)
    }
}

fn generate_key_agreement_key() -> SlotKey {
    SlotKey::generate(KeyAlg::P256).expect("ephemeral P-256 key agreement generation")
}

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA-256 accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use ciborium::Value;

    use super::*;

    /// Platform-side helper that speaks `ClientPIN` v1 or v2 against a [`PinState`].
    struct TestClient {
        protocol: PinProtocol,
    }

    impl TestClient {
        fn new(protocol: PinProtocol) -> Self {
            Self { protocol }
        }

        fn key_agreement(&self, state: &mut PinState) -> (CoseKey, SharedSecret) {
            let req = cbor::encode_canonical(&Value::Map(vec![
                (Value::from(0x01), Value::from(self.protocol as u8)),
                (
                    Value::from(0x02),
                    Value::from(ClientPinSubCommand::GetKeyAgreement as u8),
                ),
            ]))
            .unwrap();
            let resp = state.handle_client_pin(&req).unwrap().unwrap();
            let Value::Map(entries) = cbor::decode_value(&resp).unwrap() else {
                panic!("expected CBOR map");
            };
            let auth_cose: CoseKey =
                cbor::from_value(cbor::map_get(&entries, &Value::from(0x01)).unwrap()).unwrap();
            let PublicKey::Point(auth_point) = &auth_cose.public_key else {
                panic!("expected P-256 point");
            };

            let platform_key = SlotKey::generate(KeyAlg::P256).unwrap();
            let platform_cose =
                CoseKey::from_slot_key_with_alg(&platform_key, CoseAlg::EcdhEsHkdf256).unwrap();
            let z = platform_key.ecdh(auth_point).unwrap();
            let shared = SharedSecret::derive(self.protocol, &z).unwrap();
            (platform_cose, shared)
        }

        fn get_retries(&self, state: &mut PinState) -> (u8, bool) {
            let req = cbor::encode_canonical(&Value::Map(vec![
                (Value::from(0x01), Value::from(self.protocol as u8)),
                (
                    Value::from(0x02),
                    Value::from(ClientPinSubCommand::GetPinRetries as u8),
                ),
            ]))
            .unwrap();
            let resp = state.handle_client_pin(&req).unwrap().unwrap();
            let Value::Map(entries) = cbor::decode_value(&resp).unwrap() else {
                panic!("expected CBOR map");
            };
            let retries: u8 =
                cbor::from_value(cbor::map_get(&entries, &Value::from(0x03)).unwrap()).unwrap();
            let power_cycle: bool =
                cbor::from_value(cbor::map_get(&entries, &Value::from(0x04)).unwrap()).unwrap();
            (retries, power_cycle)
        }

        fn set_pin(&self, state: &mut PinState, pin: &str) -> CtapResult<()> {
            let (platform_cose, shared) = self.key_agreement(state);
            let mut padded = [0u8; 64];
            padded[..pin.len()].copy_from_slice(pin.as_bytes());
            let new_pin_enc = shared.encrypt(&padded).unwrap();
            let auth_param = shared.authenticate(&new_pin_enc);

            let req = cbor::encode_canonical(&Value::Map(vec![
                (Value::from(0x01), Value::from(self.protocol as u8)),
                (
                    Value::from(0x02),
                    Value::from(ClientPinSubCommand::SetPin as u8),
                ),
                (Value::from(0x03), Value::serialized(&platform_cose).unwrap()),
                (Value::from(0x04), Value::Bytes(auth_param)),
                (Value::from(0x05), Value::Bytes(new_pin_enc)),
            ]))
            .unwrap();
            state.handle_client_pin(&req).map(|_| ())
        }

        fn change_pin(&self, state: &mut PinState, old_pin: &str, new_pin: &str) -> CtapResult<()> {
            let (platform_cose, shared) = self.key_agreement(state);
            let old_hash = &Sha256::digest(old_pin.as_bytes())[..16];
            let pin_hash_enc = shared.encrypt(old_hash).unwrap();

            let mut padded = [0u8; 64];
            padded[..new_pin.len()].copy_from_slice(new_pin.as_bytes());
            let new_pin_enc = shared.encrypt(&padded).unwrap();

            let mut msg = Vec::new();
            msg.extend_from_slice(&new_pin_enc);
            msg.extend_from_slice(&pin_hash_enc);
            let auth_param = shared.authenticate(&msg);

            let req = cbor::encode_canonical(&Value::Map(vec![
                (Value::from(0x01), Value::from(self.protocol as u8)),
                (
                    Value::from(0x02),
                    Value::from(ClientPinSubCommand::ChangePin as u8),
                ),
                (Value::from(0x03), Value::serialized(&platform_cose).unwrap()),
                (Value::from(0x04), Value::Bytes(auth_param)),
                (Value::from(0x05), Value::Bytes(new_pin_enc)),
                (Value::from(0x06), Value::Bytes(pin_hash_enc)),
            ]))
            .unwrap();
            state.handle_client_pin(&req).map(|_| ())
        }

        fn get_pin_token(&self, state: &mut PinState, pin: &str) -> CtapResult<Vec<u8>> {
            let (platform_cose, shared) = self.key_agreement(state);
            let hash = &Sha256::digest(pin.as_bytes())[..16];
            let pin_hash_enc = shared.encrypt(hash).unwrap();

            let req = cbor::encode_canonical(&Value::Map(vec![
                (Value::from(0x01), Value::from(self.protocol as u8)),
                (
                    Value::from(0x02),
                    Value::from(ClientPinSubCommand::GetPinToken as u8),
                ),
                (Value::from(0x03), Value::serialized(&platform_cose).unwrap()),
                (Value::from(0x06), Value::Bytes(pin_hash_enc)),
            ]))
            .unwrap();
            let resp = state.handle_client_pin(&req)?.unwrap();
            let Value::Map(entries) = cbor::decode_value(&resp).unwrap() else {
                panic!("expected CBOR map");
            };
            let enc_token = cbor::map_get(&entries, &Value::from(0x02))
                .unwrap()
                .as_bytes()
                .unwrap();
            Ok(shared.decrypt(enc_token).unwrap().to_vec())
        }

        fn get_token_with_permissions(
            &self,
            state: &mut PinState,
            pin: &str,
            perms: u8,
            rp_id: Option<&str>,
        ) -> CtapResult<Vec<u8>> {
            let (platform_cose, shared) = self.key_agreement(state);
            let hash = &Sha256::digest(pin.as_bytes())[..16];
            let pin_hash_enc = shared.encrypt(hash).unwrap();

            let mut entries = vec![
                (Value::from(0x01), Value::from(self.protocol as u8)),
                (
                    Value::from(0x02),
                    Value::from(
                        ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions as u8,
                    ),
                ),
                (Value::from(0x03), Value::serialized(&platform_cose).unwrap()),
                (Value::from(0x06), Value::Bytes(pin_hash_enc)),
                (Value::from(0x09), Value::from(perms)),
            ];
            if let Some(rp) = rp_id {
                entries.push((Value::from(0x0A), Value::from(rp)));
            }
            let req = cbor::encode_canonical(&Value::Map(entries)).unwrap();
            let resp = state.handle_client_pin(&req)?.unwrap();
            let Value::Map(resp_entries) = cbor::decode_value(&resp).unwrap() else {
                panic!("expected CBOR map");
            };
            let enc_token = cbor::map_get(&resp_entries, &Value::from(0x02))
                .unwrap()
                .as_bytes()
                .unwrap();
            Ok(shared.decrypt(enc_token).unwrap().to_vec())
        }
    }

    #[test]
    fn client_pin_v1_and_v2_lifecycle_and_permissions() {
        for protocol in [PinProtocol::V1, PinProtocol::V2] {
            let mut state = PinState::new();
            let client = TestClient::new(protocol);

            assert!(!state.is_pin_set());
            assert_eq!(client.get_retries(&mut state), (8, false));

            // Short PIN rejected by policy
            assert_eq!(
                client.set_pin(&mut state, "123"),
                Err(CtapStatus::PinPolicyViolation)
            );

            // Set valid PIN; setting a second time is rejected
            client.set_pin(&mut state, "1234").unwrap();
            assert!(state.is_pin_set());
            assert_eq!(
                client.set_pin(&mut state, "5678"),
                Err(CtapStatus::NotAllowed)
            );

            // Change PIN and obtain legacy pinToken (mc | ga)
            client.change_pin(&mut state, "1234", "987654").unwrap();
            let legacy_token = client.get_pin_token(&mut state, "987654").unwrap();
            assert_eq!(legacy_token.len(), PIN_TOKEN_LEN);

            let msg = b"client-data-hash-payload";
            let param = protocol.authenticate_token(&legacy_token, msg);
            assert_eq!(
                param.len(),
                if protocol == PinProtocol::V1 { 16 } else { 32 }
            );
            state
                .verify_pin_uv_auth_param(protocol, &param, msg, PinPermissions::MC, Some("a.com"))
                .unwrap();
            state
                .verify_pin_uv_auth_param(protocol, &param, msg, PinPermissions::GA, Some("b.com"))
                .unwrap();
            assert_eq!(
                state.verify_pin_uv_auth_param(protocol, &param, msg, PinPermissions::ACFG, None),
                Err(CtapStatus::UnauthorizedPermission)
            );

            // Protocol mismatch rejected
            let other = if protocol == PinProtocol::V1 {
                PinProtocol::V2
            } else {
                PinProtocol::V1
            };
            assert_eq!(
                state.verify_pin_uv_auth_param(other, &param, msg, PinPermissions::MC, None),
                Err(CtapStatus::PinAuthInvalid)
            );

            // Scoped token with permissions + rpId
            let scoped_token = client
                .get_token_with_permissions(&mut state, "987654", 0x01 | 0x20, Some("example.com"))
                .unwrap();
            let scoped_param = protocol.authenticate_token(&scoped_token, msg);
            state
                .verify_pin_uv_auth_param(
                    protocol,
                    &scoped_param,
                    msg,
                    PinPermissions::MC,
                    Some("example.com"),
                )
                .unwrap();
            state
                .verify_pin_uv_auth_param(protocol, &scoped_param, msg, PinPermissions::ACFG, None)
                .unwrap();
            assert_eq!(
                state.verify_pin_uv_auth_param(
                    protocol,
                    &scoped_param,
                    msg,
                    PinPermissions::MC,
                    Some("other.com"),
                ),
                Err(CtapStatus::UnauthorizedPermission)
            );
            assert_eq!(
                state.verify_pin_uv_auth_param(
                    protocol,
                    &scoped_param,
                    msg,
                    PinPermissions::GA,
                    None
                ),
                Err(CtapStatus::UnauthorizedPermission)
            );
        }
    }

    #[test]
    fn wrong_pin_decrements_retries_soft_locks_and_blocks() {
        let mut state = PinState::new();
        let client = TestClient::new(PinProtocol::V2);
        client.set_pin(&mut state, "correct").unwrap();

        // 3 consecutive wrong attempts trigger soft lockout (PinAuthBlocked)
        assert_eq!(
            client.get_pin_token(&mut state, "wrong"),
            Err(CtapStatus::PinInvalid)
        );
        assert_eq!(client.get_retries(&mut state), (7, false));

        assert_eq!(
            client.get_pin_token(&mut state, "wrong"),
            Err(CtapStatus::PinInvalid)
        );
        assert_eq!(client.get_retries(&mut state), (6, false));

        assert_eq!(
            client.get_pin_token(&mut state, "wrong"),
            Err(CtapStatus::PinAuthBlocked)
        );
        assert_eq!(client.get_retries(&mut state), (5, true));

        // Even the correct PIN is rejected until power cycle
        assert_eq!(
            client.get_pin_token(&mut state, "correct"),
            Err(CtapStatus::PinAuthBlocked)
        );

        // Power cycle clears soft lockout without restoring retries
        state.power_cycle();
        assert_eq!(client.get_retries(&mut state), (5, false));

        // Burn remaining 5 retries across power cycles to reach permanent PinBlocked
        for expected_err in [
            CtapStatus::PinInvalid,
            CtapStatus::PinInvalid,
            CtapStatus::PinAuthBlocked,
        ] {
            assert_eq!(client.get_pin_token(&mut state, "wrong"), Err(expected_err));
        }
        state.power_cycle();
        assert_eq!(
            client.get_pin_token(&mut state, "wrong"),
            Err(CtapStatus::PinInvalid)
        );
        assert_eq!(
            client.get_pin_token(&mut state, "wrong"),
            Err(CtapStatus::PinBlocked)
        );
        assert_eq!(client.get_retries(&mut state), (0, false));

        // Power cycle cannot clear permanent block
        state.power_cycle();
        assert_eq!(
            client.get_pin_token(&mut state, "correct"),
            Err(CtapStatus::PinBlocked)
        );
    }
}
