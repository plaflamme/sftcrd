//! CTAP2 `authenticatorGetAssertion` (`0x02`) and `authenticatorGetNextAssertion` (`0x08`)
//! command handlers (CTAP 2.1 Sections 6.2 & 6.3).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use serde_indexed::{DeserializeIndexed, SerializeIndexed};
use zeroize::Zeroizing;

use crate::cbor;
use crate::cose::CoseKey;
use crate::credential::{
    AuthDataFlags, Credential, CredentialId, CredentialStore, PublicKeyCredentialDescriptor,
    RpIdHash, UserEntity, build_auth_data,
};
use crate::fido::{FidoApplet, UserPresencePolicy};
use crate::pending::PendingOperation;
use crate::pin::{PinPermissions, PinProtocol, PinState, SharedSecret, hmac_sha256};
use crate::status::{CtapResult, CtapStatus};

const CLIENT_DATA_HASH_LEN: usize = 32;
const HMAC_SALT_LEN: usize = 32;

#[derive(DeserializeIndexed)]
struct HmacSecretInput {
    #[serde(index = 0x01)]
    key_agreement: CoseKey,
    #[serde(index = 0x02, with = "serde_bytes")]
    salt_enc: Vec<u8>,
    #[serde(index = 0x03, with = "serde_bytes")]
    salt_auth: Vec<u8>,
    #[serde(index = 0x04, skip_serializing_if = "Option::is_none")]
    pin_uv_auth_protocol: Option<PinProtocol>,
}

#[derive(Deserialize)]
struct GetAssertionExtensions {
    #[serde(rename = "hmac-secret")]
    hmac_secret: Option<HmacSecretInput>,
}

#[derive(Deserialize)]
struct GetAssertionOptions {
    up: Option<bool>,
    uv: Option<bool>,
    rk: Option<bool>,
}

#[derive(DeserializeIndexed)]
struct GetAssertionRequest {
    #[serde(index = 0x01)]
    rp_id: String,
    #[serde(index = 0x02, with = "serde_bytes")]
    client_data_hash: Vec<u8>,
    #[serde(index = 0x03, skip_serializing_if = "Option::is_none")]
    allow_list: Option<Vec<PublicKeyCredentialDescriptor>>,
    #[serde(index = 0x04, skip_serializing_if = "Option::is_none")]
    extensions: Option<GetAssertionExtensions>,
    #[serde(index = 0x05, skip_serializing_if = "Option::is_none")]
    options: Option<GetAssertionOptions>,
    #[serde(
        index = 0x06,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pin_uv_auth_param: Option<Vec<u8>>,
    #[serde(index = 0x07, skip_serializing_if = "Option::is_none")]
    pin_uv_auth_protocol: Option<PinProtocol>,
}

#[derive(Serialize)]
struct HmacSecretOutputExt {
    #[serde(rename = "hmac-secret", with = "serde_bytes")]
    hmac_secret: Vec<u8>,
}

#[derive(SerializeIndexed)]
struct GetAssertionResponse {
    #[serde(index = 0x01)]
    credential: PublicKeyCredentialDescriptor,
    #[serde(index = 0x02, with = "serde_bytes")]
    auth_data: Vec<u8>,
    #[serde(index = 0x03, with = "serde_bytes")]
    signature: Vec<u8>,
    #[serde(index = 0x04, skip_serializing_if = "Option::is_none")]
    user: Option<UserEntity>,
    #[serde(index = 0x05, skip_serializing_if = "Option::is_none")]
    number_of_credentials: Option<u32>,
}

/// Queued assertion responses awaiting `authenticatorGetNextAssertion` (`0x08`).
pub(crate) struct PendingAssertions {
    remaining: VecDeque<Vec<u8>>,
}

impl PendingAssertions {
    /// Wrap remaining encoded assertion payloads, returning `None` if empty.
    fn from_queue(remaining: VecDeque<Vec<u8>>) -> Option<Self> {
        (!remaining.is_empty()).then_some(Self { remaining })
    }

    /// Pop the next queued assertion payload.
    pub(crate) fn pop_next(&mut self) -> Option<Vec<u8>> {
        self.remaining.pop_front()
    }

    /// Return `true` if no further assertions remain queued.
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

struct HmacSecretRequest {
    shared: SharedSecret,
    salt1: Zeroizing<[u8; HMAC_SALT_LEN]>,
    salt2: Option<Zeroizing<[u8; HMAC_SALT_LEN]>>,
}

impl HmacSecretRequest {
    fn evaluate(&self, cred_hmac_key: &[u8; 32]) -> CtapResult<Vec<u8>> {
        let mut raw = Zeroizing::new(Vec::with_capacity(
            if self.salt2.is_some() { 64 } else { 32 },
        ));
        raw.extend_from_slice(&hmac_sha256(cred_hmac_key, self.salt1.as_ref()));
        if let Some(salt2) = &self.salt2 {
            raw.extend_from_slice(&hmac_sha256(cred_hmac_key, salt2.as_ref()));
        }
        self.shared.encrypt(&raw)
    }
}

enum MatchedCredential {
    Discoverable(usize),
    Wrapped(Box<Credential>),
}

impl FidoApplet {
    /// Dispatch a CTAP2 `authenticatorGetAssertion` (`0x02`) request.
    pub(crate) fn handle_get_assertion(&mut self, params: &[u8]) -> CtapResult<Vec<u8>> {
        self.pending.clear();
        let (first, remaining) = handle_get_assertion(
            params,
            self.up_policy,
            &self.wrapping_secret,
            &self.pin,
            self.always_uv,
            &mut self.credentials,
        )?;
        self.pending = remaining.map_or(PendingOperation::Idle, PendingOperation::Assertions);
        Ok(first)
    }

    /// Dispatch a CTAP2 `authenticatorGetNextAssertion` (`0x08`) request.
    pub(crate) fn handle_get_next_assertion(&mut self, params: &[u8]) -> CtapResult<Vec<u8>> {
        let PendingOperation::Assertions(queue) = &mut self.pending else {
            self.pending.clear();
            return Err(CtapStatus::NotAllowed);
        };
        let result = handle_get_next_assertion(params, queue);
        if queue.is_empty() {
            self.pending.clear();
        }
        result
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_get_assertion(
    params: &[u8],
    up_policy: UserPresencePolicy,
    wrapping_secret: &[u8; 32],
    pin: &PinState,
    always_uv: bool,
    credentials: &mut CredentialStore,
) -> CtapResult<(Vec<u8>, Option<PendingAssertions>)> {
    let req: GetAssertionRequest = cbor::decode(params)?;

    if req.client_data_hash.len() != CLIENT_DATA_HASH_LEN {
        return Err(CtapStatus::InvalidLength);
    }

    let hmac_secret_req = parse_hmac_secret(
        req.extensions.as_ref().and_then(|e| e.hmac_secret.as_ref()),
        pin,
    )?;
    let up = validate_options(req.options.as_ref())?;

    tracing::debug!(
        rp_id = %req.rp_id,
        has_allow_list = req.allow_list.is_some(),
        up,
        "ctap2 authenticatorGetAssertion"
    );

    let uv_performed = verify_pin_uv(
        req.pin_uv_auth_param.as_deref(),
        req.pin_uv_auth_protocol,
        &req.client_data_hash,
        &req.rp_id,
        pin,
        up,
        up_policy,
    )?;

    let rp_id_hash = RpIdHash::from_rp_id(&req.rp_id);
    let has_allow_list = req.allow_list.is_some();
    let matches = find_matching_credentials(
        &req.rp_id,
        rp_id_hash,
        req.allow_list.as_deref(),
        uv_performed,
        wrapping_secret,
        credentials,
    );

    if matches.is_empty() {
        return Err(CtapStatus::NoCredentials);
    }

    if up {
        if always_uv && !uv_performed {
            return Err(if pin.is_pin_set() {
                CtapStatus::PinRequired
            } else {
                CtapStatus::PinNotSet
            });
        }
        up_policy.check()?;
    }

    let total = matches.len();
    let mut encoded_assertions = VecDeque::with_capacity(if up { total } else { 1 });

    for (idx, matched) in matches.iter().enumerate() {
        let include_count = (idx == 0 && up && total > 1).then_some(total);
        let encoded = build_single_assertion(
            matched,
            rp_id_hash,
            &req.client_data_hash,
            up,
            uv_performed,
            !has_allow_list,
            hmac_secret_req.as_ref(),
            include_count,
            credentials,
        )?;
        encoded_assertions.push_back(encoded);
        if !up {
            break;
        }
    }

    let first = encoded_assertions
        .pop_front()
        .ok_or(CtapStatus::NoCredentials)?;
    Ok((first, PendingAssertions::from_queue(encoded_assertions)))
}

fn handle_get_next_assertion(
    params: &[u8],
    queue: &mut PendingAssertions,
) -> CtapResult<Vec<u8>> {
    if !params.is_empty() {
        return Err(CtapStatus::InvalidLength);
    }
    tracing::debug!("ctap2 authenticatorGetNextAssertion");
    queue.pop_next().ok_or(CtapStatus::NotAllowed)
}

fn validate_options(options: Option<&GetAssertionOptions>) -> CtapResult<bool> {
    let Some(opts) = options else {
        return Ok(true);
    };
    if opts.rk.is_some() {
        return Err(CtapStatus::InvalidOption);
    }
    if opts.uv == Some(true) {
        return Err(CtapStatus::UnsupportedOption);
    }
    Ok(opts.up.unwrap_or(true))
}

fn parse_hmac_secret(
    input: Option<&HmacSecretInput>,
    pin: &PinState,
) -> CtapResult<Option<HmacSecretRequest>> {
    let Some(hs) = input else {
        return Ok(None);
    };
    let protocol = hs.pin_uv_auth_protocol.unwrap_or(PinProtocol::V1);
    let shared = pin.derive_shared_secret_from_cose(protocol, &hs.key_agreement)?;
    if !shared.verify(&hs.salt_enc, &hs.salt_auth) {
        return Err(CtapStatus::PinAuthInvalid);
    }

    let decrypted = shared.decrypt(&hs.salt_enc)?;
    match decrypted.len() {
        HMAC_SALT_LEN => {
            let mut salt1 = Zeroizing::new([0u8; HMAC_SALT_LEN]);
            salt1.copy_from_slice(&decrypted);
            Ok(Some(HmacSecretRequest {
                shared,
                salt1,
                salt2: None,
            }))
        }
        len if len == 2 * HMAC_SALT_LEN => {
            let mut salt1 = Zeroizing::new([0u8; HMAC_SALT_LEN]);
            let mut salt2 = Zeroizing::new([0u8; HMAC_SALT_LEN]);
            salt1.copy_from_slice(&decrypted[..HMAC_SALT_LEN]);
            salt2.copy_from_slice(&decrypted[HMAC_SALT_LEN..]);
            Ok(Some(HmacSecretRequest {
                shared,
                salt1,
                salt2: Some(salt2),
            }))
        }
        _ => Err(CtapStatus::InvalidLength),
    }
}

fn verify_pin_uv(
    pin_uv_auth_param: Option<&[u8]>,
    pin_uv_auth_protocol: Option<PinProtocol>,
    client_data_hash: &[u8],
    rp_id: &str,
    pin: &PinState,
    up: bool,
    up_policy: UserPresencePolicy,
) -> CtapResult<bool> {
    let Some(param) = pin_uv_auth_param else {
        return Ok(false);
    };
    if param.is_empty() {
        if up {
            up_policy.check()?;
        }
        return Err(if pin.is_pin_set() {
            CtapStatus::PinAuthInvalid
        } else {
            CtapStatus::PinNotSet
        });
    }
    let protocol = pin_uv_auth_protocol.ok_or(CtapStatus::MissingParameter)?;
    if !pin.is_pin_set() {
        return Err(CtapStatus::PinNotSet);
    }
    pin.verify_pin_uv_auth_param(
        protocol,
        param,
        client_data_hash,
        PinPermissions::GA,
        Some(rp_id),
    )?;
    Ok(true)
}

fn find_matching_credentials(
    rp_id: &str,
    rp_id_hash: RpIdHash,
    allow_list: Option<&[PublicKeyCredentialDescriptor]>,
    uv_performed: bool,
    wrapping_secret: &[u8; 32],
    credentials: &CredentialStore,
) -> Vec<MatchedCredential> {
    let mut matched = Vec::new();
    if let Some(descriptors) = allow_list {
        let mut seen: Vec<&[u8]> = Vec::new();
        for desc in descriptors {
            if desc.cred_type != "public-key" {
                continue;
            }
            let id = desc.id.as_bytes();
            if seen.contains(&id) {
                continue;
            }
            if let Some(idx) = credentials.find_discoverable_by_id(rp_id, id) {
                if let Some(stored) = credentials.get(idx)
                    && stored
                        .credential()
                        .cred_protect()
                        .allows_assertion(true, uv_performed)
                {
                    seen.push(id);
                    matched.push(MatchedCredential::Discoverable(idx));
                }
            } else if let Some(cred) = Credential::from_wrapped(wrapping_secret, id, rp_id_hash)
                && cred.cred_protect().allows_assertion(true, uv_performed)
            {
                seen.push(id);
                matched.push(MatchedCredential::Wrapped(Box::new(cred)));
            }
        }
    } else {
        for idx in credentials.find_discoverable_for_rp(rp_id) {
            if let Some(stored) = credentials.get(idx)
                && stored
                    .credential()
                    .cred_protect()
                    .allows_assertion(false, uv_performed)
            {
                matched.push(MatchedCredential::Discoverable(idx));
            }
        }
    }
    matched
}

#[allow(clippy::too_many_arguments)]
fn build_single_assertion(
    matched: &MatchedCredential,
    rp_id_hash: RpIdHash,
    client_data_hash: &[u8],
    up: bool,
    uv_performed: bool,
    include_user_entity: bool,
    hmac_secret_req: Option<&HmacSecretRequest>,
    number_of_credentials: Option<usize>,
    credentials: &mut CredentialStore,
) -> CtapResult<Vec<u8>> {
    let (cred, sign_count, user) = match matched {
        MatchedCredential::Discoverable(idx) => {
            let stored = credentials.get_mut(*idx).ok_or(CtapStatus::NoCredentials)?;
            let sign_count = stored.increment_sign_count();
            let user = include_user_entity.then(|| stored.user_entity(uv_performed));
            (stored.credential(), sign_count, user)
        }
        MatchedCredential::Wrapped(cred) => {
            (cred.as_ref(), credentials.next_global_sign_count(), None)
        }
    };

    let hmac_ext = match (hmac_secret_req, cred.hmac_secret_key()) {
        (Some(req), Some(secret)) => Some(HmacSecretOutputExt {
            hmac_secret: req.evaluate(secret)?,
        }),
        _ => None,
    };

    let auth_data = build_auth_data(
        rp_id_hash,
        AuthDataFlags::new().with_up(up).with_uv(uv_performed),
        sign_count,
        None,
        hmac_ext.as_ref(),
    )?;
    let signature = cred.sign(&auth_data, client_data_hash)?;

    encode_assertion_response(
        cred.id().clone(),
        auth_data,
        signature,
        user,
        number_of_credentials,
    )
}

fn encode_assertion_response(
    cred_id: CredentialId,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    user: Option<UserEntity>,
    number_of_credentials: Option<usize>,
) -> CtapResult<Vec<u8>> {
    let number_of_credentials = number_of_credentials
        .map(|count| u32::try_from(count).map_err(|_| CtapStatus::Other))
        .transpose()?;
    let response = GetAssertionResponse {
        credential: PublicKeyCredentialDescriptor {
            cred_type: "public-key".to_owned(),
            id: cred_id,
        },
        auth_data,
        signature,
        user,
        number_of_credentials,
    };
    cbor::encode(&response)
}
