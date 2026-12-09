//! CTAP 2.1 `authenticatorCredentialManagement` (`0x0A` and `0x41` preview alias)
//! command handler (CTAP 2.1 Section 6.8).

use std::collections::VecDeque;

use ciborium::Value;
use serde_indexed::{DeserializeIndexed, SerializeIndexed};
use serde_repr::Deserialize_repr;

use crate::cbor;
use crate::cose::CoseKey;
use crate::credential::{
    CredProtect, CredentialStore, PublicKeyCredentialDescriptor, RpEntity, RpIdHash, UserEntity,
};
use crate::fido::FidoApplet;
use crate::pending::PendingOperation;
use crate::pin::{PinPermissions, PinProtocol, PinState};
use crate::status::{CtapResult, CtapStatus};

/// Supported `authenticatorCredentialManagement` subcommands (CTAP 2.1 Section 6.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize_repr)]
#[repr(u8)]
enum CredMgmtSubCommand {
    GetCredsMetadata = 0x01,
    EnumerateRpsBegin = 0x02,
    EnumerateRpsGetNextRp = 0x03,
    EnumerateCredentialsBegin = 0x04,
    EnumerateCredentialsGetNextCredential = 0x05,
    DeleteCredential = 0x06,
    UpdateUserInformation = 0x07,
}

impl CredMgmtSubCommand {
    const fn requires_auth(self) -> bool {
        !matches!(
            self,
            Self::EnumerateRpsGetNextRp | Self::EnumerateCredentialsGetNextCredential
        )
    }
}

#[derive(DeserializeIndexed)]
struct CredMgmtRequest {
    #[serde(index = 0x01)]
    subcommand: CredMgmtSubCommand,
    #[serde(index = 0x02, skip_serializing_if = "Option::is_none")]
    subcommand_params: Option<Value>,
    #[serde(index = 0x03, skip_serializing_if = "Option::is_none")]
    pin_uv_auth_protocol: Option<PinProtocol>,
    #[serde(
        index = 0x04,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pin_uv_auth_param: Option<Vec<u8>>,
}

#[derive(DeserializeIndexed)]
struct CredMgmtSubParams {
    #[serde(
        index = 0x01,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    rp_id_hash: Option<Vec<u8>>,
    #[serde(index = 0x02, skip_serializing_if = "Option::is_none")]
    credential_id: Option<PublicKeyCredentialDescriptor>,
    #[serde(index = 0x03, skip_serializing_if = "Option::is_none")]
    user: Option<UserEntity>,
}

#[derive(SerializeIndexed)]
struct CredsMetadataResponse {
    #[serde(index = 0x01)]
    existing_resident_credentials_count: u32,
    #[serde(index = 0x02)]
    max_possible_remaining_resident_credentials_count: u32,
}

#[derive(SerializeIndexed)]
struct EnumerateRpResponse {
    #[serde(index = 0x03)]
    rp: RpEntity,
    #[serde(index = 0x04, with = "serde_bytes")]
    rp_id_hash: Vec<u8>,
    #[serde(index = 0x05, skip_serializing_if = "Option::is_none")]
    total_rps: Option<u32>,
}

#[derive(SerializeIndexed)]
struct EnumerateCredResponse {
    #[serde(index = 0x06)]
    user: UserEntity,
    #[serde(index = 0x07)]
    credential_id: PublicKeyCredentialDescriptor,
    #[serde(index = 0x08)]
    public_key: CoseKey,
    #[serde(index = 0x09, skip_serializing_if = "Option::is_none")]
    total_credentials: Option<u32>,
    #[serde(index = 0x0A)]
    cred_protect: CredProtect,
}

struct EnumeratedRp {
    rp: RpEntity,
    id_hash: RpIdHash,
}

struct EnumeratedCredential {
    user: UserEntity,
    credential_id: PublicKeyCredentialDescriptor,
    public_key: CoseKey,
    cred_protect: CredProtect,
}

/// Active multi-step enumeration state for `authenticatorCredentialManagement`.
pub(crate) struct CredMgmtEnumeration(EnumerationKind);

enum EnumerationKind {
    Rps(VecDeque<EnumeratedRp>),
    Credentials(VecDeque<EnumeratedCredential>),
}

impl FidoApplet {
    /// Dispatch a CTAP 2.1 `authenticatorCredentialManagement` (`0x0A` / `0x41`) request.
    pub(crate) fn handle_credential_management(
        &mut self,
        params: &[u8],
    ) -> CtapResult<Option<Vec<u8>>> {
        let mut state = match std::mem::take(&mut self.pending) {
            PendingOperation::CredMgmt(enumeration) => Some(enumeration),
            PendingOperation::Idle | PendingOperation::Assertions(_) => None,
        };
        let result =
            handle_credential_management(params, &self.pin, &mut self.credentials, &mut state);
        self.pending = state.map_or(PendingOperation::Idle, PendingOperation::CredMgmt);
        result
    }
}

fn handle_credential_management(
    params: &[u8],
    pin: &PinState,
    credentials: &mut CredentialStore,
    enumeration: &mut Option<CredMgmtEnumeration>,
) -> CtapResult<Option<Vec<u8>>> {
    let req: CredMgmtRequest = cbor::decode(params)?;

    tracing::debug!(subcmd = ?req.subcommand, "ctap2 authenticatorCredentialManagement");

    if req.subcommand.requires_auth() {
        verify_cred_mgmt_auth(&req, pin)?;
    }

    match req.subcommand {
        CredMgmtSubCommand::GetCredsMetadata => {
            *enumeration = None;
            handle_get_creds_metadata(credentials).map(Some)
        }
        CredMgmtSubCommand::EnumerateRpsBegin => {
            handle_enumerate_rps_begin(credentials, enumeration).map(Some)
        }
        CredMgmtSubCommand::EnumerateRpsGetNextRp => {
            handle_enumerate_rps_get_next(enumeration).map(Some)
        }
        CredMgmtSubCommand::EnumerateCredentialsBegin => handle_enumerate_credentials_begin(
            req.subcommand_params.as_ref(),
            credentials,
            enumeration,
        )
        .map(Some),
        CredMgmtSubCommand::EnumerateCredentialsGetNextCredential => {
            handle_enumerate_credentials_get_next(enumeration).map(Some)
        }
        CredMgmtSubCommand::DeleteCredential => {
            *enumeration = None;
            handle_delete_credential(req.subcommand_params.as_ref(), credentials).map(|()| None)
        }
        CredMgmtSubCommand::UpdateUserInformation => {
            *enumeration = None;
            handle_update_user_information(req.subcommand_params.as_ref(), credentials)
                .map(|()| None)
        }
    }
}

/// Verify `pinUvAuthParam` over `subCommand || [canonical_cbor(subCommandParams)]`
/// with `PinPermissions::CM` (`0x04`).
fn verify_cred_mgmt_auth(req: &CredMgmtRequest, pin: &PinState) -> CtapResult<()> {
    if !pin.is_pin_set() {
        return Err(CtapStatus::PinNotSet);
    }

    let auth_param = req
        .pin_uv_auth_param
        .as_deref()
        .ok_or(CtapStatus::PinRequired)?;
    let protocol = req
        .pin_uv_auth_protocol
        .ok_or(CtapStatus::MissingParameter)?;

    let mut auth_msg = vec![req.subcommand as u8];
    if let Some(params_val) = &req.subcommand_params {
        auth_msg.extend_from_slice(&cbor::encode_canonical(params_val)?);
    }

    pin.verify_pin_uv_auth_param(protocol, auth_param, &auth_msg, PinPermissions::CM, None)
}

fn handle_get_creds_metadata(credentials: &CredentialStore) -> CtapResult<Vec<u8>> {
    cbor::encode(&CredsMetadataResponse {
        existing_resident_credentials_count: credentials.discoverable_count(),
        max_possible_remaining_resident_credentials_count: credentials.remaining_discoverable(),
    })
}

fn handle_enumerate_rps_begin(
    credentials: &CredentialStore,
    enumeration: &mut Option<CredMgmtEnumeration>,
) -> CtapResult<Vec<u8>> {
    let mut rps: Vec<EnumeratedRp> = Vec::new();
    for stored in credentials.discoverable_credentials() {
        if !rps.iter().any(|entry| entry.rp.id == stored.rp_id()) {
            rps.push(EnumeratedRp {
                rp: stored.rp_entity(),
                id_hash: RpIdHash::from_rp_id(stored.rp_id()),
            });
        }
    }

    let total_rps = u32::try_from(rps.len()).map_err(|_| CtapStatus::Other)?;
    let mut queue = VecDeque::from(rps);
    let Some(first) = queue.pop_front() else {
        *enumeration = None;
        return Err(CtapStatus::NoCredentials);
    };

    *enumeration = (!queue.is_empty()).then_some(CredMgmtEnumeration(EnumerationKind::Rps(queue)));
    encode_rp_response(first, Some(total_rps))
}

fn handle_enumerate_rps_get_next(
    enumeration: &mut Option<CredMgmtEnumeration>,
) -> CtapResult<Vec<u8>> {
    let next = if let Some(CredMgmtEnumeration(EnumerationKind::Rps(queue))) = enumeration {
        let item = queue.pop_front();
        if queue.is_empty() {
            *enumeration = None;
        }
        item
    } else {
        *enumeration = None;
        None
    };

    let rp = next.ok_or(CtapStatus::NotAllowed)?;
    encode_rp_response(rp, None)
}

fn encode_rp_response(rp: EnumeratedRp, total_rps: Option<u32>) -> CtapResult<Vec<u8>> {
    cbor::encode(&EnumerateRpResponse {
        rp: rp.rp,
        rp_id_hash: rp.id_hash.as_bytes().to_vec(),
        total_rps,
    })
}

fn handle_enumerate_credentials_begin(
    subcmd_params: Option<&Value>,
    credentials: &CredentialStore,
    enumeration: &mut Option<CredMgmtEnumeration>,
) -> CtapResult<Vec<u8>> {
    let sub: CredMgmtSubParams = cbor::from_value(subcmd_params.ok_or(CtapStatus::MissingParameter)?)?;
    let rp_id_hash_bytes = sub.rp_id_hash.ok_or(CtapStatus::MissingParameter)?;
    let rp_id_hash_arr: [u8; 32] = rp_id_hash_bytes
        .try_into()
        .map_err(|_| CtapStatus::InvalidLength)?;
    let target_hash = RpIdHash::from_bytes(rp_id_hash_arr);

    let mut matching: Vec<_> = credentials
        .discoverable_credentials()
        .iter()
        .filter(|c| RpIdHash::from_rp_id(c.rp_id()) == target_hash)
        .collect();
    matching.sort_by_key(|a| std::cmp::Reverse(a.creation_order()));

    if matching.is_empty() {
        *enumeration = None;
        return Err(CtapStatus::NoCredentials);
    }

    let total_creds = u32::try_from(matching.len()).map_err(|_| CtapStatus::Other)?;
    let mut queue = VecDeque::with_capacity(matching.len());
    for stored in matching {
        let cred = stored.credential();
        let public_key = cred.cose_key()?;
        queue.push_back(EnumeratedCredential {
            user: stored.user_entity(true),
            credential_id: PublicKeyCredentialDescriptor {
                cred_type: "public-key".to_owned(),
                id: cred.id().clone(),
            },
            public_key,
            cred_protect: cred.cred_protect(),
        });
    }

    let first = queue.pop_front().ok_or(CtapStatus::NoCredentials)?;
    *enumeration =
        (!queue.is_empty()).then_some(CredMgmtEnumeration(EnumerationKind::Credentials(queue)));
    encode_credential_response(first, Some(total_creds))
}

fn handle_enumerate_credentials_get_next(
    enumeration: &mut Option<CredMgmtEnumeration>,
) -> CtapResult<Vec<u8>> {
    let next = if let Some(CredMgmtEnumeration(EnumerationKind::Credentials(queue))) = enumeration
    {
        let item = queue.pop_front();
        if queue.is_empty() {
            *enumeration = None;
        }
        item
    } else {
        *enumeration = None;
        None
    };

    let cred = next.ok_or(CtapStatus::NotAllowed)?;
    encode_credential_response(cred, None)
}

fn encode_credential_response(
    cred: EnumeratedCredential,
    total_credentials: Option<u32>,
) -> CtapResult<Vec<u8>> {
    cbor::encode(&EnumerateCredResponse {
        user: cred.user,
        credential_id: cred.credential_id,
        public_key: cred.public_key,
        total_credentials,
        cred_protect: cred.cred_protect,
    })
}

fn handle_delete_credential(
    subcmd_params: Option<&Value>,
    credentials: &mut CredentialStore,
) -> CtapResult<()> {
    let sub: CredMgmtSubParams = cbor::from_value(subcmd_params.ok_or(CtapStatus::MissingParameter)?)?;
    let desc = sub.credential_id.ok_or(CtapStatus::MissingParameter)?;
    if desc.cred_type != "public-key" {
        return Err(CtapStatus::InvalidParameter);
    }

    if !credentials.delete_discoverable_by_id(desc.id.as_bytes()) {
        return Err(CtapStatus::NoCredentials);
    }
    Ok(())
}

fn handle_update_user_information(
    subcmd_params: Option<&Value>,
    credentials: &mut CredentialStore,
) -> CtapResult<()> {
    let sub: CredMgmtSubParams = cbor::from_value(subcmd_params.ok_or(CtapStatus::MissingParameter)?)?;
    let desc = sub.credential_id.ok_or(CtapStatus::MissingParameter)?;
    if desc.cred_type != "public-key" {
        return Err(CtapStatus::InvalidParameter);
    }
    let user = sub.user.ok_or(CtapStatus::MissingParameter)?;

    let stored = credentials
        .find_discoverable_by_id_mut(desc.id.as_bytes())
        .ok_or(CtapStatus::NoCredentials)?;
    stored.update_user(user)
}
