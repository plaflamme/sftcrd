//! CTAP2 `authenticatorMakeCredential` (`0x01`) command handler (CTAP 2.1 Section 6.1).

use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_indexed::{DeserializeIndexed, SerializeIndexed};
use x509_cert::der::Encode as _;
use zeroize::Zeroizing;

use crate::attest::Attestation;
use crate::cbor;
use crate::cose::CoseAlg;
use crate::credential::{
    AttestedCredentialData, AuthDataFlags, CredProtect, Credential, CredentialStore,
    PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, RpEntity, RpIdHash, UserEntity,
    build_auth_data,
};
use crate::fido::{Aaguid, FidoApplet, UserPresencePolicy};
use crate::pin::{PinPermissions, PinProtocol, PinState};
use crate::status::{CtapResult, CtapStatus};

const CLIENT_DATA_HASH_LEN: usize = 32;

#[derive(Default, Deserialize)]
struct MakeCredentialExtensions {
    #[serde(rename = "credProtect")]
    cred_protect: Option<CredProtect>,
    #[serde(rename = "hmac-secret")]
    hmac_secret: Option<bool>,
    #[serde(rename = "minPinLength")]
    min_pin_length: Option<bool>,
}

#[derive(Deserialize)]
struct MakeCredentialOptions {
    rk: Option<bool>,
    uv: Option<bool>,
    up: Option<bool>,
}

#[derive(DeserializeIndexed)]
struct MakeCredentialRequest {
    #[serde(index = 0x01, with = "serde_bytes")]
    client_data_hash: Vec<u8>,
    #[serde(index = 0x02)]
    rp: RpEntity,
    #[serde(index = 0x03)]
    user: UserEntity,
    #[serde(index = 0x04)]
    pub_key_cred_params: Vec<PublicKeyCredentialParameters>,
    #[serde(index = 0x05, skip_serializing_if = "Option::is_none")]
    exclude_list: Option<Vec<PublicKeyCredentialDescriptor>>,
    #[serde(index = 0x06, skip_serializing_if = "Option::is_none")]
    extensions: Option<MakeCredentialExtensions>,
    #[serde(index = 0x07, skip_serializing_if = "Option::is_none")]
    options: Option<MakeCredentialOptions>,
    #[serde(
        index = 0x08,
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pin_uv_auth_param: Option<Vec<u8>>,
    #[serde(index = 0x09, skip_serializing_if = "Option::is_none")]
    pin_uv_auth_protocol: Option<PinProtocol>,
}

#[derive(Serialize)]
struct MakeCredentialAuthDataExtensions {
    #[serde(rename = "credProtect", skip_serializing_if = "Option::is_none")]
    cred_protect: Option<CredProtect>,
    #[serde(rename = "hmac-secret", skip_serializing_if = "Option::is_none")]
    hmac_secret: Option<bool>,
    #[serde(rename = "minPinLength", skip_serializing_if = "Option::is_none")]
    min_pin_length: Option<u8>,
}

impl MakeCredentialAuthDataExtensions {
    const fn is_empty(&self) -> bool {
        self.cred_protect.is_none()
            && self.hmac_secret.is_none()
            && self.min_pin_length.is_none()
    }
}

#[derive(Serialize)]
struct PackedAttStmt {
    alg: CoseAlg,
    #[serde(with = "serde_bytes")]
    sig: Vec<u8>,
    x5c: Vec<ByteBuf>,
}

#[derive(SerializeIndexed)]
struct MakeCredentialResponse {
    #[serde(index = 0x01)]
    fmt: &'static str,
    #[serde(index = 0x02, with = "serde_bytes")]
    auth_data: Vec<u8>,
    #[serde(index = 0x03)]
    att_stmt: PackedAttStmt,
}

struct MakeCredentialContext<'a> {
    aaguid: Aaguid,
    attestation: &'a Attestation,
    up_policy: UserPresencePolicy,
    wrapping_secret: &'a [u8; 32],
    pin: &'a PinState,
    always_uv: bool,
    credentials: &'a mut CredentialStore,
}

impl FidoApplet {
    /// Dispatch a CTAP2 `authenticatorMakeCredential` (`0x01`) request.
    pub(crate) fn handle_make_credential(&mut self, params: &[u8]) -> CtapResult<Vec<u8>> {
        self.pending.clear();
        handle_make_credential(
            params,
            self.aaguid,
            &self.attestation,
            self.up_policy,
            &self.wrapping_secret,
            &self.pin,
            self.always_uv,
            &mut self.credentials,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_make_credential(
    params: &[u8],
    aaguid: Aaguid,
    attestation: &Attestation,
    up_policy: UserPresencePolicy,
    wrapping_secret: &[u8; 32],
    pin: &PinState,
    always_uv: bool,
    credentials: &mut CredentialStore,
) -> CtapResult<Vec<u8>> {
    let mut ctx = MakeCredentialContext {
        aaguid,
        attestation,
        up_policy,
        wrapping_secret,
        pin,
        always_uv,
        credentials,
    };
    process_make_credential(params, &mut ctx)
}

fn process_make_credential(
    params: &[u8],
    ctx: &mut MakeCredentialContext<'_>,
) -> CtapResult<Vec<u8>> {
    let req: MakeCredentialRequest = cbor::decode(params)?;

    if req.client_data_hash.len() != CLIENT_DATA_HASH_LEN {
        return Err(CtapStatus::InvalidLength);
    }

    let alg = select_algorithm(&req.pub_key_cred_params)?;
    let extensions = req.extensions.unwrap_or_default();
    let rk = validate_options(req.options.as_ref())?;

    tracing::debug!(rp_id = %req.rp.id, ?alg, rk, "ctap2 authenticatorMakeCredential");

    let uv_performed = verify_pin_uv(
        req.pin_uv_auth_param.as_deref(),
        req.pin_uv_auth_protocol,
        &req.client_data_hash,
        &req.rp.id,
        ctx.pin,
        ctx.always_uv,
        ctx.up_policy,
    )?;

    // Perform user presence check before disclosing excludeList matches.
    ctx.up_policy.check()?;

    let rp_id_hash = RpIdHash::from_rp_id(&req.rp.id);
    if let Some(exclude_list) = &req.exclude_list {
        check_exclude_list(
            exclude_list,
            &req.rp.id,
            rp_id_hash,
            ctx.wrapping_secret,
            ctx.credentials,
        )?;
    }

    if rk {
        ctx.credentials.ensure_capacity(&req.rp.id, &req.user.id)?;
    }

    let cred_protect = extensions.cred_protect.unwrap_or(if uv_performed {
        CredProtect::OptionalWithCredentialIdList
    } else {
        CredProtect::Optional
    });

    let hmac_secret_key = if extensions.hmac_secret.unwrap_or(false) {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(key.as_mut());
        Some(key)
    } else {
        None
    };

    let rp_id = req.rp.id.clone();
    let (credential_id, cose_key) = if rk {
        let cred = ctx
            .credentials
            .new_credential(req.rp, req.user, alg, cred_protect, hmac_secret_key)?
            .credential();
        (cred.id().clone(), cred.cose_key()?)
    } else {
        let cred = Credential::new_wrapped(
            ctx.wrapping_secret,
            rp_id_hash,
            alg,
            cred_protect,
            hmac_secret_key,
        )?;
        let cose_key = cred.cose_key()?;
        (cred.into_id(), cose_key)
    };

    let ext_output = build_extension_outputs(&extensions, cred_protect, &rp_id, ctx.pin);
    let auth_data = build_auth_data(
        rp_id_hash,
        AuthDataFlags::new().with_up(true).with_uv(uv_performed),
        0,
        Some(AttestedCredentialData {
            aaguid: ctx.aaguid,
            credential_id: &credential_id,
            cose_key: &cose_key,
        }),
        ext_output.as_ref(),
    )?;

    build_packed_attestation_response(ctx.attestation, auth_data, &req.client_data_hash)
}

fn build_packed_attestation_response(
    attestation: &Attestation,
    auth_data: Vec<u8>,
    client_data_hash: &[u8],
) -> CtapResult<Vec<u8>> {
    let mut to_be_signed = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    to_be_signed.extend_from_slice(&auth_data);
    to_be_signed.extend_from_slice(client_data_hash);
    let att_sig = attestation.sign_packed(&to_be_signed)?;

    let cert_der = attestation.cert().to_der().map_err(|_| CtapStatus::Other)?;

    let response = MakeCredentialResponse {
        fmt: "packed",
        auth_data,
        att_stmt: PackedAttStmt {
            alg: CoseAlg::Es256,
            sig: att_sig,
            x5c: vec![ByteBuf::from(cert_der)],
        },
    };
    cbor::encode(&response)
}

fn select_algorithm(params: &[PublicKeyCredentialParameters]) -> CtapResult<CoseAlg> {
    for param in params {
        if param.cred_type == "public-key"
            && let Some(alg) = CoseAlg::from_i32(param.alg)
            && CoseAlg::SUPPORTED_CREDENTIAL_ALGS.contains(&alg)
        {
            return Ok(alg);
        }
    }
    Err(CtapStatus::UnsupportedAlgorithm)
}

fn validate_options(options: Option<&MakeCredentialOptions>) -> CtapResult<bool> {
    let Some(opts) = options else {
        return Ok(false);
    };
    if opts.up.is_some() {
        return Err(CtapStatus::InvalidOption);
    }
    if opts.uv == Some(true) {
        return Err(CtapStatus::UnsupportedOption);
    }
    Ok(opts.rk.unwrap_or(false))
}

fn verify_pin_uv(
    pin_uv_auth_param: Option<&[u8]>,
    pin_uv_auth_protocol: Option<PinProtocol>,
    client_data_hash: &[u8],
    rp_id: &str,
    pin: &PinState,
    always_uv: bool,
    up_policy: UserPresencePolicy,
) -> CtapResult<bool> {
    if let Some(param) = pin_uv_auth_param {
        if param.is_empty() {
            up_policy.check()?;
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
            PinPermissions::MC,
            Some(rp_id),
        )?;
        Ok(true)
    } else if pin.is_pin_set() {
        Err(CtapStatus::PinRequired)
    } else if always_uv {
        Err(CtapStatus::PinNotSet)
    } else {
        Ok(false)
    }
}

fn check_exclude_list(
    exclude_list: &[PublicKeyCredentialDescriptor],
    rp_id: &str,
    rp_id_hash: RpIdHash,
    wrapping_secret: &[u8; 32],
    credentials: &CredentialStore,
) -> CtapResult<()> {
    for desc in exclude_list {
        if desc.cred_type != "public-key" {
            continue;
        }
        let id = desc.id.as_bytes();
        if credentials.find_discoverable_by_id(rp_id, id).is_some()
            || Credential::from_wrapped(wrapping_secret, id, rp_id_hash).is_some()
        {
            return Err(CtapStatus::CredentialExcluded);
        }
    }
    Ok(())
}

fn build_extension_outputs(
    requested: &MakeCredentialExtensions,
    effective_cred_protect: CredProtect,
    rp_id: &str,
    pin: &PinState,
) -> Option<MakeCredentialAuthDataExtensions> {
    let out = MakeCredentialAuthDataExtensions {
        cred_protect: requested.cred_protect.map(|_| effective_cred_protect),
        hmac_secret: requested.hmac_secret.unwrap_or(false).then_some(true),
        min_pin_length: (requested.min_pin_length.unwrap_or(false)
            && pin.min_pin_length_rp_ids().iter().any(|id| id == rp_id))
        .then(|| pin.min_pin_length()),
    };
    (!out.is_empty()).then_some(out)
}
