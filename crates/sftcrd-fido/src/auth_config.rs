//! CTAP 2.1 `authenticatorConfig` (`0x0D`) command handler (Section 6.11).

use ciborium::Value;
use serde_indexed::DeserializeIndexed;
use serde_repr::Deserialize_repr;

use crate::cbor;
use crate::fido::FidoApplet;
use crate::pin::{PinPermissions, PinProtocol, PinState};
use crate::status::{CtapResult, CtapStatus};

const CMD_AUTHENTICATOR_CONFIG: u8 = 0x0D;
const AUTH_PREFIX_LEN: usize = 32;

/// Supported `authenticatorConfig` subcommands (CTAP 2.1 Section 6.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize_repr)]
#[repr(u8)]
enum ConfigSubCommand {
    ToggleAlwaysUv = 0x02,
    SetMinPinLength = 0x03,
}

#[derive(DeserializeIndexed)]
struct AuthenticatorConfigRequest {
    #[serde(index = 0x01)]
    subcommand: ConfigSubCommand,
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
struct SetMinPinLengthParams {
    #[serde(index = 0x01, skip_serializing_if = "Option::is_none")]
    new_min_pin_length: Option<u8>,
    #[serde(index = 0x02, skip_serializing_if = "Option::is_none")]
    min_pin_length_rp_ids: Option<Vec<String>>,
    #[serde(index = 0x03, skip_serializing_if = "Option::is_none")]
    force_change_pin: Option<bool>,
}

impl FidoApplet {
    /// Dispatch a CTAP 2.1 `authenticatorConfig` (`0x0D`) request.
    pub(crate) fn handle_authenticator_config(&mut self, params: &[u8]) -> CtapResult<()> {
        self.pending.clear();
        handle_authenticator_config(params, &mut self.pin, &mut self.always_uv)
    }
}

fn handle_authenticator_config(
    params: &[u8],
    pin: &mut PinState,
    always_uv: &mut bool,
) -> CtapResult<()> {
    let req: AuthenticatorConfigRequest = cbor::decode(params)?;

    tracing::debug!(subcmd = ?req.subcommand, "ctap2 authenticatorConfig");

    verify_config_auth(&req, pin)?;

    match req.subcommand {
        ConfigSubCommand::ToggleAlwaysUv => {
            *always_uv = !*always_uv;
            Ok(())
        }
        ConfigSubCommand::SetMinPinLength => {
            handle_set_min_pin_length(req.subcommand_params.as_ref(), pin)
        }
    }
}

/// Build the CTAP 2.1 Section 6.11 authentication message:
/// `0xFF * 32 || 0x0D || uint8(subCommand) || canonical_cbor(subCommandParams)`.
fn build_auth_message(
    subcmd: ConfigSubCommand,
    subcmd_params: Option<&Value>,
) -> CtapResult<Vec<u8>> {
    let mut msg = Vec::with_capacity(AUTH_PREFIX_LEN + 2);
    msg.extend_from_slice(&[0xFF; AUTH_PREFIX_LEN]);
    msg.push(CMD_AUTHENTICATOR_CONFIG);
    msg.push(subcmd as u8);
    if let Some(params_val) = subcmd_params {
        msg.extend_from_slice(&cbor::encode_canonical(params_val)?);
    }
    Ok(msg)
}

fn verify_config_auth(req: &AuthenticatorConfigRequest, pin: &PinState) -> CtapResult<()> {
    if pin.is_pin_set() {
        let protocol = req.pin_uv_auth_protocol.ok_or(CtapStatus::PinRequired)?;
        let auth_param = req
            .pin_uv_auth_param
            .as_deref()
            .ok_or(CtapStatus::PinRequired)?;
        let auth_msg = build_auth_message(req.subcommand, req.subcommand_params.as_ref())?;
        pin.verify_pin_uv_auth_param(protocol, auth_param, &auth_msg, PinPermissions::ACFG, None)
    } else if req.pin_uv_auth_protocol.is_some() || req.pin_uv_auth_param.is_some() {
        Err(CtapStatus::PinNotSet)
    } else {
        Ok(())
    }
}

fn handle_set_min_pin_length(subcmd_params: Option<&Value>, pin: &mut PinState) -> CtapResult<()> {
    let params_val = subcmd_params.ok_or(CtapStatus::MissingParameter)?;
    let parsed: SetMinPinLengthParams = cbor::from_value(params_val)?;

    if let Some(new_len) = parsed.new_min_pin_length {
        pin.set_min_pin_length(new_len)?;
    }

    if let Some(rp_ids) = parsed.min_pin_length_rp_ids {
        pin.set_min_pin_length_rp_ids(rp_ids);
    }

    if parsed.force_change_pin == Some(true) {
        pin.set_force_pin_change()?;
    }

    Ok(())
}
