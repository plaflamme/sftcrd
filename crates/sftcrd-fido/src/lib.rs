//! Pure-Rust FIDO2 (CTAP 2.0 / 2.1) card-side authenticator applet.
//!
//! This crate implements the authenticator side of the Client to Authenticator
//! Protocol (CTAP2) with **no I/O**. Transports (PC/SC APDU, Linux UHID, test
//! harnesses) pass raw CTAP2 command frames (`[cmd_byte, cbor_params...]`) to
//! [`FidoApplet::handle_ctap2`] and forward the returned response frame
//! (`[status_byte, cbor_payload...]`).

#![forbid(unsafe_code)]

mod apdu;
mod attest;
mod auth_config;
mod cbor;
mod config;
mod cose;
mod cred_mgmt;
mod credential;
mod error;
mod fido;
mod get_assertion;
mod make_credential;
mod pending;
mod pin;
mod status;

pub(crate) use error::Error;

pub use apdu::SharedFidoApplet;
pub use config::{AttestationConfig, ConfigError, CredentialConfig, FidoConfig};
pub use fido::{FidoApplet, UserPresencePolicy};
