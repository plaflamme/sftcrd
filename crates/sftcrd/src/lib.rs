//! Software smartcard server presenting PIV, `OpenPGP`, and FIDO2 applets via
//! direct PC/SC (IFD Unix socket) or `VSmartCard` (TCP).
//!
//! This crate provides the `sftcrd` binary and its transport-agnostic
//! [`CardSession`] abstraction.
//!
//! # Architecture
//!
//! This crate contains the server infrastructure:
//!
//! - `sftcrd pcscd`: Unix domain socket listener speaking [`sftcrd_ifd_proto`]
//!   (with systemd socket activation support)
//! - `sftcrd vpcd`: TCP listener speaking the `VSmartCard` protocol
//! - `sftcrd uhid` (Linux): virtual USB HID FIDO2 device via `/dev/uhid`
//! - APDU dispatch between the host and the [`sftcrd_piv`], [`sftcrd_pgp`],
//!   and [`sftcrd_fido`] applets
//! - Power state management

pub mod pcscd;
pub mod session;
#[cfg(target_os = "linux")]
pub mod uhid;
pub mod vpcd;

use serde::Deserialize;
pub use session::{CardChannels, CardSession, TransmitError};
pub use sftcrd_fido::{FidoApplet, FidoConfig, SharedFidoApplet};
pub use sftcrd_pgp::PgpApplet;
use sftcrd_pgp::PgpConfig;
use sftcrd_piv::PivConfig;
pub use sftcrd_piv::{DEFAULT_SERIAL, PivApplet};
use toml_example::TomlExample;

/// Top-level card configuration holding applet namespaces.
#[derive(TomlExample, Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct CardConfig {
    /// Card serial number.
    #[toml_example(default = 87_654_321, require)]
    pub serial: Option<u32>,
    /// PIV applet configuration.
    #[toml_example(nesting, require)]
    pub piv: Option<PivConfig>,
    /// `OpenPGP` Card applet configuration.
    #[toml_example(nesting, require)]
    pub pgp: Option<PgpConfig>,
    /// FIDO2 (CTAP 2.0/2.1) applet configuration.
    #[toml_example(nesting, require)]
    pub fido: Option<FidoConfig>,
}
