//! PIV (Personal Identity Verification — NIST SP 800-73-4 / FIPS 201)
//! card-side applet, in pure Rust.
//!
//! This is the *applet* half of the PIV protocol. [`keyroost-piv`](https://docs.rs/keyroost-piv) is the
//! host-side byte layer (intentions → APDU byte vectors, response bytes →
//! typed values); this crate is its mirror: it takes a host APDU as it
//! arrives on the wire and produces the card's response data plus the 2-byte
//! ISO 7816-4 status word. It performs **no I/O** — the card is this crate,
//! driven by whatever embeds it (a reader front-end, a test harness, or a
//! device firmware), the same way `keyroost-transport`'s `PivSession` drives
//! a real card from the host side.

#![forbid(unsafe_code)]

mod aid;
mod attest;
mod auth;
pub mod config;
mod constants;
mod data;
mod general_auth;
mod identity;
mod keygen;
mod management;
mod pin;
mod piv;
mod slot;
mod tlv;

use aid::AID;
pub use attest::Attestation;
pub use constants::DEFAULT_SERIAL;
pub use data::PivData;
use iso7816::{App, Instruction, response::Status};
use management::MgmtKeySlot;
use pin::Pin;
use sftcrd_apdu::CommandView;

pub use crate::slot::Slots;
pub use config::{ConfigError, MgmtKeyConfig, PinConfig, PivConfig, SlotConfig};
pub use sftcrd_apdu::{Response, Trace, YubicoInstruction};

/// A PIV applet instance: the card side of NIST SP 800-73-4.
///
/// Owns the card's state — the application PIN and PUK with their retry
/// counters, the management (9B) key, the per-slot private key material and
/// certificates, the CHUID, the admin data, and the applet version/serial —
/// and answers host APDUs through [`apdu_app::App`].
///
/// The state implemented so far is the response tail plus the PIN and PUK
/// (values, retry counters, verified flags), fresh per instance — one
/// instance per card, one instance per connection, fresh on every
/// power-on. The rest of the card state lands with the command
/// implementations.
pub struct PivApplet {
    /// The card serial GET SERIAL presents: a 32-bit value, big-endian on
    /// the wire.
    pub(crate) serial: u32,
    /// The application PIN (reference `80`).
    pub(crate) pin: Pin,
    /// The PUK (reference `81`).
    pub(crate) puk: Pin,
    /// The 9B management key and its session state: the stored cipher
    /// algorithm and key material (factory: 3DES with the Yubico default
    /// key), the pending GA witness/challenge, and the slot's unlocked
    /// status.
    pub(crate) mgmt: MgmtKeySlot,
    /// The 24 key slots in table order: `9A`, `9C`, `9D`, `9E`, then
    /// retired `1..=20` (key refs `82`..=`95`). `9B` (management) and `F9`
    /// (attestation) are not slots.
    pub(crate) slots: Slots,
    /// The non-slot data objects — CHUID, PIN-protected, Yubico admin —
    /// none stored at the factory.
    pub(crate) data: PivData,
    /// The `F9` attestation key and its self-signed certificate — the key
    /// that signs the ATTEST certificates and the slot keys' on-card
    /// origin proof.
    pub(crate) attestation: Attestation,
}

impl Default for PivApplet {
    fn default() -> Self {
        Self::new()
    }
}

impl iso7816::App for PivApplet {
    fn aid(&self) -> iso7816::Aid {
        AID
    }
}

impl apdu_app::App for PivApplet {
    fn select(
        &mut self,
        _interface: iso7816::Interface,
        apdu: apdu_app::CommandView<'_>,
        reply: &mut apdu_app::VecView<u8>,
    ) -> apdu_app::Result {
        tracing::debug!(class = %Trace::Byte(apdu.class().into_inner()), ins = %Trace::Ins(apdu.instruction()), p1 = %Trace::Byte(apdu.p1), p2 = %Trace::Byte(apdu.p2), "select");

        // Selecting the applet clears in-memory state
        self.pin.session_end();
        self.puk.session_end();

        let aid = self.aid();
        let tpl = aid::ApplicationPropertyTemplate::from_aid(&aid);

        let tpl =
            sftcrd_tlv::Encoder::encode_tlv(&tpl).map_err(|_| iso7816::Status::NotEnoughMemory)?;

        // NIST SP 800-73-4 Part 2 §3.1.1: a successful SELECT by AID
        // returns the Application Property Template; hosts such as
        // OpenSC's PIV driver require it to recognise the card as PIV.
        reply
            .extend_from_slice(&tpl)
            .map_err(|_| Status::NotEnoughMemory)?;

        Ok(())
    }

    fn deselect(&mut self) {
        tracing::debug!("deselect");
    }

    fn call(
        &mut self,
        _interface: iso7816::Interface,
        apdu: apdu_app::CommandView<'_>,
        reply: &mut apdu_app::VecView<u8>,
    ) -> apdu_app::Result {
        tracing::debug!(class = %Trace::Byte(apdu.class().into_inner()), ins = %Trace::Ins(apdu.instruction()), p1 = %Trace::Byte(apdu.p1), p2 = %Trace::Byte(apdu.p2), le = apdu.expected(), data = %Trace::Slice(apdu.data()), "call");

        match self.process_command(&apdu).into_inner() {
            apdu_dispatch::Response::Data(d) => {
                tracing::debug!(data = %Trace::Slice(d.as_slice()), "reply");
                reply.extend(d);
            }
            apdu_dispatch::Response::Status(s) => {
                tracing::debug!(status = ?s, "reply");
                return Err(s);
            }
        }

        Ok(())
    }
}

impl PivApplet {
    /// A factory-fresh applet: the default PIN/PUK with full retry counters,
    /// nothing verified, the [`DEFAULT_SERIAL`] serial.
    #[must_use]
    pub fn new() -> Self {
        Self::with_serial(DEFAULT_SERIAL)
    }

    /// A factory-fresh applet with the given card serial, everything else as
    /// in [`PivApplet::new`].
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn with_serial(serial: u32) -> Self {
        Self {
            serial,
            pin: Pin::default_pin(None),
            puk: Pin::default_puk(None),
            mgmt: MgmtKeySlot::default(),
            slots: Slots::default(),
            data: PivData::default(),
            attestation: Attestation::generate().expect("can generate an attestation key"),
        }
    }

    /// The applet's entry point: dispatch a received host APDU to its
    /// instruction handler.
    #[cfg(test)]
    pub(crate) fn process(&mut self, apdu: &[u8]) -> Response {
        let command = match CommandView::try_from(apdu) {
            Ok(command) => command,
            Err(
                iso7816::command::FromSliceError::TooLong
                | iso7816::command::FromSliceError::TooShort
                | iso7816::command::FromSliceError::InvalidSliceLength,
            ) => return iso7816::Status::WrongLength.into(),
            Err(iso7816::command::FromSliceError::InvalidClass) => {
                return iso7816::Status::ClassNotSupported.into();
            }
            Err(iso7816::command::FromSliceError::InvalidFirstBodyByteForExtended) => {
                return iso7816::Status::WrongLength.into();
            }
        };
        self.process_command(&command)
    }

    pub(crate) fn process_command(&mut self, command: &CommandView<'_>) -> Response {
        if command.class().chain().not_the_last() {
            return iso7816::Status::ClaNotSupported.into();
        }

        if matches!(
            command.class().range(),
            iso7816::command::class::Range::Proprietary
        ) {
            return iso7816::Status::ClaNotSupported.into();
        }

        #[allow(clippy::match_same_arms)]
        let response = match command.instruction() {
            Instruction::Select => unreachable!(),
            Instruction::Verify => self.process_verify(command),
            Instruction::GetData => self.process_get_data(command),
            Instruction::GetResponse => unreachable!(),
            Instruction::GeneralAuthenticate => self.process_general_authenticate(command),
            Instruction::GenerateAsymmetricKeyPair => self.process_generate_key_pair(command),
            Instruction::PutData => self.process_put_data(command),
            Instruction::ChangeReferenceData => self.process_change_reference(command),
            Instruction::ResetRetryCounter => self.process_reset_retry_counter(command),
            Instruction::ReadBinary => Status::InstructionNotSupportedOrInvalid.into(), // TODO
            Instruction::WriteBinary => Status::InstructionNotSupportedOrInvalid.into(), // TODO
            Instruction::Unknown(code) if let Some(yi) = YubicoInstruction::from_code(code) => {
                match yi {
                    YubicoInstruction::GetVersion => self.process_get_version(command),
                    YubicoInstruction::GetSerial => self.process_get_serial(command),
                    YubicoInstruction::GetMetadata => self.process_get_metadata(command),
                    YubicoInstruction::ImportAsymmetricKey => self.process_import_key(command),
                    YubicoInstruction::MoveKey => self.process_move_key(command),
                    YubicoInstruction::SetManagementKey => self.process_set_management_key(command),
                    YubicoInstruction::SetPinRetries => self.process_set_pin_retries(command),
                    YubicoInstruction::Reset => self.process_reset(command),
                    YubicoInstruction::Attest => self.process_attest(command),
                }
            }
            Instruction::Unknown(_code) => Status::InstructionNotSupportedOrInvalid.into(),
        };

        self.pin.downgrade();
        self.puk.downgrade();
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aid::{AID_FULL, AID_RID};
    use apdu_dispatch::dispatch::ApduDispatch;
    use apdu_dispatch::interchanges::{Channel, Data};

    const SW_OK: [u8; 2] = [0x90, 0x00];

    /// Drive a single [`PivApplet`] through [`ApduDispatch`] with one APDU,
    /// the way a reader front-end does.
    fn transmit(applet: &mut PivApplet, apdu: &[u8]) -> Vec<u8> {
        let contact = Channel::new();
        let contactless = Channel::new();
        let (mut req, contact_rp) = contact.split().expect("contact channel");
        let (_, contactless_rp) = contactless.split().expect("contactless channel");
        let mut dispatch = ApduDispatch::new(contact_rp, contactless_rp);

        req.request(Data::from_slice(apdu).expect("apdu fits"))
            .expect("queue request");
        let iface = dispatch.poll(&mut [applet]);
        assert_eq!(iface, Some(iso7816::Interface::Contact));
        req.take_response().expect("response").to_vec()
    }

    #[test]
    fn test_piv_applet_creation() {
        let applet = PivApplet::new();
        assert_eq!(applet.serial, DEFAULT_SERIAL);
    }

    #[test]
    fn select_returns_application_property_template() {
        let mut applet = PivApplet::new();
        let resp = transmit(&mut applet, &keyroost_piv::select());

        // The exact bytes a YubiKey presents: the APT (`61 11` with the
        // PIX `4F 06` and the coexistent RID `79 07 4F 05`) plus SW 9000.
        let expected: Vec<u8> = [
            0x61, 0x11, 0x4F, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x79, 0x07, 0x4F, 0x05,
            0xA0, 0x00, 0x00, 0x03, 0x08,
        ]
        .into_iter()
        .chain(SW_OK)
        .collect();
        assert_eq!(resp, expected);
    }

    #[test]
    fn select_full_aid_returns_application_property_template() {
        let mut applet = PivApplet::new();
        let resp = transmit(&mut applet, &keyroost_piv::select_full());
        let expected = [
            0x61,
            0x11,
            0x4F,
            0x06,
            AID_FULL[AID_RID.len()],
            AID_FULL[AID_RID.len() + 1],
            AID_FULL[AID_RID.len() + 2],
            AID_FULL[AID_RID.len() + 3],
            AID_FULL[AID_RID.len() + 4],
            AID_FULL[AID_RID.len() + 5],
            0x79,
            0x07,
            0x4F,
            0x05,
            AID_RID[0],
            AID_RID[1],
            AID_RID[2],
            AID_RID[3],
            AID_RID[4],
        ];

        assert!(
            resp.starts_with(&expected),
            "select response missing APT: {resp:02X?}"
        );
        assert!(resp.ends_with(&SW_OK), "select failed: {resp:02X?}");
    }
}
