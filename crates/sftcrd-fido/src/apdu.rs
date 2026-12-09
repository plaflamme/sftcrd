//! ISO 7816-4 / NFCCTAP APDU framing for [`FidoApplet`] and [`SharedFidoApplet`].

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iso7816::{Instruction, Status};
use sftcrd_apdu::{CommandView, Response, Trace};

use crate::fido::{DEFAULT_MAX_MSG_SIZE, FidoApplet};

/// FIDO2 / CTAP2 ISO 7816-4 Application Identifier (`A0 00 00 06 47 2F 00 01`).
const FIDO_AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01];

/// Version string returned on `SELECT` (`FIDO_2_0`).
const FIDO_VERSION: &[u8] = b"FIDO_2_0";

/// CTAP2 `NFCCTAP_MSG` instruction byte (`0x10`).
const INS_NFCCTAP_MSG: u8 = 0x10;

/// Maximum assembled CTAP2 message length accepted over APDU command chaining.
const MAX_MSG_SIZE: usize = DEFAULT_MAX_MSG_SIZE as usize;

/// Per-selection ISO 7816-4 APDU chaining buffer state.
///
/// Reset on `SELECT` and `deselect` without disturbing credentials or PIN state.
#[derive(Debug, Default)]
pub(crate) struct ApduState {
    cmd_buf: Vec<u8>,
}

impl ApduState {
    pub(crate) fn reset(&mut self) {
        self.cmd_buf.clear();
    }
}

impl FidoApplet {
    /// Parse and process a raw ISO 7816-4 APDU byte slice.
    pub fn process(&mut self, apdu: &[u8]) -> Response {
        let command = match CommandView::try_from(apdu) {
            Ok(command) => command,
            Err(
                iso7816::command::FromSliceError::TooLong
                | iso7816::command::FromSliceError::TooShort
                | iso7816::command::FromSliceError::InvalidSliceLength
                | iso7816::command::FromSliceError::InvalidFirstBodyByteForExtended,
            ) => return Status::WrongLength.into(),
            Err(iso7816::command::FromSliceError::InvalidClass) => {
                return Status::ClassNotSupported.into();
            }
        };
        self.process_command(&command)
    }

    /// Process a parsed ISO 7816-4 [`CommandView`].
    pub fn process_command(&mut self, command: &CommandView<'_>) -> Response {
        let cla = command.class().into_inner();

        if command.instruction() == Instruction::Select {
            if cla != 0x00 {
                return Status::ClassNotSupported.into();
            }
            if command.p1 != 0x04 || command.p2 != 0x00 {
                return Status::IncorrectP1OrP2Parameter.into();
            }
            if command.data() != FIDO_AID {
                return Status::NotFound.into();
            }
            self.apdu_state_mut().reset();
            return Response::from(FIDO_VERSION);
        }

        let base_cla = cla & !0x10;
        if base_cla != 0x80 && base_cla != 0x00 {
            return Status::ClassNotSupported.into();
        }

        match command.instruction() {
            Instruction::Unknown(INS_NFCCTAP_MSG) => self.process_nfcctap_msg(command),
            _ => Status::InstructionNotSupportedOrInvalid.into(),
        }
    }

    fn process_nfcctap_msg(&mut self, command: &CommandView<'_>) -> Response {
        if !matches!(command.p1, 0x00 | 0x80) || command.p2 != 0x00 {
            self.apdu_state_mut().reset();
            return Status::IncorrectP1OrP2Parameter.into();
        }

        let data = command.data();
        let new_len = self.apdu_state().cmd_buf.len().saturating_add(data.len());
        if new_len > MAX_MSG_SIZE {
            self.apdu_state_mut().reset();
            return Status::WrongLength.into();
        }

        if command.class().chain().not_the_last() {
            self.apdu_state_mut().cmd_buf.extend_from_slice(data);
            return Status::Success.into();
        }

        let response = if self.apdu_state().cmd_buf.is_empty() {
            self.handle_ctap2(data)
        } else {
            self.apdu_state_mut().cmd_buf.extend_from_slice(data);
            let assembled = std::mem::take(&mut self.apdu_state_mut().cmd_buf);
            self.handle_ctap2(&assembled)
        };

        Response::from(response)
    }
}

impl iso7816::App for FidoApplet {
    fn aid(&self) -> iso7816::Aid {
        iso7816::Aid::new(&FIDO_AID)
    }
}

impl apdu_app::App for FidoApplet {
    fn select(
        &mut self,
        _interface: iso7816::Interface,
        apdu: apdu_app::CommandView<'_>,
        reply: &mut apdu_app::VecView<u8>,
    ) -> apdu_app::Result {
        tracing::debug!(
            class = %Trace::Byte(apdu.class().into_inner()),
            ins = %Trace::Ins(apdu.instruction()),
            p1 = %Trace::Byte(apdu.p1),
            p2 = %Trace::Byte(apdu.p2),
            "select"
        );

        self.apdu_state_mut().reset();
        reply
            .extend_from_slice(FIDO_VERSION)
            .map_err(|_| Status::NotEnoughMemory)?;
        Ok(())
    }

    fn deselect(&mut self) {
        tracing::debug!("deselect");
        self.apdu_state_mut().reset();
    }

    fn call(
        &mut self,
        _interface: iso7816::Interface,
        apdu: apdu_app::CommandView<'_>,
        reply: &mut apdu_app::VecView<u8>,
    ) -> apdu_app::Result {
        tracing::debug!(
            class = %Trace::Byte(apdu.class().into_inner()),
            ins = %Trace::Ins(apdu.instruction()),
            p1 = %Trace::Byte(apdu.p1),
            p2 = %Trace::Byte(apdu.p2),
            le = apdu.expected(),
            data = %Trace::Slice(apdu.data()),
            "call"
        );

        match self.process_command(&apdu).into_inner() {
            apdu_dispatch::Response::Data(d) => {
                tracing::debug!(data = %Trace::Slice(d.as_slice()), "reply");
                reply.extend(d);
            }
            apdu_dispatch::Response::Status(Status::Success) => {
                tracing::debug!(status = ?Status::Success, "reply");
            }
            apdu_dispatch::Response::Status(s) => {
                tracing::debug!(status = ?s, "reply");
                return Err(s);
            }
        }

        Ok(())
    }
}

/// Thread-safe, clonable handle to a [`FidoApplet`] shared across transports
/// (such as PC/SC APDU and Linux UHID).
#[derive(Clone)]
pub struct SharedFidoApplet(Arc<Mutex<FidoApplet>>);

impl Default for SharedFidoApplet {
    fn default() -> Self {
        Self::new(FidoApplet::new())
    }
}

impl From<FidoApplet> for SharedFidoApplet {
    fn from(applet: FidoApplet) -> Self {
        Self::new(applet)
    }
}

impl fmt::Debug for SharedFidoApplet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedFidoApplet").finish_non_exhaustive()
    }
}

impl SharedFidoApplet {
    /// Wrap a [`FidoApplet`] in a shared, thread-safe handle.
    #[must_use]
    pub fn new(applet: FidoApplet) -> Self {
        Self(Arc::new(Mutex::new(applet)))
    }

    /// Acquire the underlying [`FidoApplet`] mutex guard, recovering if poisoned.
    pub fn lock(&self) -> MutexGuard<'_, FidoApplet> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Dispatch a single CTAP2 request (`[cmd_byte, cbor_params...]`) through
    /// the shared [`FidoApplet`].
    #[must_use]
    pub fn handle_ctap2(&self, request: &[u8]) -> Vec<u8> {
        self.lock().handle_ctap2(request)
    }

    /// Clear transient power-cycle state on the shared [`FidoApplet`].
    pub fn power_cycle(&self) {
        self.lock().power_cycle();
    }
}

impl iso7816::App for SharedFidoApplet {
    fn aid(&self) -> iso7816::Aid {
        iso7816::Aid::new(&FIDO_AID)
    }
}

impl apdu_app::App for SharedFidoApplet {
    fn select(
        &mut self,
        interface: iso7816::Interface,
        apdu: apdu_app::CommandView<'_>,
        reply: &mut apdu_app::VecView<u8>,
    ) -> apdu_app::Result {
        self.lock().select(interface, apdu, reply)
    }

    fn deselect(&mut self) {
        self.lock().deselect();
    }

    fn call(
        &mut self,
        interface: iso7816::Interface,
        apdu: apdu_app::CommandView<'_>,
        reply: &mut apdu_app::VecView<u8>,
    ) -> apdu_app::Result {
        self.lock().call(interface, apdu, reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apdu_app::App as _;
    use apdu_dispatch::dispatch::ApduDispatch;
    use apdu_dispatch::interchanges::{Channel, Data};
    use ciborium::Value;

    use crate::cbor;
    use crate::status::CtapStatus;

    const SELECT_FIDO: &[u8] = &[
        0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01, 0x00,
    ];
    const SW_OK: [u8; 2] = [0x90, 0x00];

    /// Helper driving a single [`SharedFidoApplet`] through [`ApduDispatch`].
    fn with_dispatch(applet: &mut SharedFidoApplet, f: impl FnOnce(&mut dyn FnMut(&[u8]) -> Vec<u8>)) {
        let contact = Channel::new();
        let contactless = Channel::new();
        let (mut req, contact_rp) = contact.split().expect("contact channel");
        let (_, contactless_rp) = contactless.split().expect("contactless channel");
        let mut dispatch = ApduDispatch::new(contact_rp, contactless_rp);

        let mut transmit = |apdu: &[u8]| -> Vec<u8> {
            req.request(Data::from_slice(apdu).expect("apdu fits"))
                .expect("queue request");
            let iface = dispatch.poll(&mut [applet]);
            assert_eq!(iface, Some(iso7816::Interface::Contact));
            req.take_response().expect("response").to_vec()
        };

        f(&mut transmit);
    }

    /// Build a `MakeCredential` CTAP2 frame whose response exceeds 256 bytes
    /// (because it includes the X.509 attestation certificate).
    fn make_credential_frame() -> Vec<u8> {
        let params = Value::Map(vec![
            (Value::from(1), Value::Bytes(vec![0xAA; 32])),
            (
                Value::from(2),
                Value::Map(vec![(Value::from("id"), Value::from("example.com"))]),
            ),
            (
                Value::from(3),
                Value::Map(vec![
                    (Value::from("id"), Value::Bytes(b"user-1".to_vec())),
                    (Value::from("name"), Value::from("alice")),
                ]),
            ),
            (
                Value::from(4),
                Value::Array(vec![Value::Map(vec![
                    (Value::from("alg"), Value::from(-7)),
                    (Value::from("type"), Value::from("public-key")),
                ])]),
            ),
            (
                Value::from(7),
                Value::Map(vec![(Value::from("rk"), Value::from(true))]),
            ),
        ]);
        let mut frame = vec![0x01];
        frame.extend_from_slice(&cbor::encode_canonical(&params).expect("encode cbor"));
        frame
    }

    fn build_extended_nfcctap(payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).expect("payload fits u16");
        let mut apdu = Vec::with_capacity(9 + payload.len());
        apdu.extend_from_slice(&[0x80, 0x10, 0x00, 0x00, 0x00]);
        apdu.extend_from_slice(&len.to_be_bytes());
        apdu.extend_from_slice(payload);
        apdu.extend_from_slice(&[0x00, 0x00]); // Le = 65536
        apdu
    }

    #[test]
    fn select_returns_fido_2_0_and_short_get_info_succeeds() {
        let mut shared = SharedFidoApplet::default();
        with_dispatch(&mut shared, |tx| {
            let sel = tx(SELECT_FIDO);
            assert_eq!(sel, [b"FIDO_2_0".as_slice(), &SW_OK].concat());

            // Short NFCCTAP_MSG: GetInfo (0x04) with P1=0x80 (short APDU flag) and Le=0x00 (256)
            let resp = tx(&[0x80, 0x10, 0x80, 0x00, 0x01, 0x04, 0x00]);
            // Reassemble in case GetInfo exceeds 256 bytes, or verify directly if <= 256.
            let mut full = Vec::new();
            let mut cur = resp;
            loop {
                let sw = &cur[cur.len() - 2..];
                full.extend_from_slice(&cur[..cur.len() - 2]);
                if sw == SW_OK {
                    break;
                }
                assert_eq!(sw[0], 0x61, "unexpected SW: {sw:02X?}");
                cur = tx(&[0x00, 0xC0, 0x00, 0x00, sw[1]]);
            }
            assert_eq!(full[0], CtapStatus::Ok.as_u8());
            assert!(cbor::decode_value(&full[1..]).is_ok());
        });
    }

    #[test]
    fn command_chaining_cla_90_to_80_and_response_chaining_61_xx() {
        let mut shared = SharedFidoApplet::default();
        let frame = make_credential_frame();
        assert!(frame.len() > 60, "test payload should span multiple chunks");

        with_dispatch(&mut shared, |tx| {
            assert_eq!(tx(SELECT_FIDO), [b"FIDO_2_0".as_slice(), &SW_OK].concat());

            // Split MakeCredential across 3 chained short APDUs (CLA=0x90 -> 0x90 -> 0x80).
            let chunks: Vec<&[u8]> = frame.chunks(40).collect();
            assert!(chunks.len() >= 2);
            let mut resp = Vec::new();
            for (idx, chunk) in chunks.iter().enumerate() {
                let is_last = idx + 1 == chunks.len();
                let cla = if is_last { 0x80 } else { 0x90 };
                let mut apdu = Vec::with_capacity(6 + chunk.len());
                apdu.extend_from_slice(&[cla, 0x10, 0x00, 0x00, u8::try_from(chunk.len()).unwrap()]);
                apdu.extend_from_slice(chunk);
                if is_last {
                    apdu.push(0x00); // Le = 256
                }
                let r = tx(&apdu);
                if is_last {
                    resp = r;
                } else {
                    assert_eq!(r, SW_OK, "chained chunk {idx} must be acknowledged");
                }
            }

            // Response is > 256 bytes, so first response must end with 61 XX.
            assert_eq!(resp[resp.len() - 2], 0x61, "expected 61 XX chaining");
            let mut full = resp[..resp.len() - 2].to_vec();
            let mut next_le = resp[resp.len() - 1];
            let mut get_response_count = 0;

            loop {
                get_response_count += 1;
                let next = tx(&[0x00, 0xC0, 0x00, 0x00, next_le]);
                let sw = &next[next.len() - 2..];
                full.extend_from_slice(&next[..next.len() - 2]);
                if sw == SW_OK {
                    break;
                }
                assert_eq!(sw[0], 0x61, "unexpected SW during GET RESPONSE: {sw:02X?}");
                next_le = sw[1];
            }

            assert!(get_response_count >= 1);
            assert!(full.len() > 256);
            assert_eq!(full[0], CtapStatus::Ok.as_u8());
            assert!(cbor::decode_value(&full[1..]).is_ok());
        });
    }

    #[test]
    fn extended_length_apdu_returns_full_response_in_one_shot() {
        let mut shared = SharedFidoApplet::default();
        let frame = make_credential_frame();
        let apdu = build_extended_nfcctap(&frame);

        with_dispatch(&mut shared, |tx| {
            assert_eq!(tx(SELECT_FIDO), [b"FIDO_2_0".as_slice(), &SW_OK].concat());

            let resp = tx(&apdu);
            assert_eq!(&resp[resp.len() - 2..], &SW_OK);
            let body = &resp[..resp.len() - 2];
            assert!(body.len() > 256, "MakeCredential response should exceed 256 bytes");
            assert_eq!(body[0], CtapStatus::Ok.as_u8());
            assert!(cbor::decode_value(&body[1..]).is_ok());
        });
    }

    #[test]
    fn deselect_clears_chaining_buffer_without_touching_state() {
        let mut applet = FidoApplet::new();
        // Create a discoverable credential first via direct CTAP2.
        let mc_resp = applet.handle_ctap2(&make_credential_frame());
        assert_eq!(mc_resp[0], CtapStatus::Ok.as_u8());

        // Start a chained command directly on FidoApplet (CLA=0x90).
        let partial = [0x90, 0x10, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03];
        assert_eq!(applet.process(&partial).status(), Status::Success);
        assert_eq!(applet.apdu_state().cmd_buf.len(), 3);

        // Deselect clears chaining buffer, preserves credentials.
        applet.deselect();
        assert_eq!(applet.apdu_state().cmd_buf, &[][..]);

        // Subsequent GetInfo works cleanly (no stale bytes from aborted chain).
        let info = applet.process(&[0x80, 0x10, 0x00, 0x00, 0x01, 0x04, 0x00]);
        assert_eq!(info.status(), Status::Success);
        assert_eq!(info.data()[0], CtapStatus::Ok.as_u8());

        // Verify credential was preserved (remaining discoverable count decreased by 1).
        let Value::Map(entries) = cbor::decode_value(&info.data()[1..]).unwrap() else {
            panic!("expected CBOR map");
        };
        let remaining: u32 =
            cbor::from_value(cbor::map_get(&entries, &Value::from(0x14)).unwrap()).unwrap();
        assert_eq!(remaining, crate::fido::DEFAULT_MAX_DISCOVERABLE_CREDENTIALS - 1);
    }

    #[test]
    fn invalid_ins_cla_p1p2_and_oversized_chain_return_iso_errors() {
        let mut shared = SharedFidoApplet::default();
        with_dispatch(&mut shared, |tx| {
            assert_eq!(tx(SELECT_FIDO), [b"FIDO_2_0".as_slice(), &SW_OK].concat());

            // Invalid INS -> 6D 00
            assert_eq!(tx(&[0x80, 0x99, 0x00, 0x00]), [0x6D, 0x00]);
            // Invalid CLA -> 6E 00
            assert_eq!(tx(&[0xA0, 0x10, 0x00, 0x00, 0x01, 0x04]), [0x6E, 0x00]);
            // Invalid P1/P2 -> 6A 86
            assert_eq!(tx(&[0x80, 0x10, 0x01, 0x00, 0x01, 0x04]), [0x6A, 0x86]);
            assert_eq!(tx(&[0x80, 0x10, 0x00, 0x01, 0x01, 0x04]), [0x6A, 0x86]);
        });

        // Direct chaining overflow guard (> MAX_MSG_SIZE -> 67 00 and clears buffer).
        let mut applet = FidoApplet::new();
        let big_chunk = [vec![0x90, 0x10, 0x00, 0x00, 0xFF], vec![0xAA; 255]].concat();
        for _ in 0..8 {
            assert_eq!(applet.process(&big_chunk).status(), Status::Success);
        }
        // 8 * 255 = 2040 bytes buffered; adding 16 more exceeds 2048 -> WrongLength
        let overflow = [vec![0x80, 0x10, 0x00, 0x00, 0x10], vec![0xBB; 16]].concat();
        assert_eq!(applet.process(&overflow).status(), Status::WrongLength);
        assert_eq!(applet.apdu_state().cmd_buf, &[][..]);
    }
}
