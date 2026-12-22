//! GET DATA (0xCB) and PUT DATA (0xDB): the card's data objects — the 24
//! slot certificates plus the CHUID (`5F C1 02`), the PIN-protected data
//! object (`5F C1 09`), the Cardholder Iris Images (`5F C1 21`), the Yubico
//! admin object (`5F FF 00`), and the PIV application data objects
//! (`5F A1 00`..=`5F A1 FF`) — stored opaquely as the raw value of their `53`
//! template and served back verbatim.
//!
//! A slot certificate lives on the slot itself (`Slot::cert`), so the
//! certificate objects are per-slot state while the non-slot objects live in
//! [`PivData`]. Both are opaque: the applet neither parses nor rewrites a
//! value, so a certificate written with the host's
//! `encode_certificate` (DER or gzip, `CertInfo` `0x00`/`0x01`) reads back
//! byte-identical.

use crate::{
    PivApplet, Response,
    tlv::{DecodeValue, EncodeValue, tlv_struct},
};
use sftcrd_tlv::{Decode as _, Encode as _, EncodeError};
use std::collections::BTreeMap;
use x509_cert::der::{Decode, Encode};

const OBJECT_CHUID: [u8; 3] = [0x5F, 0xC1, 0x02];
const OBJECT_PIN_PROTECTED_DATA: [u8; 3] = [0x5F, 0xC1, 0x09];
const OBJECT_IRIS_IMAGES: [u8; 3] = [0x5F, 0xC1, 0x21];
const OBJECT_ADMIN_DATA: [u8; 3] = [0x5F, 0xFF, 0x00];

/// The `F9` attestation certificate object tag (the Yubico PIV Attestation
/// Certificate), the one data object the applet mints at construction.
const ATTESTATION_OBJECT_TAG: [u8; 3] = [0x5F, 0xFF, 0x01];

/// The non-slot data objects: the CHUID (`5F C1 02`), the PIN-protected
/// data object (`5F C1 09`), the Cardholder Iris Images (`5F C1 21`), the
/// Yubico admin object (`5F FF 00`), and PIV application data objects
/// (`5F A1 00`..=`5F A1 FF`), each stored opaquely as the value of its `53`
/// template and absent until first written (or after being cleared with an
/// empty `53 00` value).
#[derive(Default)]
pub struct PivData {
    /// The CHUID (card holder unique identifier), `None` at the factory.
    chuid: Option<Vec<u8>>,
    /// The PIN-protected data object, `None` at the factory.
    pin_protected: Option<Vec<u8>>,
    /// The Cardholder Iris Images object (`5F C1 21`), `None` at the factory.
    iris_images: Option<Vec<u8>>,
    /// The Yubico admin object (`5F FF 00`), `None` at the factory.
    admin_data: Option<Vec<u8>>,
    /// PIV application data objects (`5F A1 00`..=`5F A1 FF`), keyed by the
    /// third byte, each stored opaquely as the value of its `53` template.
    app_data: BTreeMap<u8, Vec<u8>>,
}

impl PivApplet {
    /// GET DATA (0xCB, P1P2=`3FFF`): read a data object by its
    /// `5C`-wrapped tag — a slot certificate, the CHUID, an admin object —
    /// and return it wrapped in the `53` data template.
    ///
    /// The value is served verbatim, however it was written. A case-4 `Le`
    /// smaller than the wrapped value re-enters the usual `61xx` / GET
    /// RESPONSE continuation; a tag no object exists under answers `6A82`.
    pub(crate) fn process_get_data(&mut self, command: &sftcrd_apdu::CommandView<'_>) -> Response {
        if command.p1 != 0x3F || command.p2 != 0xFF {
            return iso7816::Status::IncorrectP1OrP2Parameter.into();
        }
        let Ok(get_data) = GetDataRequest::decode_tlv(command.data()) else {
            return iso7816::Status::IncorrectDataParameter.into();
        };
        if get_data.selector.requires_pin() && !self.pin.verified() {
            return iso7816::Status::SecurityStatusNotSatisfied.into();
        }
        match self.data_object_value(get_data.selector) {
            Some(value) => {
                let response = GetDataResponse { data: &value }.encode_tlv();
                match response {
                    Ok(response) => response.into(),
                    Err(_) => iso7816::Status::MemoryFailure.into(),
                }
            }
            None => iso7816::Status::NotFound.into(),
        }
    }

    /// PUT DATA (0xDB, P1P2=`3FFF`): write a data object — a slot
    /// certificate or a non-slot object — under its `5C`-wrapped tag.
    ///
    /// Management-gated like the other slot commands (the `9B` management
    /// session unlocked, else `6982`). The value is the `53` template's
    /// content, stored verbatim: writing the empty value is how the host
    /// clears a slot certificate.
    pub(crate) fn process_put_data(&mut self, command: &sftcrd_apdu::CommandView<'_>) -> Response {
        if command.p1 != 0x3F || command.p2 != 0xFF {
            return iso7816::Status::IncorrectP1OrP2Parameter.into();
        }

        if let Err(sw) = self.management_unlocked() {
            return sw.into();
        }

        let Ok(put_data) = PutDataRequest::decode_tlv(command.data()) else {
            return iso7816::Status::IncorrectDataParameter.into();
        };

        match self.store_data_object(put_data.selector, put_data.data) {
            Ok(()) => iso7816::Status::Success.into(),
            Err(sw) => sw.into(),
        }
    }

    /// The value stored under the object `tag` — the slot's certificate for
    /// a slot tag, the `F9` attestation certificate for `5F FF 01`, the
    /// corresponding [`PivData`] object otherwise — or `None` when nothing
    /// has been stored under it.
    fn data_object_value(&self, selector: Selector) -> Option<Vec<u8>> {
        match selector {
            Selector::Chuid => self.data.chuid.clone(),
            Selector::PinData => self.data.pin_protected.clone(),
            Selector::IrisImages => self.data.iris_images.clone(),
            Selector::AdminData => self.data.admin_data.clone(),
            Selector::Slot(slot) => self.slots[slot].cert.clone(),
            Selector::AttestationCert => self.attestation.cert.to_der().ok(),
            Selector::AppData(id) => self.data.app_data.get(&id).cloned(),
        }
    }

    /// Store `value` under the object `tag`: the slot's certificate for a
    /// slot tag, the `F9` attestation certificate for `5F FF 01`, the
    /// corresponding [`PivData`] object otherwise. An empty `value` clears the
    /// stored entry for all objects except `5F FF 01` (which validates X.509
    /// DER). Returns whether the tag names a known object.
    pub(crate) fn store_data_object(
        &mut self,
        selector: Selector,
        value: &[u8],
    ) -> Result<(), iso7816::Status> {
        let non_empty = || (!value.is_empty()).then(|| Vec::from(value));
        match selector {
            Selector::Chuid => self.data.chuid = non_empty(),
            Selector::PinData => self.data.pin_protected = non_empty(),
            Selector::IrisImages => self.data.iris_images = non_empty(),
            Selector::AdminData => self.data.admin_data = non_empty(),
            Selector::Slot(slot) => self.slots[slot].cert = non_empty(),
            Selector::AttestationCert => {
                self.attestation.cert = Some(
                    x509_cert::Certificate::from_der(value)
                        .map_err(|_| iso7816::Status::IncorrectDataParameter)?,
                );
            }
            Selector::AppData(id) => {
                if value.is_empty() {
                    self.data.app_data.remove(&id);
                } else {
                    self.data.app_data.insert(id, Vec::from(value));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selector {
    Chuid,
    PinData,
    IrisImages,
    AdminData,
    Slot(crate::piv::Slot),
    AttestationCert,
    AppData(u8),
}

impl Selector {
    /// Whether reading this object via `GET DATA` requires a verified PIN in
    /// the current session.
    fn requires_pin(self) -> bool {
        matches!(self, Self::PinData | Self::IrisImages)
    }
}

impl DecodeValue<'_> for Selector {
    fn decode_bytes(bytes: &'_ [u8]) -> Result<Self, sftcrd_tlv::DecodeError> {
        fn cert_slot_index(tag: u8) -> Option<crate::piv::Slot> {
            match tag {
                0x05 => Some(crate::piv::Slot::Authentication),
                0x0A => Some(crate::piv::Slot::Signature),
                0x0B => Some(crate::piv::Slot::KeyManagement),
                0x01 => Some(crate::piv::Slot::CardAuthentication),
                v @ 0x0D..=0x20 => crate::piv::Slot::retired(v - 0x0C),
                _ => None,
            }
        }

        let Ok(bytes) = <[u8; 3]>::try_from(bytes) else {
            return Err(sftcrd_tlv::DecodeError::InvalidValue);
        };

        match bytes {
            OBJECT_CHUID => Ok(Self::Chuid),
            OBJECT_PIN_PROTECTED_DATA => Ok(Self::PinData),
            OBJECT_IRIS_IMAGES => Ok(Self::IrisImages),
            OBJECT_ADMIN_DATA => Ok(Self::AdminData),
            ATTESTATION_OBJECT_TAG => Ok(Selector::AttestationCert),
            [0x5F, 0xC1, slot] if let Some(slot) = cert_slot_index(slot) => {
                Ok(Selector::Slot(slot))
            }
            [0x5F, 0xA1, id] => Ok(Selector::AppData(id)),
            _ => Err(sftcrd_tlv::DecodeError::InvalidValue),
        }
    }
}

impl EncodeValue for Selector {
    fn length(&self) -> usize {
        3
    }

    fn encode_bytes(&self, buf: &mut [u8]) -> Result<(), EncodeError> {
        fn cert_slot_index(slot: crate::piv::Slot) -> u8 {
            match slot {
                crate::piv::Slot::Authentication => 0x05,
                crate::piv::Slot::Signature => 0x0A,
                crate::piv::Slot::KeyManagement => 0x0B,
                crate::piv::Slot::CardAuthentication => 0x01,
                crate::piv::Slot::Retired(index) => index.value() + 0x0C,
            }
        }

        let value = match self {
            Selector::Chuid => OBJECT_CHUID,
            Selector::PinData => OBJECT_PIN_PROTECTED_DATA,
            Selector::IrisImages => OBJECT_IRIS_IMAGES,
            Selector::AdminData => OBJECT_ADMIN_DATA,
            Selector::Slot(slot) => [0x5F, 0xC1, cert_slot_index(*slot)],
            Selector::AttestationCert => ATTESTATION_OBJECT_TAG,
            Selector::AppData(id) => [0x5F, 0xA1, *id],
        };

        buf.copy_from_slice(&value);
        Ok(())
    }
}

tlv_struct! {
    #[derive(Debug)]
    #[length(sftcrd_tlv::BerLength)]
    struct GetDataRequest {
        #[tag(0x5C)]
        selector: Selector,
    }
}

tlv_struct! {
    #[derive(Debug)]
    #[length(sftcrd_tlv::BerLength)]
    struct GetDataResponse<'a> {
        #[tag(0x53)]
        data: &'a [u8],
    }
}

tlv_struct! {
    #[derive(Debug)]
    #[length(sftcrd_tlv::BerLength)]
    struct PutDataRequest<'a> {
        #[tag(0x5C)]
        selector: Selector,
        #[tag(0x53)]
        data: &'a [u8],
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::general_auth::tests::mgmt_handshake;
    use iso7816::Status;
    use keyroost_piv::{
        CertInfo, KeyAlg, PinPolicy, Slot, TouchPolicy, encode_certificate, general_auth_sign,
        generate_key, get_data, put_data, unwrap_data_object, verify_pin,
    };

    /// The three-byte certificate-object tag of slot `index` — the inverse
    /// of [`cert_slot_index`], used to walk all 24 objects in the tests.
    fn slot_cert_tag(index: usize) -> [u8; 3] {
        match index {
            0 => [0x5F, 0xC1, 0x05],
            1 => [0x5F, 0xC1, 0x0A],
            2 => [0x5F, 0xC1, 0x0B],
            3 => [0x5F, 0xC1, 0x01],
            i => [0x5F, 0xC1, 0x0C + (i - 3) as u8],
        }
    }

    fn all_object_tags() -> [[u8; 3]; 28] {
        let mut tags = [slot_cert_tag(0); 28];
        for (i, tag) in tags[..24].iter_mut().enumerate() {
            *tag = slot_cert_tag(i);
        }
        tags[24] = OBJECT_CHUID;
        tags[25] = OBJECT_PIN_PROTECTED_DATA;
        tags[26] = OBJECT_IRIS_IMAGES;
        tags[27] = OBJECT_ADMIN_DATA;
        tags
    }

    #[test]
    fn test_decode_selector() {
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xC1, 0x05]),
            Ok(Selector::Slot(crate::piv::Slot::Authentication))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xC1, 0x0A]),
            Ok(Selector::Slot(crate::piv::Slot::Signature))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xC1, 0x0B]),
            Ok(Selector::Slot(crate::piv::Slot::KeyManagement))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xC1, 0x01]),
            Ok(Selector::Slot(crate::piv::Slot::CardAuthentication))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xC1, 0x0D]),
            Ok(Selector::Slot(
                crate::piv::Slot::retired(1).expect("retired 1")
            ))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xA1, 0x9A]),
            Ok(Selector::AppData(0x9A))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xA1, 0x00]),
            Ok(Selector::AppData(0x00))
        );
        assert_eq!(
            Selector::decode_tlv(&[0x5F, 0xA1, 0xFF]),
            Ok(Selector::AppData(0xFF))
        );
        assert_eq!(
            Selector::decode_tlv(&OBJECT_IRIS_IMAGES),
            Ok(Selector::IrisImages)
        );
    }

    #[test]
    fn selector_decode_rejects_wrong_length() {
        assert_eq!(
            Selector::decode_bytes(&[0x5F, 0xA1]),
            Err(sftcrd_tlv::DecodeError::InvalidValue)
        );
        assert_eq!(
            Selector::decode_bytes(&[0x5F, 0xA1, 0x9A, 0x00]),
            Err(sftcrd_tlv::DecodeError::InvalidValue)
        );
        assert_eq!(
            Selector::decode_bytes(&[0x5F, 0xC1, 0x05, 0x00]),
            Err(sftcrd_tlv::DecodeError::InvalidValue)
        );
    }

    /// Factory-fresh applet returns `6A82` (`NotFound`) without PIN for every
    /// tag in `0x5FA100..=0x5FA1FF`.
    #[test]
    fn factory_applet_has_no_app_data() {
        let mut applet = PivApplet::new();
        for id in 0x00u8..=0xFF {
            let tag = [0x5F, 0xA1, id];
            let resp = applet.process(&get_data(&tag));
            assert_eq!(resp.status(), Status::NotFound, "GET {tag:02X?}");
        }
    }

    /// PUT DATA for `0x5FA1xx` requires an unlocked management session: locked
    /// answers `6982`, unlocked answers `9000`.
    #[test]
    fn app_data_put_requires_management_session() {
        let mut applet = PivApplet::new();
        let tag = [0x5F, 0xA1, 0x9A];
        let locked = applet.process(&put_data(&tag, &[0xDE, 0xAD, 0xBE, 0xEF]));
        assert_eq!(locked.status(), Status::SecurityStatusNotSatisfied);

        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let unlocked = applet.process(&put_data(&tag, &[0xDE, 0xAD, 0xBE, 0xEF]));
        assert_eq!(unlocked.status(), Status::Success);
    }

    /// PUT then GET round-trips arbitrary opaque payloads byte-identically for
    /// slot-associated (`0x5FA19A`, `0x5FA19C`, `0x5FA19D`, `0x5FA19E`,
    /// `0x5FA182..=0x5FA195`) and non-slot (`0x5FA100`, `0x5FA1FF`) tags
    /// without requiring PIN verification on GET.
    #[test]
    fn app_data_put_get_round_trips() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);

        let mut tags: Vec<[u8; 3]> = vec![
            [0x5F, 0xA1, 0x00],
            [0x5F, 0xA1, 0x9A],
            [0x5F, 0xA1, 0x9C],
            [0x5F, 0xA1, 0x9D],
            [0x5F, 0xA1, 0x9E],
            [0x5F, 0xA1, 0xFF],
        ];
        for slot in 0x82u8..=0x95 {
            tags.push([0x5F, 0xA1, slot]);
        }

        for (i, tag) in tags.iter().enumerate() {
            let payload: Vec<u8> = (0u8..32).map(|b| b.wrapping_add(i as u8)).collect();
            let resp = applet.process(&put_data(tag, &payload));
            assert_eq!(resp.status(), Status::Success, "PUT {tag:02X?}");

            let resp = applet.process(&get_data(tag));
            assert_eq!(resp.status(), Status::Success, "GET {tag:02X?}");
            let inner = unwrap_data_object(resp.data()).expect("a well-formed 53 template");
            assert_eq!(inner, payload.as_slice(), "round trip {tag:02X?}");
        }
    }

    /// PUT then GET every object class — all 24 slot certificates plus the
    /// four non-slot objects — asserting the value reads back
    /// byte-identical through the host's own builders and parser.
    #[test]
    fn put_get_round_trips_every_object_class() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        assert_eq!(
            applet
                .process(&verify_pin(b"123456").expect("valid PIN"))
                .status(),
            Status::Success
        );
        let value = [0xA5u8; 16];
        for tag in all_object_tags() {
            let resp = applet.process(&put_data(&tag, &value));
            assert_eq!(resp.status(), iso7816::Status::Success, "PUT {tag:02X?}");
            let resp = applet.process(&get_data(&tag));
            assert_eq!(resp.status(), iso7816::Status::Success, "GET {tag:02X?}");
            let inner = unwrap_data_object(resp.data()).expect("a well-formed 53 template");
            assert_eq!(inner, value.as_slice(), "round trip {tag:02X?}");
        }
    }

    /// A certificate built with the host's encoder — DER plus the `CertInfo`
    /// `0x01` gzip flag — is stored opaquely: the `53` value PUT DATA wrote
    /// is what GET DATA returns, byte for byte.
    #[test]
    fn a_certificate_reads_back_byte_identical() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let der = [0x30u8; 120];
        let cert = encode_certificate(&der, CertInfo::Gzip);
        let tag = slot_cert_tag(0);
        let resp = applet.process(&put_data(&tag, &cert));
        assert_eq!(resp.status(), iso7816::Status::Success);
        let resp = applet.process(&get_data(&tag));
        assert_eq!(resp.status(), iso7816::Status::Success);
        let inner = unwrap_data_object(resp.data()).expect("a well-formed 53 template");
        assert_eq!(inner, cert.as_slice());
    }

    /// The factory-fresh applet stores no object: PIN-protected tags answer
    /// `6982` until the PIN is verified, and every object tag answers `6A82`
    /// once PIN-verified until first written.
    #[test]
    fn factory_applet_has_no_objects() {
        let mut applet = PivApplet::new();
        for tag in all_object_tags() {
            let expected = if tag == OBJECT_PIN_PROTECTED_DATA || tag == OBJECT_IRIS_IMAGES {
                Status::SecurityStatusNotSatisfied
            } else {
                Status::NotFound
            };
            let resp = applet.process(&get_data(&tag));
            assert_eq!(resp.status(), expected, "GET {tag:02X?} without PIN");
        }

        assert_eq!(
            applet
                .process(&verify_pin(b"123456").expect("valid PIN"))
                .status(),
            Status::Success
        );
        for tag in all_object_tags() {
            let resp = applet.process(&get_data(&tag));
            assert_eq!(resp.status(), Status::NotFound, "GET {tag:02X?} with PIN");
        }
    }

    /// PUT DATA is management-gated: locked answers `6982` and stores
    /// nothing; unlocked answers `9000`.
    #[test]
    fn put_data_requires_the_management_session() {
        let mut applet = PivApplet::new();
        let tag = slot_cert_tag(1);
        let locked = applet.process(&put_data(&tag, &[0x11; 4]));
        assert_eq!(locked.status(), Status::SecurityStatusNotSatisfied);
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let unlocked = applet.process(&put_data(&tag, &[0x11; 4]));
        assert_eq!(unlocked.status(), iso7816::Status::Success);
    }

    /// A GET DATA body that is not a `5C 03 <tag>` selector answers `6B00`.
    #[test]
    fn get_data_rejects_a_broken_selector() {
        let mut applet = PivApplet::new();
        // No body at all.
        assert_eq!(
            applet.process(&[0x00, 0xCB, 0x3F, 0xFF, 0x00]).status(),
            iso7816::Status::IncorrectDataParameter
        );
        // A selector of the wrong length.
        let broken = [0x00u8, 0xCB, 0x3F, 0xFF, 0x04, 0x5C, 0x02, 0x5F, 0xC1, 0x00];
        assert_eq!(
            applet.process(&broken).status(),
            iso7816::Status::IncorrectDataParameter
        );
    }

    /// A PUT DATA body missing its `53` template, underrunning its declared
    /// length, or trailing garbage answers `6B00`.
    #[test]
    fn put_data_rejects_a_broken_template() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        // Selector only — the `53` template is missing.
        let no_template = [0x00u8, 0xDB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x05];
        assert_eq!(
            applet.process(&no_template).status(),
            iso7816::Status::IncorrectDataParameter
        );
        // Declared length overruns the body.
        let underrun = [
            0x00u8, 0xDB, 0x3F, 0xFF, 0x09, 0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x53, 0x05, 0xAA, 0xBB,
        ];
        assert_eq!(
            applet.process(&underrun).status(),
            iso7816::Status::IncorrectDataParameter
        );
        // Garbage after the `53` template's value.
        let trailing = [
            0x00u8, 0xDB, 0x3F, 0xFF, 0x0A, 0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x53, 0x01, 0xAA, 0x00,
            0x00,
        ];
        assert_eq!(
            applet.process(&trailing).status(),
            iso7816::Status::IncorrectDataParameter
        );
    }

    /// PUT DATA for a tag no object exists under answers `6A82`.
    #[test]
    fn put_data_rejects_an_unknown_tag() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let resp = applet.process(&put_data(&[0x5F, 0xC1, 0x77], &[0x11]));
        assert_eq!(resp.status(), Status::IncorrectDataParameter);
    }

    /// PUT DATA answers `9000` with no data, like the card.
    #[test]
    fn put_data_answers_a_bare_9000() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let resp = applet.process(&put_data(&OBJECT_CHUID, &[0x01, 0x02]));
        assert_eq!(resp.data(), Vec::<u8>::new());
        assert_eq!(resp.status(), iso7816::Status::Success);
    }

    /// GET DATA on `0x5FC121` and `0x5FC109` returns `6982` when PIN is not
    /// verified, both before and after writing a payload.
    #[test]
    fn pin_protected_objects_require_pin_when_unwritten_and_written() {
        for tag in [OBJECT_IRIS_IMAGES, OBJECT_PIN_PROTECTED_DATA] {
            let mut applet = PivApplet::new();
            assert_eq!(
                applet.process(&get_data(&tag)).status(),
                Status::SecurityStatusNotSatisfied,
                "unwritten GET {tag:02X?} without PIN"
            );

            let (_step2, _challenge) = mgmt_handshake(&mut applet);
            let payload = [0x42u8; 24];
            assert_eq!(
                applet.process(&put_data(&tag, &payload)).status(),
                Status::Success
            );

            assert_eq!(
                applet.process(&get_data(&tag)).status(),
                Status::SecurityStatusNotSatisfied,
                "written GET {tag:02X?} without PIN"
            );

            assert_eq!(
                applet
                    .process(&verify_pin(b"123456").expect("valid PIN"))
                    .status(),
                Status::Success
            );
            let resp = applet.process(&get_data(&tag));
            assert_eq!(resp.status(), Status::Success);
            let inner = unwrap_data_object(resp.data()).expect("a well-formed 53 template");
            assert_eq!(inner, payload.as_slice());
        }
    }

    /// After VERIFY, GET DATA on `0x5FC121` returns `6A82` when unwritten
    /// and returns the exact PUT DATA payload once written.
    #[test]
    fn iris_images_after_verify_not_found_then_round_trips() {
        let mut applet = PivApplet::new();
        assert_eq!(
            applet
                .process(&verify_pin(b"123456").expect("valid PIN"))
                .status(),
            Status::Success
        );
        assert_eq!(
            applet.process(&get_data(&OBJECT_IRIS_IMAGES)).status(),
            Status::NotFound
        );

        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        // C2SP piv-data sealing key BER-TLV: E1 22 C1 20 <32-byte key>
        let mut payload = vec![0xE1, 0x22, 0xC1, 0x20];
        payload.extend(0x10u8..0x30);
        assert_eq!(
            applet
                .process(&put_data(&OBJECT_IRIS_IMAGES, &payload))
                .status(),
            Status::Success
        );

        let resp = applet.process(&get_data(&OBJECT_IRIS_IMAGES));
        assert_eq!(resp.status(), Status::Success);
        let inner = unwrap_data_object(resp.data()).expect("a well-formed 53 template");
        assert_eq!(inner, payload.as_slice());
    }

    /// PUT DATA on `0x5FC121` requires an unlocked management session.
    #[test]
    fn iris_images_put_requires_management_session() {
        let mut applet = PivApplet::new();
        let locked = applet.process(&put_data(&OBJECT_IRIS_IMAGES, &[0xE1, 0x02, 0xC1, 0x00]));
        assert_eq!(locked.status(), Status::SecurityStatusNotSatisfied);

        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let unlocked = applet.process(&put_data(&OBJECT_IRIS_IMAGES, &[0xE1, 0x02, 0xC1, 0x00]));
        assert_eq!(unlocked.status(), Status::Success);
    }

    /// On a PIN-policy `always` slot (`9C`), `VERIFY -> GA(9C) -> GET DATA 0x5FC121`
    /// succeeds, whereas `VERIFY -> GET DATA 0x5FC121 -> GA(9C)` consumes the
    /// single-use `Always` latch and fails GA with `6982`.
    #[test]
    fn iris_images_pin_policy_always_ordering() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        let gen_resp = applet.process(&generate_key(
            Slot::Signature,
            KeyAlg::EccP256.id(),
            PinPolicy::Default,
            TouchPolicy::Default,
        ));
        assert_eq!(gen_resp.status(), Status::Success);

        let sealing_key = [0xABu8; 36];
        assert_eq!(
            applet
                .process(&put_data(&OBJECT_IRIS_IMAGES, &sealing_key))
                .status(),
            Status::Success
        );

        let digest = [0x2Bu8; 32];

        // Sequence 1: VERIFY -> GA(9C) -> GET DATA(0x5FC121) succeeds.
        assert_eq!(
            applet
                .process(&verify_pin(b"123456").expect("valid PIN"))
                .status(),
            Status::Success
        );
        let sign_ok = applet.process(&general_auth_sign(KeyAlg::EccP256.id(), 0x9C, &digest));
        assert_eq!(sign_ok.status(), Status::Success);
        let read_ok = applet.process(&get_data(&OBJECT_IRIS_IMAGES));
        assert_eq!(read_ok.status(), Status::Success);
        let inner = unwrap_data_object(read_ok.data()).expect("a well-formed 53 template");
        assert_eq!(inner, sealing_key.as_slice());

        // Sequence 2: VERIFY -> GET DATA(0x5FC121) -> GA(9C) fails GA with 6982.
        assert_eq!(
            applet
                .process(&verify_pin(b"123456").expect("valid PIN"))
                .status(),
            Status::Success
        );
        let read_first = applet.process(&get_data(&OBJECT_IRIS_IMAGES));
        assert_eq!(read_first.status(), Status::Success);
        let sign_fail = applet.process(&general_auth_sign(KeyAlg::EccP256.id(), 0x9C, &digest));
        assert_eq!(sign_fail.status(), Status::SecurityStatusNotSatisfied);
    }

    /// Writing an empty `53 00` value via PUT DATA clears the stored entry
    /// for app data objects, slot certificates, and non-slot objects so a
    /// subsequent GET DATA answers `6A82` (`NotFound`).
    #[test]
    fn put_data_empty_clears_stored_objects() {
        let mut applet = PivApplet::new();
        let (_step2, _challenge) = mgmt_handshake(&mut applet);
        assert_eq!(
            applet
                .process(&verify_pin(b"123456").expect("valid PIN"))
                .status(),
            Status::Success
        );

        let tags = [
            OBJECT_CHUID,
            OBJECT_PIN_PROTECTED_DATA,
            OBJECT_IRIS_IMAGES,
            OBJECT_ADMIN_DATA,
            slot_cert_tag(0),
            [0x5F, 0xA1, 0x9A],
        ];

        for tag in tags {
            assert_eq!(
                applet.process(&put_data(&tag, &[0xDE, 0xAD])).status(),
                Status::Success,
                "PUT non-empty {tag:02X?}"
            );
            assert_eq!(
                applet.process(&get_data(&tag)).status(),
                Status::Success,
                "GET written {tag:02X?}"
            );
            assert_eq!(
                applet.process(&put_data(&tag, &[])).status(),
                Status::Success,
                "PUT empty {tag:02X?}"
            );
            assert_eq!(
                applet.process(&get_data(&tag)).status(),
                Status::NotFound,
                "GET cleared {tag:02X?}"
            );
        }
    }
}
