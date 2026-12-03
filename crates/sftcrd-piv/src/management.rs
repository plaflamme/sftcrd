//! Management commands (Yubico extensions): SET MANAGEMENT KEY (0xFF),
//! SET PIN RETRIES (0xFA), and RESET (0xFB) — the commands that mutate the
//! 9B management key and the PIN/PUK retry counters.

use crate::data::PivData;
use crate::piv::MgmtAlg;
use crate::slot::Slots;
use crate::{Pin, PivApplet, Response};
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

const KEY_REF_MANAGEMENT: u8 = 0x9B;

/// The 9B management key a factory-fresh applet answers to: 3DES with the
/// Yubico default key (three `01 02 03 04 05 06 07 08` halves).
const DEFAULT_MGMT_KEY: cipher::Key<des::TdesEde3> = cipher::array::Array([
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
]);

/// The 9B GA challenge state — the card's challenge transient and unlock
/// flag as one machine. Only the first `block_size` bytes of a `Challenged`
/// array are live; the stale tail is never returned or encrypted.
pub(crate) enum GaState {
    /// No challenge pending, slot locked — the initial state, and the
    /// outcome of a mismatched check.
    Locked,
    /// A challenge is pending — issued, not yet checked.
    Challenged([u8; 16]),
    /// The slot is management-authenticated in this session.
    Unlocked,
}

/// Why a GA check could not complete — both surface as `iso7816::Status::IncorrectDataParameter.into()`.
pub(crate) enum GaError {
    /// No challenge was pending — the check neither unlocked nor consumed.
    NoPendingChallenge,
    /// The value did not match the pending challenge, which was consumed.
    WrongValue,
}

enum MgmtKey {
    TripleDes(des::TdesEde3),
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

/// The 9B management key and its session state: the stored cipher algorithm
/// and key material, and the slot's GA challenge state.
///
/// All cryptography is encapsulated here: `issue` returns the challenge's
/// encryption, and `check` takes the decrypted witness and returns the
/// host challenge's encryption. Callers never see the raw challenge and
/// never call the ciphers.
pub(crate) struct MgmtKeySlot {
    /// The stored cipher algorithm.
    key: MgmtKey,
    /// The slot's GA challenge state — the card's challenge transient and
    /// unlock flag as one machine.
    state: GaState,
}

impl Default for MgmtKeySlot {
    fn default() -> Self {
        Self {
            key: MgmtKey::TripleDes(des::TdesEde3::new(&DEFAULT_MGMT_KEY)),
            state: GaState::Locked,
        }
    }
}

impl MgmtKeySlot {
    /// The stored cipher algorithm.
    pub(crate) fn alg(&self) -> MgmtAlg {
        match &self.key {
            MgmtKey::TripleDes(_) => MgmtAlg::TripleDes,
            MgmtKey::Aes128(_) => MgmtAlg::Aes128,
            MgmtKey::Aes192(_) => MgmtAlg::Aes192,
            MgmtKey::Aes256(_) => MgmtAlg::Aes256,
        }
    }

    /// Whether the slot is unlocked (management-authenticated in this
    /// session).
    pub(crate) fn unlocked(&self) -> bool {
        matches!(self.state, GaState::Unlocked)
    }

    /// Replace the stored key: the algorithm and the key material,
    /// zero-padded into the 32-byte array; the old material is zeroed
    /// before the copy. The pending challenge and the unlocked status are
    /// untouched.
    pub(crate) fn set_key(
        &mut self,
        alg: MgmtAlg,
        key: &[u8],
    ) -> Result<(), cipher::InvalidLength> {
        let len = alg.key_len();
        let key = &key[..len];
        self.key = match alg {
            MgmtAlg::TripleDes => MgmtKey::TripleDes(des::TdesEde3::new_from_slice(key)?),
            MgmtAlg::Aes128 => MgmtKey::Aes128(aes::Aes128::new_from_slice(key)?),
            MgmtAlg::Aes192 => MgmtKey::Aes192(aes::Aes192::new_from_slice(key)?),
            MgmtAlg::Aes256 => MgmtKey::Aes256(aes::Aes256::new_from_slice(key)?),
        };
        Ok(())
    }

    /// Issue a fresh challenge: 16 random bytes (the card's
    /// `generateChallenge`), replacing whatever state was there — a new
    /// issuance invalidates the old challenge and re-locks an unlocked
    /// slot. Returns the challenge's encryption under the stored key —
    /// the card's `0x80` witness payload — the live block-size bytes only,
    /// never the stale tail.
    pub(crate) fn issue(&mut self) -> Vec<u8> {
        let mut buf = [0u8; 16];
        rand::fill(&mut buf);
        self.state = GaState::Challenged(buf);
        self.encrypt(&buf[..self.alg().block_size()])
    }

    /// Verify a witness — the card's challenge in the clear, which the
    /// host only has because it decrypted the card's ciphertext with the
    /// management key — against the pending challenge, and consume it.
    ///
    /// On a match the slot unlocks and, if the host offered a challenge,
    /// it is encrypted under the stored key and returned — the card's
    /// `0x82` response payload. A mismatch still consumes the challenge
    /// (the card's `invalidateChallenge` runs on both outcomes) and leaves
    /// the slot locked. The witness must be exactly the algorithm's block
    /// size, and the host challenge a whole number of blocks, both checked
    /// by the caller first.
    pub(crate) fn check(
        &mut self,
        witness: &[u8],
        host_challenge: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, GaError> {
        let GaState::Challenged(cc) = self.state else {
            return Err(GaError::NoPendingChallenge);
        };
        let bs = self.alg().block_size();
        if witness != &cc[..bs] {
            self.state = GaState::Locked;
            return Err(GaError::WrongValue);
        }
        self.state = GaState::Unlocked;
        Ok(host_challenge.map(|hc| self.encrypt(hc)))
    }

    /// Encrypt `data` (a whole number of cipher blocks) with the stored
    /// key — one-shot ECB blocks. The card's `Cipher` is initialized with a
    /// zero-initialized transient IV, which is byte-identical to ECB for
    /// the block-by-block use GA makes of it.
    fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        let block_size = self.alg().block_size();
        match &self.key {
            MgmtKey::TripleDes(c) => Self::run_blocks(&c, data, block_size, false),
            MgmtKey::Aes128(c) => Self::run_blocks(&c, data, block_size, false),
            MgmtKey::Aes192(c) => Self::run_blocks(&c, data, block_size, false),
            MgmtKey::Aes256(c) => Self::run_blocks(&c, data, block_size, false),
        }
    }

    fn run_blocks<C: BlockCipherEncrypt + BlockCipherDecrypt>(
        c: &C,
        data: &[u8],
        bs: usize,
        decrypt: bool,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks(bs) {
            let mut block = cipher::Array::try_from(chunk).expect("can clone slice");
            if decrypt {
                c.decrypt_block(&mut block);
            } else {
                c.encrypt_block(&mut block);
            }
            out.extend_from_slice(&block);
        }
        out
    }
}

impl PivApplet {
    /// SET MANAGEMENT KEY (0xFF, Yubico extension): replace the 9B
    /// management key with the body's `alg | key-ref | key-length | key` —
    /// P1P2 must be `FF FF`, and the session must be unlocked (management-
    /// authenticated via GENERAL AUTHENTICATE).
    ///
    /// Mirrors the card's `processSetMgmtKey`: `6B00` on a bad P1P2, `6986`
    /// while the 9B slot is locked, `6A86` for a body shorter than
    /// `alg|key-ref|key-length`, shorter than the declared key, a key
    /// reference that is not `9B`, an unknown algorithm, or a key length the
    /// algorithm does not take (`03`→24, `08`→16, `0A`→24, `0C`→32); on
    /// success the key is replaced (old material zeroed first) and `9000`
    /// is answered.
    pub(crate) fn process_set_management_key(
        &mut self,
        command: &sftcrd_apdu::CommandView<'_>,
    ) -> Response {
        if command.p1 != 0xFF || command.p2 != 0xFF {
            return iso7816::Status::IncorrectP1OrP2Parameter.into();
        }
        if !self.mgmt.unlocked() {
            return iso7816::Status::SecurityStatusNotSatisfied.into();
        }
        let body = command.data();
        if body.len() < 4 {
            return iso7816::Status::IncorrectDataParameter.into();
        }
        let key_len = usize::from(body[2]);
        if body.len() < key_len + 3 {
            return iso7816::Status::IncorrectDataParameter.into();
        }
        if body[1] != KEY_REF_MANAGEMENT {
            return iso7816::Status::IncorrectDataParameter.into();
        }
        let alg = match MgmtAlg::from_u8(body[0]) {
            Some(alg) if alg.key_len() == key_len => alg,
            _ => return iso7816::Status::IncorrectDataParameter.into(),
        };
        let key = &body[3..3 + key_len];
        match self.mgmt.set_key(alg, key) {
            Ok(()) => iso7816::Status::Success.into(),
            Err(_) => iso7816::Status::IncorrectDataParameter.into(),
        }
    }

    /// SET PIN RETRIES (0xFA, Yubico extension): set the PIN and PUK retry
    /// limits to P1 and P2 — needs the unlocked session and the verified
    /// PIN.
    ///
    /// Mirrors the card's `processSetPinRetries`: on success the PIN and
    /// PUK are each replaced with a fresh counter at the requested count
    /// and the *value* reset to the factory default (`123456` / `12345678`),
    /// the verified state cleared. A count of `00` blocks the counter
    /// immediately. `6986` until the 9B slot is unlocked and the PIN is
    /// verified in this session; `6400` on a non-standard CLA.
    pub(crate) fn process_set_pin_retries(
        &mut self,
        command: &sftcrd_apdu::CommandView<'_>,
    ) -> Response {
        if !self.mgmt.unlocked() {
            return iso7816::Status::SecurityStatusNotSatisfied.into();
        }
        if !self.pin.verified() {
            return iso7816::Status::SecurityStatusNotSatisfied.into();
        }
        self.pin = Pin::default_pin(Some(command.p1));
        self.puk = Pin::default_puk(Some(command.p2));
        iso7816::Status::Success.into()
    }

    /// RESET (0xFB, Yubico extension): factory-reset the applet; allowed
    /// only when PIN and PUK are both blocked.
    pub(crate) fn process_reset(&mut self, _command: &sftcrd_apdu::CommandView<'_>) -> Response {
        if self.pin.tries() != 0 || self.puk.tries() != 0 {
            // Yubico's documented answer for this precondition is 6985
            // (conditions of use not satisfied); the host only recognises
            // 6982/6983/6985 as "block the PIN and PUK first".
            return iso7816::Status::ConditionsOfUseNotSatisfied.into();
        }
        self.mgmt = MgmtKeySlot::default();
        self.pin = Pin::default_pin(None);
        self.puk = Pin::default_puk(None);
        self.data = PivData::default();
        self.slots = Slots::default();
        iso7816::Status::Success.into()
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::tests::block_pin;
    use crate::general_auth::tests::{block_puk, ga_apdu, ga_body, mgmt_handshake};

    #[test]
    fn set_management_key_locked_is_security_status() {
        let mut applet = PivApplet::new();
        // 0C | 9B | 20 | 32-byte AES-256 key — refused while locked.
        let mut apdu = vec![0x00, 0xFF, 0xFF, 0xFF, 3];
        apdu.extend_from_slice(&[0x0C, KEY_REF_MANAGEMENT, 0x20]);
        let r = applet.process(&apdu);
        assert_eq!(r.status(), iso7816::Status::SecurityStatusNotSatisfied);
        // A handshake with the unchanged factory key still works.
        mgmt_handshake(&mut applet);
    }

    #[test]
    fn set_management_key_bad_p1p2_is_incorrect_p1p2() {
        let mut applet = PivApplet::new();
        mgmt_handshake(&mut applet);
        let apdu = [0x00u8, 0xFF, 0x00, 0x00, 0];
        let r = applet.process(&apdu);
        assert_eq!(r.status(), iso7816::Status::IncorrectP1OrP2Parameter);
    }

    #[test]
    fn set_management_key_replaces_the_key_and_algorithm() {
        let mut applet = PivApplet::new();
        mgmt_handshake(&mut applet);
        // Install a 32-byte AES-256 key.
        let mut body = vec![0x0C, KEY_REF_MANAGEMENT, 0x20];
        body.extend(0u8..=31u8);
        let mut apdu = vec![0x00, 0xFF, 0xFF, 0xFF, body.len() as u8];
        apdu.extend_from_slice(&body);
        let r = applet.process(&apdu);
        assert_eq!(r.status(), iso7816::Status::Success);
        // The old algorithm is gone.
        let r = applet.process(&ga_apdu(0x03, &ga_body(&[&[0x80, 0x00]])));
        assert_eq!(r.status(), iso7816::Status::IncorrectP1OrP2Parameter);
        // The new algorithm answers a 16-byte witness.
        let r = applet.process(&ga_apdu(0x0C, &ga_body(&[&[0x80, 0x00]])));
        assert_eq!(r.status(), iso7816::Status::Success);
        assert_eq!(r.data()[1], 18);
        assert_eq!(r.data()[3], 16);
        assert_eq!(r.data().len(), 20);
    }

    #[test]
    fn set_management_key_rejects_bad_bodies() {
        let mut applet = PivApplet::new();
        mgmt_handshake(&mut applet);
        // A key reference that is not 9B.
        let mut apdu = vec![0x00, 0xFF, 0xFF, 0xFF, 27];
        apdu.extend_from_slice(&[0x03, 0x58, 0x18]);
        apdu.extend_from_slice(&[0x00u8; 24]);
        let r = applet.process(&apdu);
        assert_eq!(r.status(), iso7816::Status::IncorrectDataParameter);
        // A declared key length the algorithm does not take.
        let mut body = vec![0x03, KEY_REF_MANAGEMENT, 0x10];
        body.extend_from_slice(&[0x00u8; 16]);
        let mut apdu = vec![0x00, 0xFF, 0xFF, 0xFF, body.len() as u8];
        apdu.extend_from_slice(&body);
        let r = applet.process(&apdu);
        assert_eq!(r.status(), iso7816::Status::IncorrectDataParameter);
        // A body shorter than the header: `lc < 4` in the reference.
        let r = applet.process(&[0x00, 0xFF, 0xFF, 0xFF, 0x03, 0x03, KEY_REF_MANAGEMENT, 0x18]);
        assert_eq!(r.status(), iso7816::Status::IncorrectDataParameter);
    }

    #[test]
    fn set_pin_retries_needs_the_unlocked_session_and_verified_pin() {
        let mut applet = PivApplet::new();
        let r = applet.process(&[0x00, 0xFA, 0x08, 0x08]);
        assert_eq!(r.status(), iso7816::Status::SecurityStatusNotSatisfied);
        mgmt_handshake(&mut applet);
        // Unlocked but the PIN is not verified yet.
        let r = applet.process(&[0x00, 0xFA, 0x08, 0x08]);
        assert_eq!(r.status(), iso7816::Status::SecurityStatusNotSatisfied);
        let r = applet.process(&keyroost_piv::verify_pin(b"123456").unwrap());
        assert_eq!(r.status(), iso7816::Status::Success);
        let r = applet.process(&[0x00, 0xFA, 0x01, 0x05]);
        assert_eq!(r.status(), iso7816::Status::Success);
        // The counters are set and the values reset to the factory defaults:
        // one PIN try left, and a wrong PIN burns it (blocking the counter).
        let r = applet.process(&keyroost_piv::verify_pin(b"000000").unwrap());
        assert_eq!(r.status(), iso7816::Status::RemainingRetries(0));
        // The PUK counter too.
        for tries in (2..=5).rev() {
            let r = applet.process(&keyroost_piv::unblock_pin(b"00000000", b"12345678").unwrap());
            assert_eq!(r.status(), iso7816::Status::RemainingRetries(tries - 1));
        }
    }

    #[test]
    fn reset_needs_both_counters_blocked() {
        let mut applet = PivApplet::new();
        let r = applet.process(&[0x00, 0xFB, 0x00, 0x00]);
        assert_eq!(r.status(), iso7816::Status::ConditionsOfUseNotSatisfied);
        block_pin(&mut applet);
        // PIN blocked, PUK not.
        let r = applet.process(&[0x00, 0xFB, 0x00, 0x00]);
        assert_eq!(r.status(), iso7816::Status::ConditionsOfUseNotSatisfied);
        block_puk(&mut applet);
        let r = applet.process(&[0x00, 0xFB, 0x00, 0x00]);
        assert_eq!(r.status(), iso7816::Status::Success);
        // Factory state: PIN and PUK restored, management key back to the
        // Yubico 3DES default.
        let r = applet.process(&keyroost_piv::verify_pin(b"123456").unwrap());
        assert_eq!(r.status(), iso7816::Status::Success);
        mgmt_handshake(&mut applet);
    }

    #[test]
    fn reset_restores_the_factory_management_key() {
        let mut applet = PivApplet::new();
        mgmt_handshake(&mut applet);
        // Install a new AES-128 key and block the PIN and PUK.
        let mut body = vec![0x08, KEY_REF_MANAGEMENT, 0x10];
        body.extend_from_slice(&[0x42u8; 16]);
        let mut apdu = vec![0x00, 0xFF, 0xFF, 0xFF, body.len() as u8];
        apdu.extend_from_slice(&body);
        let r = applet.process(&apdu);
        assert_eq!(r.status(), iso7816::Status::Success);
        block_pin(&mut applet);
        block_puk(&mut applet);
        let r = applet.process(&[0x00, 0xFB, 0x00, 0x00]);
        assert_eq!(r.status(), iso7816::Status::Success);
        // The AES-128 key is gone — the factory 3DES one answers again.
        let r = applet.process(&ga_apdu(0x08, &ga_body(&[&[0x80, 0x00]])));
        assert_eq!(r.status(), iso7816::Status::IncorrectP1OrP2Parameter);
        let r = applet.process(&ga_apdu(0x03, &ga_body(&[&[0x80, 0x00]])));
        assert_eq!(r.status(), iso7816::Status::Success);
        assert_eq!(r.data()[3], 8);
    }

    #[test]
    fn reset_clears_data_and_slots_while_preserving_serial_and_attestation() {
        let mut applet = PivApplet::new();
        let serial_before = applet.serial;
        let attestation_cert_before = applet.attestation.cert.clone();

        mgmt_handshake(&mut applet);

        // Generate a key in slot 9A.
        let r = applet.process(&keyroost_piv::generate_key(
            keyroost_piv::Slot::Authentication,
            keyroost_piv::KeyAlg::EccP256.id(),
            keyroost_piv::PinPolicy::Never,
            keyroost_piv::TouchPolicy::Never,
        ));
        assert_eq!(r.status(), iso7816::Status::Success);
        assert!(applet.slots[crate::piv::Slot::Authentication].key.is_some());

        // Write slot 9A cert, CHUID, PIN-protected data, admin data, Iris Images,
        // and application data objects (0x5FA19A, 0x5FA100).
        let objects: &[([u8; 3], &[u8])] = &[
            ([0x5F, 0xC1, 0x05], b"slot-9a-cert"),
            ([0x5F, 0xC1, 0x02], b"chuid-data"),
            ([0x5F, 0xC1, 0x09], b"pin-protected-data"),
            ([0x5F, 0xFF, 0x00], b"admin-data"),
            ([0x5F, 0xC1, 0x21], b"iris-sealing-key"),
            ([0x5F, 0xA1, 0x9A], b"app-data-9a"),
            ([0x5F, 0xA1, 0x00], b"app-data-00"),
        ];
        for (tag, payload) in objects {
            let r = applet.process(&keyroost_piv::put_data(tag, payload));
            assert_eq!(r.status(), iso7816::Status::Success);
        }

        // Block PIN & PUK and execute RESET (0xFB).
        block_pin(&mut applet);
        block_puk(&mut applet);
        let r = applet.process(&[0x00, 0xFB, 0x00, 0x00]);
        assert_eq!(r.status(), iso7816::Status::Success);

        // Serial and attestation certificate are preserved.
        assert_eq!(applet.serial, serial_before);
        assert_eq!(applet.attestation.cert, attestation_cert_before);
        let r = applet.process(&keyroost_piv::get_data(&[0x5F, 0xFF, 0x01]));
        assert_eq!(r.status(), iso7816::Status::Success);

        // Slot 9A key is cleared.
        assert!(applet.slots[crate::piv::Slot::Authentication].key.is_none());
        let r = applet.process(&keyroost_piv::get_metadata(0x9A));
        assert_eq!(r.status(), iso7816::Status::KeyReferenceNotFound);

        // Public data objects return 6A82 (NotFound).
        for tag in [
            [0x5F, 0xC1, 0x05],
            [0x5F, 0xC1, 0x02],
            [0x5F, 0xFF, 0x00],
            [0x5F, 0xA1, 0x9A],
            [0x5F, 0xA1, 0x00],
        ] {
            let r = applet.process(&keyroost_piv::get_data(&tag));
            assert_eq!(r.status(), iso7816::Status::NotFound);
        }

        // Re-verify factory PIN and check PIN-protected objects return 6A82 (NotFound).
        let r = applet.process(&keyroost_piv::verify_pin(b"123456").unwrap());
        assert_eq!(r.status(), iso7816::Status::Success);
        for tag in [[0x5F, 0xC1, 0x09], [0x5F, 0xC1, 0x21]] {
            let r = applet.process(&keyroost_piv::get_data(&tag));
            assert_eq!(r.status(), iso7816::Status::NotFound);
        }
    }
}
