use sftcrd_tlv::{BerTag, tlv_struct};

/// The 5-byte RID/PIX prefix of [`AID_FULL`] — the shortest SELECT AID this
/// applet accepts, and the whole of `keyroost-piv`'s `AID`.
pub const AID_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x08];

/// The AID this applet is registered under: the NIST PIV card application
/// AID, the 5-byte RID `A0 00 00 03 08` plus the PIX `00 00 10 00 01 00`.
/// The same constant `keyroost-piv`'s `select_full()` sends.
pub const AID_FULL: [u8; 11] = [
    0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
];

pub const AID: iso7816::Aid = iso7816::Aid::new_truncatable(&AID_FULL, AID_RID.len());

tlv_struct! {
    /// Cryptographic Algorithm Identifier Template
    pub(crate) struct SupportedAlgorithm {
        #[tag(0x80)]
        /// Cryptographic algorithm identifier
        /// For values see [SP800-78, Table 6-2]
        algorithm_id: u8,
        #[tag(0x06)]
        /// Object identifier
        /// Its value is set to 0x00
        oid: u8,
    }
}
tlv_struct! {
    /// Coexistent Tag Allocation Authority Template
    pub(crate) struct AidRid<'a> {
        #[tag(0x4F)]
        /// Application identifier
        aid_rid: &'a [u8],
    }
}

tlv_struct! {
    #[tag_type(BerTag)]
    pub(crate) struct ApplicationProperty<'a> {
        #[tag(0x4F)]
        /// Application identifier of application
        /// The PIX of the AID includes the encoding of the version of the PIV Card Application.
        aid_pix: &'a [u8],
        #[tag(0x79)]
        /// Coexistent tag allocation authority
        aid_rid: AidRid<'a>,
        #[tag(0x50)]
        /// Application label
        /// Text describing the application; e.g., for use on a man-machine interface.
        label: Option<String>,
        #[tag(0x5F50)]
        /// URL
        /// Reference to the specification describing the application.
        url: Option<String>,
        #[tag(0xAC)]
        /// Cryptographic algorithms supported
        // TODO: Vec<>
        supported_algorithms: Option<SupportedAlgorithm>,
    }
}

tlv_struct! {
    /// See <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf#page=84>
   pub(crate)  struct ApplicationPropertyTemplate<'a> {
        #[tag(0x61)]
        application_id: ApplicationProperty<'a>
    }
}

impl<'a> ApplicationPropertyTemplate<'a> {
    pub(crate) fn from_aid(aid: &'a iso7816::Aid) -> Self {
        let (aid_rid, aid_pix) = aid
            .rid_pix()
            .expect("AID is statically known to have RID/PIX");

        ApplicationPropertyTemplate {
            application_id: ApplicationProperty {
                aid_pix,
                aid_rid: AidRid { aid_rid },
                label: None,
                url: None,
                supported_algorithms: None, // TODO
            },
        }
    }
}
