//! CTAP2 status and error codes (CTAP 2.1 Section 8.2).

/// Status code returned as the first byte of every CTAP2 response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CtapStatus {
    /// Indicates successful response (`0x00`).
    Ok = 0x00,
    /// The command is not a valid CTAP command (`0x01`).
    InvalidCommand = 0x01,
    /// The command included an invalid parameter (`0x02`).
    InvalidParameter = 0x02,
    /// Invalid message or item length (`0x03`).
    InvalidLength = 0x03,
    /// Invalid message sequencing (`0x04`).
    InvalidSeq = 0x04,
    /// Message timed out (`0x05`).
    Timeout = 0x05,
    /// Channel busy (`0x06`).
    ChannelBusy = 0x06,
    /// Command requires channel lock (`0x0A`).
    LockRequired = 0x0A,
    /// Command not allowed on this channel (`0x0B`).
    InvalidChannel = 0x0B,
    /// Invalid/unexpected CBOR type (`0x11`).
    CborUnexpectedType = 0x11,
    /// Error when parsing CBOR (`0x12`).
    InvalidCbor = 0x12,
    /// Missing non-optional parameter (`0x14`).
    MissingParameter = 0x14,
    /// Limit for number of items exceeded (`0x15`).
    LimitExceeded = 0x15,
    /// Fingerprint database is full (`0x17`).
    FpDatabaseFull = 0x17,
    /// Large blob storage is full (`0x18`).
    LargeBlobStorageFull = 0x18,
    /// Valid credential found in the exclude list (`0x19`).
    CredentialExcluded = 0x19,
    /// Processing (lengthy operation in progress) (`0x21`).
    Processing = 0x21,
    /// Credential not valid for the authenticator (`0x22`).
    InvalidCredential = 0x22,
    /// Authentication is waiting for user interaction (`0x23`).
    UserActionPending = 0x23,
    /// Processing, lengthy operation is in progress (`0x24`).
    OperationPending = 0x24,
    /// No request is pending (`0x25`).
    NoOperations = 0x25,
    /// Authenticator does not support requested algorithm (`0x26`).
    UnsupportedAlgorithm = 0x26,
    /// Not authorized for requested operation (`0x27`).
    OperationDenied = 0x27,
    /// Internal key storage is full (`0x28`).
    KeyStoreFull = 0x28,
    /// Unsupported option (`0x2B`).
    UnsupportedOption = 0x2B,
    /// Not a valid option for current operation (`0x2C`).
    InvalidOption = 0x2C,
    /// Pending keep alive was cancelled (`0x2D`).
    KeepaliveCancel = 0x2D,
    /// No valid credentials provided (`0x2E`).
    NoCredentials = 0x2E,
    /// Timeout waiting for user interaction (`0x2F`).
    UserActionTimeout = 0x2F,
    /// Continuation command not allowed (`0x30`).
    NotAllowed = 0x30,
    /// PIN invalid (`0x31`).
    PinInvalid = 0x31,
    /// PIN blocked (`0x32`).
    PinBlocked = 0x32,
    /// PIN authentication, `pinUvAuthParam`, verification failed (`0x33`).
    PinAuthInvalid = 0x33,
    /// PIN authentication blocked; power cycle required (`0x34`).
    PinAuthBlocked = 0x34,
    /// No PIN has been set (`0x35`).
    PinNotSet = 0x35,
    /// PIN is required for the selected operation (`0x36`).
    PinRequired = 0x36,
    /// PIN policy violation (`0x37`).
    PinPolicyViolation = 0x37,
    /// `pinUvAuthToken` expired (`0x38`).
    PinTokenExpired = 0x38,
    /// Request length exceeds `maxMsgSize` (`0x39`).
    RequestTooLarge = 0x39,
    /// Action timeout (`0x3A`).
    ActionTimeout = 0x3A,
    /// User presence is required for the requested operation (`0x3B`).
    UpRequired = 0x3B,
    /// Built-in user verification is blocked (`0x3C`).
    UvBlocked = 0x3C,
    /// Integrity failure (`0x3D`).
    IntegrityFailure = 0x3D,
    /// Invalid subcommand (`0x3E`).
    InvalidSubcommand = 0x3E,
    /// User verification failed (`0x3F`).
    UvInvalid = 0x3F,
    /// Token does not have permission for this operation (`0x40`).
    UnauthorizedPermission = 0x40,
    /// Unspecified error (`0x7F`).
    Other = 0x7F,
}

impl CtapStatus {
    /// Return the wire byte for this status code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a CTAP2 wire status byte into a [`CtapStatus`].
    #[must_use]
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::InvalidCommand),
            0x02 => Some(Self::InvalidParameter),
            0x03 => Some(Self::InvalidLength),
            0x04 => Some(Self::InvalidSeq),
            0x05 => Some(Self::Timeout),
            0x06 => Some(Self::ChannelBusy),
            0x0A => Some(Self::LockRequired),
            0x0B => Some(Self::InvalidChannel),
            0x11 => Some(Self::CborUnexpectedType),
            0x12 => Some(Self::InvalidCbor),
            0x14 => Some(Self::MissingParameter),
            0x15 => Some(Self::LimitExceeded),
            0x17 => Some(Self::FpDatabaseFull),
            0x18 => Some(Self::LargeBlobStorageFull),
            0x19 => Some(Self::CredentialExcluded),
            0x21 => Some(Self::Processing),
            0x22 => Some(Self::InvalidCredential),
            0x23 => Some(Self::UserActionPending),
            0x24 => Some(Self::OperationPending),
            0x25 => Some(Self::NoOperations),
            0x26 => Some(Self::UnsupportedAlgorithm),
            0x27 => Some(Self::OperationDenied),
            0x28 => Some(Self::KeyStoreFull),
            0x2B => Some(Self::UnsupportedOption),
            0x2C => Some(Self::InvalidOption),
            0x2D => Some(Self::KeepaliveCancel),
            0x2E => Some(Self::NoCredentials),
            0x2F => Some(Self::UserActionTimeout),
            0x30 => Some(Self::NotAllowed),
            0x31 => Some(Self::PinInvalid),
            0x32 => Some(Self::PinBlocked),
            0x33 => Some(Self::PinAuthInvalid),
            0x34 => Some(Self::PinAuthBlocked),
            0x35 => Some(Self::PinNotSet),
            0x36 => Some(Self::PinRequired),
            0x37 => Some(Self::PinPolicyViolation),
            0x38 => Some(Self::PinTokenExpired),
            0x39 => Some(Self::RequestTooLarge),
            0x3A => Some(Self::ActionTimeout),
            0x3B => Some(Self::UpRequired),
            0x3C => Some(Self::UvBlocked),
            0x3D => Some(Self::IntegrityFailure),
            0x3E => Some(Self::InvalidSubcommand),
            0x3F => Some(Self::UvInvalid),
            0x40 => Some(Self::UnauthorizedPermission),
            0x7F => Some(Self::Other),
            _ => None,
        }
    }
}

impl From<CtapStatus> for u8 {
    fn from(status: CtapStatus) -> Self {
        status.as_u8()
    }
}

/// Internal result alias for CTAP2 operations.
pub(crate) type CtapResult<T> = Result<T, CtapStatus>;
