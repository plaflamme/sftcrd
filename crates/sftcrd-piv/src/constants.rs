//! Applet-wide constants: the ISO 7816-4 status words the handlers answer,
//! the SP 800-73-4 dynamic-authentication tags, and the factory default
//! values.
//!
/// The default serial a factory-fresh applet presents: a placeholder until
/// the virtual card has a real source of serial identity.
pub const DEFAULT_SERIAL: u32 = 87_654_321;

/// The applet version GET VERSION presents: `major.minor.patch`, tracking
/// the Yubico PIV firmware line the behaviour is being reimplemented from.
pub const VERSION: [u8; 3] = [0x05, 0x07, 0x04];
