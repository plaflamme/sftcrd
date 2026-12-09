//! Mutually exclusive multi-step continuation state for CTAP2 commands.

use crate::cred_mgmt::CredMgmtEnumeration;
use crate::get_assertion::PendingAssertions;

/// Active multi-step CTAP2 command continuation state on [`crate::FidoApplet`].
///
/// Only one continuation can be active at a time:
/// - [`Self::Assertions`] holds remaining responses for `authenticatorGetNextAssertion`.
/// - [`Self::CredMgmt`] holds an active `authenticatorCredentialManagement` enumeration cursor.
/// - Any unrelated command (or power cycle / reset) transitions back to [`Self::Idle`].
#[derive(Default)]
pub(crate) enum PendingOperation {
    /// No multi-step command continuation is active.
    #[default]
    Idle,
    /// Pending responses from `authenticatorGetAssertion` awaiting `authenticatorGetNextAssertion`.
    Assertions(PendingAssertions),
    /// Active enumeration cursor for `authenticatorCredentialManagement`.
    CredMgmt(CredMgmtEnumeration),
}

impl PendingOperation {
    /// Clear any active continuation and return to [`Self::Idle`].
    pub(crate) fn clear(&mut self) {
        *self = Self::Idle;
    }
}
