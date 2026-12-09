//! Internal error types for `sftcrd-fido`.

use core::fmt;

use crate::config::ConfigError;

/// Internal errors produced within `sftcrd-fido`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    /// Provided attestation key is not a NIST P-256 key.
    UnsupportedKeyAlgorithm,
    /// Certificate builder or encoding failure.
    CertificateGeneration(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedKeyAlgorithm => {
                f.write_str("FIDO2 attestation requires a NIST P-256 key")
            }
            Self::CertificateGeneration(msg) => {
                write!(f, "failed to build attestation certificate: {msg}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<x509_cert::der::Error> for Error {
    fn from(err: x509_cert::der::Error) -> Self {
        Self::CertificateGeneration(err.to_string())
    }
}

impl From<x509_cert::spki::Error> for Error {
    fn from(err: x509_cert::spki::Error) -> Self {
        Self::CertificateGeneration(err.to_string())
    }
}

impl From<x509_cert::builder::Error> for Error {
    fn from(err: x509_cert::builder::Error) -> Self {
        Self::CertificateGeneration(err.to_string())
    }
}

impl From<Error> for ConfigError {
    fn from(err: Error) -> Self {
        match err {
            Error::UnsupportedKeyAlgorithm => Self::KeyError(err.to_string()),
            Error::CertificateGeneration(_) => Self::CertError(err.to_string()),
        }
    }
}
