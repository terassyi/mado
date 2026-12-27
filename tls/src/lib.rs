//! Mutual TLS verifiers, per-cluster isolated trust root pinning, cryptographic
//! provider policy enforcement, and Kubernetes PKI / SPIFFE identity provider
//! boundaries (`spec: security-auth.md §1`, `spec: architecture.md §1`,
//! `spec: crds.md §1`).

#![forbid(unsafe_code)]

pub mod cryptographic_provider;

pub use cryptographic_provider::{
    CryptographicProviderError, CryptographicProviderProfile, FipsPolicy,
    VerifiedCryptographicProvider, build_cryptographic_provider,
    compiled_cryptographic_provider_profile,
};

/// Top-level error returned by `mado-tls` operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Constructing or validating the TLS cryptographic provider failed.
    #[error(transparent)]
    CryptographicProvider(#[from] CryptographicProviderError),
}

/// Convenience result alias for `mado-tls` operations.
pub type Result<T> = std::result::Result<T, Error>;
