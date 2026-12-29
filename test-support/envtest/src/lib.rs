//! Standalone envtest v1.37 harness for Kubernetes L2B integration tests.
//!
//! spec: docs/development/roadmap.md §4 (M0.3)
//! spec: docs/development/testing.md §1, §3.1

#![forbid(unsafe_code)]
#![expect(
    clippy::result_large_err,
    reason = "preserving the approved Gate A EnvtestError contract without boxing; envtest is a cold-path L2B test harness"
)]

mod assets;
mod control_plane;
mod error;
mod pem;
mod specification;

pub use assets::{EnvtestAssets, KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE};
pub use control_plane::EnvtestControlPlane;
pub use error::{EnvtestBinaryKind, EnvtestError, ProcessExitStatus, Result};

#[cfg(test)]
pub(crate) use pem::{decode_first_certificate_der, encode_pem_block};
#[cfg(test)]
pub(crate) use specification::{BearerToken, EnvtestSpecification, LoopbackPorts};

#[cfg(test)]
mod assets_tests;
#[cfg(test)]
mod specification_tests;
