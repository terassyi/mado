// spec: docs/development/roadmap.md §4 (M0.3)
// spec: docs/development/testing.md §1, §3.1

use std::{
    fmt, os::unix::process::ExitStatusExt, path::PathBuf, process::ExitStatus, time::Duration,
};

use thiserror::Error;

use crate::assets::KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE;

/// Specialized result type returned by the envtest harness.
pub type Result<T> = std::result::Result<T, EnvtestError>;

/// Identifies a control-plane binary managed by the envtest harness.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvtestBinaryKind {
    /// The `etcd` key-value store binary.
    Etcd,
    /// The `kube-apiserver` binary.
    KubeApiserver,
}

impl fmt::Display for EnvtestBinaryKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Etcd => formatter.write_str("etcd"),
            Self::KubeApiserver => formatter.write_str("kube-apiserver"),
        }
    }
}

/// Platform-independent summary of how an envtest child process terminated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcessExitStatus {
    /// Process exited normally with the given exit code.
    ExitedWithCode(i32),
    /// Process was terminated by a Unix signal, if reported by the OS.
    TerminatedBySignal(Option<i32>),
}

impl From<ExitStatus> for ProcessExitStatus {
    fn from(status: ExitStatus) -> Self {
        match status.code() {
            Some(code) => Self::ExitedWithCode(code),
            None => Self::TerminatedBySignal(status.signal()),
        }
    }
}

impl fmt::Display for ProcessExitStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExitedWithCode(code) => write!(formatter, "exited with code {code}"),
            Self::TerminatedBySignal(Some(signal)) => {
                write!(formatter, "terminated by signal {signal}")
            }
            Self::TerminatedBySignal(None) => formatter.write_str("terminated by unknown signal"),
        }
    }
}

/// Errors produced when discovering, starting, probing, or stopping envtest.
#[derive(Debug, Error)]
pub enum EnvtestError {
    /// The `KUBEBUILDER_ASSETS` environment variable is not set.
    #[error("environment variable `{KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE}` is not set")]
    MissingAssetsEnvironmentVariable,

    /// The `KUBEBUILDER_ASSETS` environment variable is set to an empty value.
    #[error("environment variable `{KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE}` must not be empty")]
    EmptyAssetsEnvironmentVariable,

    /// A required envtest binary does not exist as a regular file at the expected path.
    #[error(
        "required envtest binary `{binary}` not found as a regular file at `{}`",
        path.display()
    )]
    MissingBinary {
        /// Binary that was missing or not a regular file.
        binary: EnvtestBinaryKind,
        /// Expected filesystem path for the binary.
        path: PathBuf,
    },

    /// Creating the isolated temporary runtime directory failed.
    #[error("failed to create temporary envtest directory: {source}")]
    TemporaryDirectoryCreationFailed {
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// Removing the temporary runtime directory during shutdown failed.
    #[error(
        "failed to remove temporary envtest directory `{}`: {source}",
        path.display()
    )]
    TemporaryDirectoryCleanupFailed {
        /// Path of the temporary directory that could not be removed.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// Allocating loopback TCP ports for `etcd` and `kube-apiserver` failed.
    #[error("failed to allocate loopback TCP port: {source}")]
    PortAllocationFailed {
        /// Underlying socket bind or address lookup error.
        #[source]
        source: std::io::Error,
    },

    /// Generating the ephemeral service account signing key or bearer token failed.
    #[error("failed to generate service account signing key or bearer token: {reason}")]
    ServiceAccountKeyGenerationFailed {
        /// Static description of the generation failure.
        reason: &'static str,
    },

    /// Writing an ephemeral runtime or authentication file failed.
    #[error(
        "failed to write envtest runtime or authentication file `{}`: {source}",
        path.display()
    )]
    AuthFileWriteFailed {
        /// Path that could not be created or written.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// Spawning a control-plane child process failed.
    #[error("failed to spawn envtest binary `{binary}`: {source}")]
    ProcessSpawnFailed {
        /// Binary that failed to spawn.
        binary: EnvtestBinaryKind,
        /// Underlying process spawn error.
        #[source]
        source: std::io::Error,
    },

    /// Querying a child process exit status failed.
    #[error("failed to inspect exit status of envtest binary `{binary}`: {source}")]
    ProcessStatusCheckFailed {
        /// Binary whose status could not be checked.
        binary: EnvtestBinaryKind,
        /// Underlying process status error.
        #[source]
        source: std::io::Error,
    },

    /// A control-plane child process exited before readiness succeeded.
    #[error("envtest binary `{binary}` exited early ({status}): {log_excerpt}")]
    ProcessExitedEarly {
        /// Binary that terminated prematurely.
        binary: EnvtestBinaryKind,
        /// Exit code or terminating signal.
        status: ProcessExitStatus,
        /// Bounded tail of the process log file.
        log_excerpt: String,
    },

    /// A control-plane component did not become ready before the timeout elapsed.
    #[error(
        "timed out waiting {timeout:?} for envtest binary `{binary}` at `{endpoint}` to become ready: {last_error}"
    )]
    ReadinessTimedOut {
        /// Binary that failed to become ready in time.
        binary: EnvtestBinaryKind,
        /// Endpoint URI that was being polled.
        endpoint: http::Uri,
        /// Total timeout window applied to readiness polling.
        timeout: Duration,
        /// Last observed probe or certificate parsing error.
        last_error: String,
    },

    /// Reading the generated API server TLS certificate file failed.
    #[error("failed to read API server certificate `{}`: {source}", path.display())]
    CertificateReadFailed {
        /// Path of the certificate file that could not be read.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// Parsing the API server PEM certificate bundle failed.
    #[error("failed to parse API server certificate `{}`: {reason}", path.display())]
    CertificateParseFailed {
        /// Path associated with the malformed certificate data.
        path: PathBuf,
        /// Description of the PEM or base64 decoding failure.
        reason: String,
    },

    /// Constructing the `kube::Client` or its HTTP configuration failed.
    #[error("failed to configure Kubernetes client: {source}")]
    ClientConfigurationFailed {
        /// Underlying `kube` client error.
        #[source]
        source: kube::Error,
    },

    /// Terminating or waiting for a control-plane child process failed.
    #[error("failed to shut down envtest binary `{binary}`: {source}")]
    ShutdownFailed {
        /// Binary whose shutdown failed.
        binary: EnvtestBinaryKind,
        /// Underlying process termination or wait error.
        #[source]
        source: std::io::Error,
    },
}
