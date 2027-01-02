// spec: docs/development/roadmap.md §4 (M0.3)
// spec: docs/development/testing.md §1, §3.1

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use crate::error::{EnvtestBinaryKind, EnvtestError, Result};

/// Standard environment variable specifying the directory containing envtest binaries.
pub const KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE: &str = "KUBEBUILDER_ASSETS";

/// Validated paths to the `etcd` and `kube-apiserver` binaries used by envtest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvtestAssets {
    etcd_binary_path: PathBuf,
    kube_apiserver_binary_path: PathBuf,
}

impl EnvtestAssets {
    /// Resolves and validates `etcd` and `kube-apiserver` inside `directory`.
    ///
    /// # Errors
    ///
    /// Returns [`EnvtestError::MissingBinary`] if either `etcd` or `kube-apiserver`
    /// is absent or is not a regular file (for example, a directory).
    pub fn from_directory(directory: &Path) -> Result<Self> {
        // Normalize an empty path to `.` so `Command::new` executes `./<binary>`
        // instead of searching `PATH` for a bare filename.
        let base_directory = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };

        let etcd_binary_path = base_directory.join("etcd");
        if !etcd_binary_path.is_file() {
            return Err(EnvtestError::MissingBinary {
                binary: EnvtestBinaryKind::Etcd,
                path: etcd_binary_path,
            });
        }

        let kube_apiserver_binary_path = base_directory.join("kube-apiserver");
        if !kube_apiserver_binary_path.is_file() {
            return Err(EnvtestError::MissingBinary {
                binary: EnvtestBinaryKind::KubeApiserver,
                path: kube_apiserver_binary_path,
            });
        }

        Ok(Self {
            etcd_binary_path,
            kube_apiserver_binary_path,
        })
    }

    /// Resolves envtest binaries from the `KUBEBUILDER_ASSETS` environment variable.
    ///
    /// # Errors
    ///
    /// Returns [`EnvtestError::MissingAssetsEnvironmentVariable`] if the variable is
    /// unset, [`EnvtestError::EmptyAssetsEnvironmentVariable`] if it is empty, or
    /// [`EnvtestError::MissingBinary`] if either required binary is missing.
    pub fn from_environment() -> Result<Self> {
        let environment_value = std::env::var_os(KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE);
        Self::from_environment_value(environment_value.as_deref())
    }

    pub(crate) fn from_environment_value(value: Option<&OsStr>) -> Result<Self> {
        match value {
            None => Err(EnvtestError::MissingAssetsEnvironmentVariable),
            Some(raw_directory) if raw_directory.is_empty() => {
                Err(EnvtestError::EmptyAssetsEnvironmentVariable)
            }
            Some(raw_directory) => Self::from_directory(Path::new(raw_directory)),
        }
    }

    /// Returns the validated path to the `etcd` binary.
    #[must_use]
    pub fn etcd_binary_path(&self) -> &Path {
        &self.etcd_binary_path
    }

    /// Returns the validated path to the `kube-apiserver` binary.
    #[must_use]
    pub fn kube_apiserver_binary_path(&self) -> &Path {
        &self.kube_apiserver_binary_path
    }
}
