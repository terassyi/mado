//! Kani formal verification command specification, validated Cargo package
//! name, process failure status, and hermetic runner boundary
//! (`spec: docs/development/testing.md §3.5`,
//! `docs/development/roadmap.md §2, §4`).

use std::ffi::OsString;
use std::fmt;
use std::num::NonZeroI32;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::str::FromStr;

use crate::{Result, XtaskError};

const CARGO_PROGRAM: &str = "cargo";
const DEFAULT_KANI_PACKAGE_NAME: &str = "mado-ebpf-common";

/// Reason a candidate Cargo package name was rejected by [`CargoPackageName`]
/// (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoPackageNameErrorKind {
    /// The input string was empty.
    Empty,
    /// The input string contained whitespace.
    ContainsWhitespace,
    /// The input string started with `-`, which could be parsed as a CLI flag.
    StartsWithDash,
}

impl fmt::Display for CargoPackageNameErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("package name must not be empty"),
            Self::ContainsWhitespace => {
                formatter.write_str("package name must not contain whitespace")
            }
            Self::StartsWithDash => formatter.write_str("package name must not start with `-`"),
        }
    }
}

/// Validated Cargo package name safe to pass as a `-p <package>` argument to
/// `cargo kani` (`spec: docs/development/testing.md §3.5`).
///
/// Validation is intentionally scoped to rejecting empty strings, whitespace,
/// and leading `-` tokens so CLI flags cannot be smuggled through `-p`; it does
/// not enforce the full Cargo identifier grammar.
///
/// # Examples
///
/// ```
/// use xtask::{CargoPackageName, CargoPackageNameErrorKind, XtaskError};
///
/// let package_name = CargoPackageName::try_from("mado-ebpf-common")?;
/// assert_eq!(package_name.as_ref(), "mado-ebpf-common");
///
/// let error = CargoPackageName::try_from("--locked").expect_err("leading dash must fail");
/// assert!(matches!(
///     error,
///     XtaskError::InvalidCargoPackageName {
///         reason: CargoPackageNameErrorKind::StartsWithDash
///     }
/// ));
/// # Ok::<(), XtaskError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoPackageName(String);

impl TryFrom<&str> for CargoPackageName {
    type Error = XtaskError;

    /// Validates `value` as a non-empty, whitespace-free, non-flag Cargo
    /// package name.
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidCargoPackageName`] if `value` is empty,
    /// contains whitespace, or starts with `-`.
    fn try_from(value: &str) -> Result<Self> {
        if value.is_empty() {
            return Err(XtaskError::InvalidCargoPackageName {
                reason: CargoPackageNameErrorKind::Empty,
            });
        }
        if value.chars().any(char::is_whitespace) {
            return Err(XtaskError::InvalidCargoPackageName {
                reason: CargoPackageNameErrorKind::ContainsWhitespace,
            });
        }
        if value.starts_with('-') {
            return Err(XtaskError::InvalidCargoPackageName {
                reason: CargoPackageNameErrorKind::StartsWithDash,
            });
        }

        Ok(Self(value.to_owned()))
    }
}

impl FromStr for CargoPackageName {
    type Err = XtaskError;

    /// Parses `value` using [`TryFrom<&str>`](Self::try_from).
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidCargoPackageName`] if `value` is empty,
    /// contains whitespace, or starts with `-`.
    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value)
    }
}

impl fmt::Display for CargoPackageName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for CargoPackageName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Non-success termination status of a child verification process
/// (`spec: docs/development/testing.md §3.5`).
///
/// Zero exit codes are unrepresentable in this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessFailureStatus {
    /// The process exited normally with a non-zero status code.
    ExitedWithCode(NonZeroI32),
    /// The process was terminated by a signal (with the signal number when
    /// available on the host platform).
    TerminatedBySignal(Option<i32>),
}

impl TryFrom<ExitStatus> for ProcessFailureStatus {
    type Error = ExitStatus;

    /// Converts a non-success [`ExitStatus`] into a [`ProcessFailureStatus`].
    ///
    /// # Errors
    ///
    /// Returns `Err(exit_status)` if `exit_status.success()` is `true`.
    fn try_from(exit_status: ExitStatus) -> std::result::Result<Self, Self::Error> {
        if exit_status.success() {
            return Err(exit_status);
        }

        let failure_status = match exit_status.code() {
            Some(exit_code) => NonZeroI32::new(exit_code).map_or_else(
                || Self::TerminatedBySignal(signal_number(exit_status)),
                Self::ExitedWithCode,
            ),
            None => Self::TerminatedBySignal(signal_number(exit_status)),
        };

        Ok(failure_status)
    }
}

impl fmt::Display for ProcessFailureStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExitedWithCode(exit_code) => write!(formatter, "exited with code {exit_code}"),
            Self::TerminatedBySignal(Some(signal)) => {
                write!(formatter, "terminated by signal {signal}")
            }
            Self::TerminatedBySignal(None) => formatter.write_str("terminated by signal"),
        }
    }
}

#[cfg(unix)]
fn signal_number(exit_status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;

    exit_status.signal()
}

#[cfg(not(unix))]
fn signal_number(_exit_status: ExitStatus) -> Option<i32> {
    None
}

/// Pure, hermetic specification describing a single `cargo kani` verification
/// invocation (`spec: docs/development/testing.md §3.5`,
/// `docs/development/roadmap.md §2, §4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KaniVerificationSpecification {
    /// Working directory used when spawning `cargo kani`.
    pub working_directory: PathBuf,
    /// Validated Cargo package name passed to `-p`.
    pub package_name: CargoPackageName,
}

impl KaniVerificationSpecification {
    /// Constructs a [`KaniVerificationSpecification`] targeting `package_name`
    /// inside `workspace_root`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::ffi::OsString;
    /// use std::path::Path;
    /// use xtask::{CargoPackageName, KaniVerificationSpecification};
    ///
    /// let package_name = CargoPackageName::try_from("mado-ebpf-common")?;
    /// let specification = KaniVerificationSpecification::new(Path::new("/workspace/mado"), package_name);
    /// assert_eq!(
    ///     specification.cargo_kani_arguments(),
    ///     vec![
    ///         OsString::from("kani"),
    ///         OsString::from("-p"),
    ///         OsString::from("mado-ebpf-common"),
    ///     ]
    /// );
    /// # Ok::<(), xtask::XtaskError>(())
    /// ```
    #[must_use]
    pub fn new(workspace_root: &Path, package_name: CargoPackageName) -> Self {
        Self {
            working_directory: workspace_root.to_path_buf(),
            package_name,
        }
    }

    /// Returns the exact argument vector passed to `cargo`:
    /// `["kani", "-p", <package_name>]`.
    ///
    /// `--locked` is intentionally omitted because `cargo-kani` 0.69.0's
    /// `CargoCommonArgs` parser rejects `--locked` (exit code 2); `just
    /// verify-kani` enforces `--locked` when compiling `xtask`, and `Cargo.lock`
    /// is verified by the workspace CI checks.
    #[must_use]
    pub fn cargo_kani_arguments(&self) -> Vec<OsString> {
        vec![
            OsString::from("kani"),
            OsString::from("-p"),
            OsString::from(self.package_name.as_ref()),
        ]
    }
}

/// Process boundary for executing a [`KaniVerificationSpecification`]
/// (`spec: docs/development/testing.md §3.5`).
pub trait KaniRunner {
    /// Executes the Kani verification described by `specification`.
    ///
    /// # Errors
    ///
    /// - [`XtaskError::CommandSpawnFailed`] if spawning `cargo` fails.
    /// - [`XtaskError::KaniVerificationFailed`] if `cargo kani` exits with a
    ///   non-zero status or is terminated by a signal.
    fn run_kani(&self, specification: &KaniVerificationSpecification) -> Result<()>;
}

/// Production [`KaniRunner`] invoking `cargo kani -p <package>` with
/// host toolchain and `RUSTFLAGS` environment overrides removed so Kani's
/// bundled toolchain is not disrupted by parent `cargo` invocations.
#[derive(Debug, Default, Clone, Copy)]
struct ProcessKaniRunner;

fn build_kani_command(specification: &KaniVerificationSpecification) -> Command {
    let mut command = Command::new(CARGO_PROGRAM);
    command.current_dir(&specification.working_directory);
    for variable in crate::STRIPPED_BUILD_ENVIRONMENT_VARIABLES {
        command.env_remove(variable);
    }
    command.args(specification.cargo_kani_arguments());
    command
}

impl KaniRunner for ProcessKaniRunner {
    fn run_kani(&self, specification: &KaniVerificationSpecification) -> Result<()> {
        let mut command = build_kani_command(specification);

        let exit_status = command
            .status()
            .map_err(|source| XtaskError::CommandSpawnFailed {
                program: String::from(CARGO_PROGRAM),
                source,
            })?;

        match ProcessFailureStatus::try_from(exit_status) {
            Ok(failure_status) => Err(XtaskError::KaniVerificationFailed {
                package_name: specification.package_name.clone(),
                failure_status,
            }),
            Err(_success_status) => Ok(()),
        }
    }
}

/// Executes Kani formal verification for `mado-ebpf-common` through a
/// caller-supplied [`KaniRunner`] (`spec: docs/development/testing.md §3.5`,
/// `docs/development/roadmap.md §2, §4`).
///
/// # Errors
///
/// - [`XtaskError::InvalidCargoPackageName`] if the default package name fails
///   validation.
/// - Propagates any [`XtaskError`] returned by [`KaniRunner::run_kani`].
pub fn verify_kani_with_runner<Runner: KaniRunner>(
    workspace_root: &Path,
    runner: &Runner,
) -> Result<()> {
    let package_name = CargoPackageName::try_from(DEFAULT_KANI_PACKAGE_NAME)?;
    let specification = KaniVerificationSpecification::new(workspace_root, package_name);
    runner.run_kani(&specification)
}

/// Runs Kani formal verification proofs for `mado-ebpf-common` using
/// `cargo kani -p mado-ebpf-common`
/// (`spec: docs/development/testing.md §3.5`,
/// `docs/development/roadmap.md §2, §4`).
///
/// The child process strips `RUSTUP_TOOLCHAIN`, `CARGO`, `RUSTC`, `RUSTFLAGS`,
/// `CARGO_ENCODED_RUSTFLAGS`, and `CARGO_BUILD_RUSTFLAGS` so host toolchain
/// overrides and host linker flags do not leak into Kani's bundled toolchain.
///
/// # Errors
///
/// - [`XtaskError::InvalidCargoPackageName`] if the default package name fails
///   validation.
/// - [`XtaskError::CommandSpawnFailed`] if spawning `cargo` fails.
/// - [`XtaskError::KaniVerificationFailed`] if `cargo kani` exits with a
///   non-zero status or is terminated by a signal.
pub fn verify_kani(workspace_root: &Path) -> Result<()> {
    verify_kani_with_runner(workspace_root, &ProcessKaniRunner)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn build_kani_command_sets_program_args_working_dir_and_strips_host_env() {
        let workspace_root = Path::new("/workspace/mado");
        let package_name =
            CargoPackageName::try_from("mado-ebpf-common").expect("default package must be valid");
        let specification = KaniVerificationSpecification::new(workspace_root, package_name);

        let command = build_kani_command(&specification);

        assert_eq!(command.get_program(), OsStr::new("cargo"));
        assert_eq!(command.get_current_dir(), Some(workspace_root));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            vec![
                OsStr::new("kani"),
                OsStr::new("-p"),
                OsStr::new("mado-ebpf-common"),
            ]
        );

        let environments: Vec<_> = command.get_envs().collect();
        for variable in crate::STRIPPED_BUILD_ENVIRONMENT_VARIABLES {
            assert!(
                environments.contains(&(OsStr::new(variable), None)),
                "expected `{variable}` to be removed from child environment"
            );
        }
    }
}
