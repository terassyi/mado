//! Workspace automation library (`cargo xtask`) for AOT eBPF builds and
//! verification tooling (`spec: architecture.md §1`,
//! `docs/design/datapath-and-ebpf.md §0`, `docs/development/roadmap.md §2`).
//!
//! Pure CLI argument parsing ([`parse_command`]), deterministic artifact path
//! resolution ([`ebpf_artifact_path`]), eBPF build command construction
//! ([`EbpfBuildSpecification`]), Kani verification command construction
//! ([`KaniVerificationSpecification`]), and TLA+ model checking specification
//! ([`TlaModelCheckSpecification`]) are separated from process and filesystem
//! execution ([`EbpfBuildRunner`] / [`build_ebpf`], [`KaniRunner`] /
//! [`verify_kani`], [`TlaRunner`] / [`verify_tla`]) so they can be verified
//! hermetically in L1 tests.

#![forbid(unsafe_code)]

mod kani;
mod tla;

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use kani::{
    CargoPackageName, CargoPackageNameErrorKind, KaniRunner, KaniVerificationSpecification,
    ProcessFailureStatus, verify_kani, verify_kani_with_runner,
};
pub use tla::{
    ExpectedTlaViolation, TlaInvariantName, TlaModelCheckSpecification, TlaProcessExitStatus,
    TlaProcessOutput, TlaRunner, TlaSpecificationErrorKind, TlaWorkspaceRootErrorKind, verify_tla,
    verify_tla_with_runner,
};

const EBPF_CRATE_DIRECTORY: &str = "ebpf";
const EBPF_MANIFEST_FILE_NAME: &str = "Cargo.toml";
const EBPF_TOOLCHAIN_FILE_NAME: &str = "rust-toolchain.toml";
const EBPF_TARGET_DIRECTORY: &str = "target";
const EBPF_TARGET_TRIPLE: &str = "bpfel-unknown-none";
const EBPF_DEBUG_PROFILE_DIRECTORY: &str = "debug";
const EBPF_RELEASE_PROFILE_DIRECTORY: &str = "release";
const EBPF_BINARY_NAME: &str = "mado-ebpf";
const BUILD_EBPF_SUBCOMMAND: &str = "build-ebpf";
const VERIFY_KANI_SUBCOMMAND: &str = "verify-kani";
const VERIFY_TLA_SUBCOMMAND: &str = "verify-tla";
const RELEASE_FLAG: &str = "--release";
const RUSTUP_PROGRAM: &str = "rustup";

/// Environment variables stripped from child toolchain invocations (`rustup`
/// for eBPF AOT builds and `cargo kani` for formal verification) so host
/// toolchain overrides and host-targeted `RUSTFLAGS` (such as `-fuse-ld=mold`)
/// never leak into target compilation.
pub(crate) const STRIPPED_BUILD_ENVIRONMENT_VARIABLES: [&str; 6] = [
    "RUSTUP_TOOLCHAIN",
    "CARGO",
    "RUSTC",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
];

/// Cargo compilation profile used for AOT eBPF builds
/// (`spec: architecture.md §1`, `docs/design/datapath-and-ebpf.md §0`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuildProfile {
    /// Unoptimized-profile directory (`debug`), using `ebpf/Cargo.toml`'s
    /// `[profile.dev]` settings (`opt-level = 3`, `lto = true`).
    #[default]
    Debug,
    /// Release build (`--release`), outputting under `release/`.
    Release,
}

impl BuildProfile {
    /// Returns the Cargo target subdirectory name for this build profile.
    const fn target_directory_name(self) -> &'static str {
        match self {
            Self::Debug => EBPF_DEBUG_PROFILE_DIRECTORY,
            Self::Release => EBPF_RELEASE_PROFILE_DIRECTORY,
        }
    }
}

impl fmt::Display for BuildProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.target_directory_name())
    }
}

/// Parsed `cargo xtask` command invocation (`docs/development/roadmap.md §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XtaskCommand {
    /// Compile the `mado-ebpf` crate AOT for `bpfel-unknown-none`.
    BuildEbpf {
        /// Build profile selecting debug or release artifact output.
        profile: BuildProfile,
    },
    /// Run Kani formal verification proofs for `mado-ebpf-common`.
    VerifyKani,
    /// Run TLA+ smoke model checks in the pinned Docker container.
    VerifyTla,
}

/// Fail-closed errors returned by `xtask` parsing and command execution.
#[derive(Debug, thiserror::Error)]
pub enum XtaskError {
    /// No subcommand was provided on the command line.
    #[error(
        "missing xtask subcommand (supported: `build-ebpf [--release]`, `verify-kani`, `verify-tla`)"
    )]
    MissingSubcommand,

    /// An unrecognized subcommand was provided.
    #[error(
        "unknown xtask subcommand `{subcommand}` (supported: `build-ebpf`, `verify-kani`, `verify-tla`)"
    )]
    UnknownSubcommand {
        /// Unrecognized subcommand token supplied by the caller.
        subcommand: String,
    },

    /// An unrecognized or unexpected flag was provided to a valid subcommand.
    #[error(
        "unknown or unexpected flag `{flag}` (supported: `build-ebpf [--release]`, `verify-kani`, `verify-tla`)"
    )]
    UnknownFlag {
        /// Unrecognized flag token supplied by the caller.
        flag: String,
    },

    /// A Cargo package name failed validation before command construction.
    #[error("invalid Cargo package name: {reason}")]
    InvalidCargoPackageName {
        /// Diagnostic reason describing why the package name was rejected.
        reason: CargoPackageNameErrorKind,
    },

    /// Kani formal verification exited unsuccessfully.
    #[error("Kani verification failed for package `{package_name}` ({failure_status})")]
    KaniVerificationFailed {
        /// Validated Cargo package name passed to `cargo kani`.
        package_name: CargoPackageName,
        /// Non-success termination status reported by `cargo kani`.
        failure_status: ProcessFailureStatus,
    },

    /// One or more Kani `cover` properties were not satisfied despite exit
    /// status 0.
    #[error(
        "Kani cover properties not fully satisfied for package `{package_name}`: {satisfied} of {total} satisfied"
    )]
    KaniCoverNotSatisfied {
        /// Validated Cargo package name passed to `cargo kani`.
        package_name: CargoPackageName,
        /// Number of satisfied cover properties reported in the summary.
        satisfied: u64,
        /// Total number of cover properties reported in the summary.
        total: u64,
    },

    /// Kani stdout could not be parsed to verify cover property satisfaction
    /// (or reported no cover summaries).
    #[error("invalid Kani verification output for package `{package_name}`: {reason}")]
    KaniOutputInvalid {
        /// Validated Cargo package name passed to `cargo kani`.
        package_name: CargoPackageName,
        /// Diagnostic reason explaining why cover verification failed closed.
        reason: String,
    },

    /// A TLA+ model checking specification or invariant name failed validation.
    #[error("invalid TLA+ model check specification: {reason}")]
    InvalidTlaSpecification {
        /// Diagnostic reason describing why the specification was rejected.
        reason: TlaSpecificationErrorKind,
    },

    /// A workspace root path failed validation before constructing a Docker
    /// bind-mount argument for TLA+ model checking.
    #[error("invalid TLA+ workspace root `{}`: {reason}", path.display())]
    InvalidTlaWorkspaceRoot {
        /// Invalid workspace root path supplied by the caller.
        path: PathBuf,
        /// Diagnostic reason describing why the workspace root path was rejected.
        reason: TlaWorkspaceRootErrorKind,
    },

    /// Building the pinned TLA+ Docker image failed.
    #[error(
        "TLA+ container image build failed ({failure_status}){}",
        tla::format_output_excerpt_suffix(output_excerpt)
    )]
    TlaContainerBuildFailed {
        /// Non-success termination status reported by `docker build`.
        failure_status: ProcessFailureStatus,
        /// Truncated diagnostic excerpt from stdout/stderr.
        output_excerpt: String,
    },

    /// The passing TLA+ smoke model configuration failed.
    #[error(
        "TLA+ passing model `{module_file_name}` (`{configuration_file_name}`) failed ({failure_status}){}",
        tla::format_output_excerpt_suffix(output_excerpt)
    )]
    TlaPassModelFailed {
        /// TLA+ module file name passed to TLC.
        module_file_name: String,
        /// TLC configuration file name expected to pass.
        configuration_file_name: String,
        /// Non-success termination status reported by `docker run`.
        failure_status: ProcessFailureStatus,
        /// Truncated diagnostic excerpt from stdout/stderr.
        output_excerpt: String,
    },

    /// The expected-failure TLA+ model exited with status `0` instead of
    /// triggering the expected violation.
    #[error(
        "TLA+ expected-failure model `{module_file_name}` (`{configuration_file_name}`) unexpectedly passed without triggering `{}`",
        expected_violation.expected_error_line()
    )]
    TlaExpectedViolationUnexpectedlyPassed {
        /// TLA+ module file name passed to TLC.
        module_file_name: String,
        /// TLC configuration file name expected to fail.
        configuration_file_name: String,
        /// Violation signature that failed to trigger.
        expected_violation: ExpectedTlaViolation,
    },

    /// The expected-failure TLA+ model failed without matching both the
    /// expected TLC exit code and exact violation line in one output stream.
    #[error(
        "TLA+ expected-failure model `{module_file_name}` (`{configuration_file_name}`) failed unexpectedly ({failure_status}); expected exit code {} and `{}`{}",
        expected_violation.tlc_exit_code(),
        expected_violation.expected_error_line(),
        tla::format_output_excerpt_suffix(output_excerpt)
    )]
    TlaExpectedViolationUnexpectedFailure {
        /// TLA+ module file name passed to TLC.
        module_file_name: String,
        /// TLC configuration file name expected to fail.
        configuration_file_name: String,
        /// Violation signature expected from TLC.
        expected_violation: ExpectedTlaViolation,
        /// Actual non-success termination status reported by `docker run`.
        failure_status: ProcessFailureStatus,
        /// Truncated diagnostic excerpt from stdout/stderr.
        output_excerpt: String,
    },

    /// Reading or parsing the pinned nightly channel from
    /// `ebpf/rust-toolchain.toml` failed.
    #[error("failed to resolve pinned eBPF Rust toolchain from `{}`: {reason}", path.display())]
    InvalidEbpfToolchain {
        /// Path to the expected `ebpf/rust-toolchain.toml` file.
        path: PathBuf,
        /// Diagnostic reason explaining why reading or parsing failed.
        reason: String,
    },

    /// Spawning the underlying toolchain process failed.
    #[error("failed to spawn `{program}`: {source}")]
    CommandSpawnFailed {
        /// Executable name that failed to spawn.
        program: String,
        /// Underlying OS error returned while spawning, waiting on, or
        /// capturing output from the child process.
        #[source]
        source: std::io::Error,
    },

    /// The eBPF Cargo build process exited unsuccessfully.
    #[error(
        "mado-ebpf AOT build failed (exit code: {})",
        exit_code.map_or_else(|| String::from("terminated by signal"), |code| code.to_string())
    )]
    BuildFailed {
        /// Exit code returned by the child process, or `None` if terminated by
        /// a signal.
        exit_code: Option<i32>,
    },

    /// The build exited successfully, but the expected ELF artifact was not
    /// present on disk.
    #[error("expected mado-ebpf ELF artifact was not produced at `{}`", path.display())]
    MissingArtifact {
        /// Expected path of the compiled eBPF ELF object.
        path: PathBuf,
    },
}

/// Convenience result alias for `xtask` operations.
pub type Result<T> = std::result::Result<T, XtaskError>;

/// Pure, hermetic specification describing a single AOT `mado-ebpf` build
/// invocation (`spec: architecture.md §1`,
/// `docs/design/datapath-and-ebpf.md §0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfBuildSpecification {
    /// Working directory (`<workspace_root>/ebpf`) used for the child process.
    pub working_directory: PathBuf,
    /// Pinned nightly toolchain channel read from `ebpf/rust-toolchain.toml`.
    pub toolchain_channel: String,
    /// Path to `ebpf/Cargo.toml`.
    pub manifest_path: PathBuf,
    /// Cargo target directory (`<workspace_root>/ebpf/target`).
    pub target_directory: PathBuf,
    /// Compilation profile (`Debug` or `Release`).
    pub profile: BuildProfile,
    /// Expected deterministic ELF output path.
    pub expected_artifact_path: PathBuf,
}

impl EbpfBuildSpecification {
    /// Constructs an [`EbpfBuildSpecification`] from pure inputs without
    /// touching the filesystem.
    #[must_use]
    pub fn new(workspace_root: &Path, toolchain_channel: String, profile: BuildProfile) -> Self {
        let ebpf_directory = workspace_root.join(EBPF_CRATE_DIRECTORY);
        let manifest_path = ebpf_directory.join(EBPF_MANIFEST_FILE_NAME);
        let target_directory = ebpf_directory.join(EBPF_TARGET_DIRECTORY);
        let expected_artifact_path = ebpf_artifact_path(workspace_root, profile);

        Self {
            working_directory: ebpf_directory,
            toolchain_channel,
            manifest_path,
            target_directory,
            profile,
            expected_artifact_path,
        }
    }

    /// Returns the exact argument vector passed to `rustup`.
    ///
    /// Paths are passed relative to [`Self::working_directory`]
    /// (`<workspace_root>/ebpf`), so builds work identically whether
    /// `workspace_root` is relative or absolute.
    #[must_use]
    pub fn rustup_arguments(&self) -> Vec<String> {
        let mut arguments = vec![
            String::from("run"),
            self.toolchain_channel.clone(),
            String::from("cargo"),
            String::from("build"),
            String::from("--manifest-path"),
            String::from(EBPF_MANIFEST_FILE_NAME),
            String::from("--target-dir"),
            String::from(EBPF_TARGET_DIRECTORY),
            String::from("--target"),
            String::from(EBPF_TARGET_TRIPLE),
            String::from("-Z"),
            String::from("build-std=core"),
            String::from("--locked"),
        ];

        if self.profile == BuildProfile::Release {
            arguments.push(String::from(RELEASE_FLAG));
        }

        arguments
    }
}

/// Process and filesystem boundary for executing an [`EbpfBuildSpecification`]
/// (`docs/design/datapath-and-ebpf.md §0`).
pub trait EbpfBuildRunner {
    /// Runs the build described by `specification` and verifies that
    /// `specification.expected_artifact_path` exists.
    ///
    /// # Errors
    ///
    /// - [`XtaskError::CommandSpawnFailed`] if spawning the toolchain fails.
    /// - [`XtaskError::BuildFailed`] if the build exits unsuccessfully.
    /// - [`XtaskError::MissingArtifact`] if the expected ELF is absent.
    fn run_build(&self, specification: &EbpfBuildSpecification) -> Result<()>;
}

/// Production [`EbpfBuildRunner`] invoking `rustup` directly and checking disk
/// output.
#[derive(Debug, Default, Clone, Copy)]
struct ProcessEbpfBuildRunner;

impl EbpfBuildRunner for ProcessEbpfBuildRunner {
    fn run_build(&self, specification: &EbpfBuildSpecification) -> Result<()> {
        // Invoke `rustup run <pinned-nightly> cargo ...` rather than
        // `cargo +nightly` so the build succeeds even when `cargo xtask`
        // prepends the pinned stable toolchain's `bin/` directory to `PATH`
        // (where `cargo` is not the rustup proxy).
        let mut command = Command::new(RUSTUP_PROGRAM);
        command.current_dir(&specification.working_directory);
        for variable in STRIPPED_BUILD_ENVIRONMENT_VARIABLES {
            command.env_remove(variable);
        }
        command.args(specification.rustup_arguments());

        let exit_status = command
            .status()
            .map_err(|source| XtaskError::CommandSpawnFailed {
                program: String::from(RUSTUP_PROGRAM),
                source,
            })?;

        if !exit_status.success() {
            return Err(XtaskError::BuildFailed {
                exit_code: exit_status.code(),
            });
        }

        if !specification.expected_artifact_path.is_file() {
            return Err(XtaskError::MissingArtifact {
                path: specification.expected_artifact_path.clone(),
            });
        }

        Ok(())
    }
}

/// Parses CLI arguments (excluding `argv[0]`) into a validated [`XtaskCommand`]
/// (`spec: architecture.md §1`, `docs/design/datapath-and-ebpf.md §0`).
///
/// # Errors
///
/// - [`XtaskError::MissingSubcommand`] if `arguments` yields no items.
/// - [`XtaskError::UnknownSubcommand`] if the first argument is not
///   `build-ebpf`, `verify-kani`, or `verify-tla`.
/// - [`XtaskError::UnknownFlag`] if any argument following `build-ebpf` is not
///   a single `--release` flag, or if any extra argument follows `verify-kani`
///   or `verify-tla`.
///
/// # Examples
///
/// ```
/// use xtask::{BuildProfile, XtaskCommand, parse_command};
///
/// let debug_command = parse_command(["build-ebpf"])?;
/// assert_eq!(
///     debug_command,
///     XtaskCommand::BuildEbpf {
///         profile: BuildProfile::Debug,
///     }
/// );
///
/// let release_command = parse_command(["build-ebpf", "--release"])?;
/// assert_eq!(
///     release_command,
///     XtaskCommand::BuildEbpf {
///         profile: BuildProfile::Release,
///     }
/// );
///
/// let kani_command = parse_command(["verify-kani"])?;
/// assert_eq!(kani_command, XtaskCommand::VerifyKani);
///
/// let tla_command = parse_command(["verify-tla"])?;
/// assert_eq!(tla_command, XtaskCommand::VerifyTla);
/// # Ok::<(), xtask::XtaskError>(())
/// ```
pub fn parse_command<Arguments, Item>(arguments: Arguments) -> Result<XtaskCommand>
where
    Arguments: IntoIterator<Item = Item>,
    Item: AsRef<str>,
{
    let mut argument_iterator = arguments.into_iter();
    let Some(subcommand_argument) = argument_iterator.next() else {
        return Err(XtaskError::MissingSubcommand);
    };

    let subcommand = subcommand_argument.as_ref();
    match subcommand {
        BUILD_EBPF_SUBCOMMAND => match (argument_iterator.next(), argument_iterator.next()) {
            (None, _) => Ok(XtaskCommand::BuildEbpf {
                profile: BuildProfile::Debug,
            }),
            (Some(flag_argument), None) if flag_argument.as_ref() == RELEASE_FLAG => {
                Ok(XtaskCommand::BuildEbpf {
                    profile: BuildProfile::Release,
                })
            }
            (Some(flag_argument), Some(extra_argument))
                if flag_argument.as_ref() == RELEASE_FLAG =>
            {
                Err(XtaskError::UnknownFlag {
                    flag: extra_argument.as_ref().to_owned(),
                })
            }
            (Some(flag_argument), _) => Err(XtaskError::UnknownFlag {
                flag: flag_argument.as_ref().to_owned(),
            }),
        },
        VERIFY_KANI_SUBCOMMAND => match argument_iterator.next() {
            None => Ok(XtaskCommand::VerifyKani),
            Some(extra_argument) => Err(XtaskError::UnknownFlag {
                flag: extra_argument.as_ref().to_owned(),
            }),
        },
        VERIFY_TLA_SUBCOMMAND => match argument_iterator.next() {
            None => Ok(XtaskCommand::VerifyTla),
            Some(extra_argument) => Err(XtaskError::UnknownFlag {
                flag: extra_argument.as_ref().to_owned(),
            }),
        },
        _ => Err(XtaskError::UnknownSubcommand {
            subcommand: subcommand.to_owned(),
        }),
    }
}

/// Resolves the deterministic output path of the AOT-compiled `mado-ebpf` ELF
/// artifact for `workspace_root` and `profile` (`spec: architecture.md §1`,
/// `docs/design/datapath-and-ebpf.md §0`).
///
/// # Examples
///
/// ```
/// use std::path::{Path, PathBuf};
/// use xtask::{BuildProfile, ebpf_artifact_path};
///
/// let artifact_path = ebpf_artifact_path(Path::new("/workspace/mado"), BuildProfile::Debug);
/// assert_eq!(
///     artifact_path,
///     PathBuf::from("/workspace/mado/ebpf/target/bpfel-unknown-none/debug/mado-ebpf")
/// );
/// ```
#[must_use]
pub fn ebpf_artifact_path(workspace_root: &Path, profile: BuildProfile) -> PathBuf {
    workspace_root
        .join(EBPF_CRATE_DIRECTORY)
        .join(EBPF_TARGET_DIRECTORY)
        .join(EBPF_TARGET_TRIPLE)
        .join(profile.target_directory_name())
        .join(EBPF_BINARY_NAME)
}

fn parse_toolchain_channel(toolchain_contents: &str) -> Option<String> {
    toolchain_contents.lines().find_map(|line| {
        let trimmed = line.trim();
        let value = trimmed.strip_prefix("channel")?.trim().strip_prefix('=')?;
        let after_opening_quote = value.trim().strip_prefix('"')?;
        let (channel, _remainder) = after_opening_quote.split_once('"')?;
        let channel = channel.trim();
        (!channel.is_empty()).then(|| channel.to_owned())
    })
}

fn read_pinned_ebpf_toolchain_channel(workspace_root: &Path) -> Result<String> {
    let toolchain_path = workspace_root
        .join(EBPF_CRATE_DIRECTORY)
        .join(EBPF_TOOLCHAIN_FILE_NAME);
    let contents = std::fs::read_to_string(&toolchain_path).map_err(|source| {
        XtaskError::InvalidEbpfToolchain {
            path: toolchain_path.clone(),
            reason: source.to_string(),
        }
    })?;

    parse_toolchain_channel(&contents).ok_or_else(|| XtaskError::InvalidEbpfToolchain {
        path: toolchain_path,
        reason: String::from("missing non-empty `channel = \"...\"` entry"),
    })
}

/// Executes an AOT `mado-ebpf` build through a caller-supplied
/// [`EbpfBuildRunner`] (`docs/design/datapath-and-ebpf.md §0`).
///
/// # Errors
///
/// - [`XtaskError::InvalidEbpfToolchain`] if `ebpf/rust-toolchain.toml` is
///   missing or does not declare a valid `channel`.
/// - Propagates any [`XtaskError`] returned by [`EbpfBuildRunner::run_build`].
pub fn build_ebpf_with_runner<Runner: EbpfBuildRunner>(
    runner: &Runner,
    workspace_root: &Path,
    profile: BuildProfile,
) -> Result<PathBuf> {
    let toolchain_channel = read_pinned_ebpf_toolchain_channel(workspace_root)?;
    let specification = EbpfBuildSpecification::new(workspace_root, toolchain_channel, profile);
    runner.run_build(&specification)?;
    Ok(specification.expected_artifact_path)
}

/// Compiles the standalone `ebpf` crate AOT for `bpfel-unknown-none` using the
/// pinned nightly toolchain from `ebpf/rust-toolchain.toml` with
/// `-Z build-std=core --locked`, and verifies that the expected ELF artifact
/// exists on disk (`spec: architecture.md §1`,
/// `docs/design/datapath-and-ebpf.md §0`).
///
/// # Errors
///
/// - [`XtaskError::InvalidEbpfToolchain`] if `ebpf/rust-toolchain.toml` cannot
///   be read or parsed.
/// - [`XtaskError::CommandSpawnFailed`] if spawning `rustup` fails.
/// - [`XtaskError::BuildFailed`] if the Cargo eBPF build exits with a non-zero
///   status or is terminated by a signal.
/// - [`XtaskError::MissingArtifact`] if the build reports success but the
///   expected file at [`ebpf_artifact_path`] does not exist.
pub fn build_ebpf(workspace_root: &Path, profile: BuildProfile) -> Result<PathBuf> {
    build_ebpf_with_runner(&ProcessEbpfBuildRunner, workspace_root, profile)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use rstest::rstest;

    use super::*;

    struct RecordingRunner {
        recorded_specifications: RefCell<Vec<EbpfBuildSpecification>>,
        outcome: fn(&EbpfBuildSpecification) -> Result<()>,
    }

    impl EbpfBuildRunner for RecordingRunner {
        fn run_build(&self, specification: &EbpfBuildSpecification) -> Result<()> {
            self.recorded_specifications
                .borrow_mut()
                .push(specification.clone());
            (self.outcome)(specification)
        }
    }

    #[test]
    fn build_profile_default_and_display_match_target_directories() {
        assert_eq!(BuildProfile::default(), BuildProfile::Debug);
        assert_eq!(BuildProfile::Debug.to_string(), "debug");
        assert_eq!(BuildProfile::Release.to_string(), "release");
    }

    #[rstest]
    #[case::debug_omits_release_flag(BuildProfile::Debug, false)]
    #[case::release_appends_release_flag(BuildProfile::Release, true)]
    fn build_specification_propagates_profile_and_pinned_channel(
        #[case] profile: BuildProfile,
        #[case] expect_release_flag: bool,
    ) {
        let workspace_root = Path::new("/workspace/mado");
        let specification = EbpfBuildSpecification::new(
            workspace_root,
            String::from("nightly-2026-06-27"),
            profile,
        );
        let arguments = specification.rustup_arguments();

        assert_eq!(
            specification.working_directory,
            PathBuf::from("/workspace/mado/ebpf")
        );
        assert_eq!(arguments.first().map(String::as_str), Some("run"));
        assert_eq!(
            arguments.get(1).map(String::as_str),
            Some("nightly-2026-06-27")
        );
        assert_eq!(
            arguments.get(4).map(String::as_str),
            Some("--manifest-path")
        );
        assert_eq!(arguments.get(5).map(String::as_str), Some("Cargo.toml"));
        assert_eq!(arguments.get(6).map(String::as_str), Some("--target-dir"));
        assert_eq!(arguments.get(7).map(String::as_str), Some("target"));
        assert!(arguments.iter().any(|arg| arg == "--locked"));
        assert_eq!(
            arguments.iter().any(|arg| arg == "--release"),
            expect_release_flag
        );
    }

    #[test]
    fn parse_toolchain_channel_supports_inline_toml_comments() {
        let toml = "[toolchain]\nchannel = \"nightly-2026-06-27\" # pinned for bpf-linker\n";
        assert_eq!(
            parse_toolchain_channel(toml),
            Some(String::from("nightly-2026-06-27"))
        );
    }

    #[test]
    fn build_ebpf_with_runner_reads_workspace_ebpf_toolchain_and_returns_artifact() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask crate must live under workspace root");
        let runner = RecordingRunner {
            recorded_specifications: RefCell::new(Vec::new()),
            outcome: |_| Ok(()),
        };

        let artifact = build_ebpf_with_runner(&runner, workspace_root, BuildProfile::Release)
            .expect("runner returning Ok should yield deterministic release path");
        assert_eq!(
            artifact,
            ebpf_artifact_path(workspace_root, BuildProfile::Release)
        );

        let recorded = runner.recorded_specifications.borrow();
        assert_eq!(recorded.len(), 1);
        let specification = recorded.first().expect("one specification recorded");
        assert_eq!(specification.profile, BuildProfile::Release);
        assert!(specification.toolchain_channel.starts_with("nightly-"));
    }

    #[test]
    fn build_ebpf_with_runner_propagates_missing_artifact_and_build_failure() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask crate must live under workspace root");

        let failing_runner = RecordingRunner {
            recorded_specifications: RefCell::new(Vec::new()),
            outcome: |_| Err(XtaskError::BuildFailed { exit_code: Some(1) }),
        };
        assert!(matches!(
            build_ebpf_with_runner(&failing_runner, workspace_root, BuildProfile::Debug),
            Err(XtaskError::BuildFailed { exit_code: Some(1) })
        ));

        let missing_artifact_runner = RecordingRunner {
            recorded_specifications: RefCell::new(Vec::new()),
            outcome: |specification| {
                Err(XtaskError::MissingArtifact {
                    path: specification.expected_artifact_path.clone(),
                })
            },
        };
        assert!(matches!(
            build_ebpf_with_runner(
                &missing_artifact_runner,
                workspace_root,
                BuildProfile::Debug
            ),
            Err(XtaskError::MissingArtifact { .. })
        ));
    }

    #[test]
    fn build_ebpf_with_runner_fails_closed_when_toolchain_file_missing() {
        let runner = RecordingRunner {
            recorded_specifications: RefCell::new(Vec::new()),
            outcome: |_| Ok(()),
        };
        let result = build_ebpf_with_runner(
            &runner,
            Path::new("/nonexistent/mado/workspace"),
            BuildProfile::Debug,
        );
        assert!(matches!(
            result,
            Err(XtaskError::InvalidEbpfToolchain { .. })
        ));
    }
}
