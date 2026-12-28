//! TLA+ model checking command specification, validated invariant and
//! configuration inputs, process exit statuses, and hermetic Docker runner
//! boundary (`spec: docs/development/testing.md §3.5`).

use std::ffi::OsString;
use std::fmt;
use std::num::NonZeroI32;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::str::FromStr;

use crate::kani::ProcessFailureStatus;
use crate::{Result, XtaskError};

const DOCKER_PROGRAM: &str = "docker";
const FORMAL_DIRECTORY: &str = "formal";
const TLA_DOCKERFILE_NAME: &str = "Dockerfile.tla";
const TLA_IMAGE_TAG: &str = "mado-tla-tools:v1.7.4";
const CONTAINER_FORMAL_MOUNT_SUFFIX: &str = ":/formal:ro";
const CONTAINER_SMOKE_WORKING_DIRECTORY: &str = "/formal/smoke";
const CONTAINER_TMPFS_SPECIFICATION: &str = "/tmp:rw,noexec,nosuid,size=64m";
const TLC_PASS_METADATA_DIRECTORY: &str = "/tmp/tlc-pass";
const TLC_EXPECTED_FAILURE_METADATA_DIRECTORY: &str = "/tmp/tlc-fail";
const DEFAULT_SMOKE_MODULE_FILE_NAME: &str = "SmokeCounter.tla";
const DEFAULT_SMOKE_PASS_CONFIGURATION_FILE_NAME: &str = "SmokeCounterPass.cfg";
const DEFAULT_SMOKE_EXPECTED_FAILURE_CONFIGURATION_FILE_NAME: &str = "SmokeCounterFail.cfg";
const DEFAULT_SMOKE_INVARIANT_NAME: &str = "IntentionalViolation";
const MAX_OUTPUT_EXCERPT_CHARACTERS: usize = 1024;

const TLC_SAFETY_INVARIANT_EXIT_CODE: NonZeroI32 = match NonZeroI32::new(12) {
    Some(code) => code,
    None => NonZeroI32::MAX,
};
const _: () = assert!(TLC_SAFETY_INVARIANT_EXIT_CODE.get() == 12);

/// Reason a TLA+ model check specification or invariant name failed validation
/// (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlaSpecificationErrorKind {
    /// The TLA+ module file name was empty.
    EmptyModuleFileName,
    /// The passing TLC configuration file name was empty.
    EmptyPassConfigurationFileName,
    /// The expected-failure TLC configuration file name was empty.
    EmptyExpectedFailureConfigurationFileName,
    /// The passing and expected-failure configuration file names were identical.
    IdenticalPassAndFailureConfigurationNames,
    /// A module or configuration file name contained `/`, `\`, or equaled `..`.
    InvalidFileNamePathSeparator,
    /// A module or configuration file name was `.`.
    CurrentDirectoryFileName,
    /// A module or configuration file name started with `-`.
    FileNameStartsWithDash,
    /// A module or configuration file name contained whitespace.
    FileNameContainsWhitespace,
    /// A module or configuration file name contained a control character.
    FileNameContainsControlCharacter,
    /// The expected violated invariant name was empty.
    EmptyExpectedInvariantName,
    /// The expected violated invariant name contained whitespace.
    InvalidExpectedInvariantName,
}

impl fmt::Display for TlaSpecificationErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyModuleFileName => {
                formatter.write_str("TLA+ module file name must not be empty")
            }
            Self::EmptyPassConfigurationFileName => {
                formatter.write_str("passing TLC configuration file name must not be empty")
            }
            Self::EmptyExpectedFailureConfigurationFileName => formatter
                .write_str("expected-failure TLC configuration file name must not be empty"),
            Self::IdenticalPassAndFailureConfigurationNames => formatter
                .write_str("passing and expected-failure TLC configuration file names must differ"),
            Self::InvalidFileNamePathSeparator => {
                formatter.write_str("TLA+ file names must not contain `/`, `\\`, or equal `..`")
            }
            Self::CurrentDirectoryFileName => {
                formatter.write_str("TLA+ file names must not be `.`")
            }
            Self::FileNameStartsWithDash => {
                formatter.write_str("TLA+ file names must not start with `-`")
            }
            Self::FileNameContainsWhitespace => {
                formatter.write_str("TLA+ file names must not contain whitespace")
            }
            Self::FileNameContainsControlCharacter => {
                formatter.write_str("TLA+ file names must not contain control characters")
            }
            Self::EmptyExpectedInvariantName => {
                formatter.write_str("expected TLA+ invariant name must not be empty")
            }
            Self::InvalidExpectedInvariantName => {
                formatter.write_str("expected TLA+ invariant name must not contain whitespace")
            }
        }
    }
}

/// Reason a workspace root path failed validation before constructing a Docker
/// bind-mount argument (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlaWorkspaceRootErrorKind {
    /// The workspace root path was not absolute.
    NotAbsolute,
    /// The workspace root path contained `:`, which conflicts with Docker
    /// bind-mount (`-v source:target:mode`) parsing.
    ContainsColon,
}

impl fmt::Display for TlaWorkspaceRootErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => formatter.write_str("workspace root path must be absolute"),
            Self::ContainsColon => formatter.write_str("workspace root path must not contain `:`"),
        }
    }
}

/// Validated TLA+ invariant identifier used when matching TLC safety violation
/// output (`spec: docs/development/testing.md §3.5`).
///
/// Validation is intentionally scoped to rejecting empty strings and whitespace
/// rather than enforcing the full TLA+ identifier grammar.
///
/// # Examples
///
/// ```
/// use xtask::{TlaInvariantName, TlaSpecificationErrorKind, XtaskError};
///
/// let invariant_name = TlaInvariantName::try_from("IntentionalViolation")?;
/// assert_eq!(invariant_name.as_ref(), "IntentionalViolation");
///
/// let error = TlaInvariantName::try_from("").expect_err("empty invariant name must fail");
/// assert!(matches!(
///     error,
///     XtaskError::InvalidTlaSpecification {
///         reason: TlaSpecificationErrorKind::EmptyExpectedInvariantName
///     }
/// ));
/// # Ok::<(), XtaskError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlaInvariantName(String);

impl TryFrom<&str> for TlaInvariantName {
    type Error = XtaskError;

    /// Validates `value` as a non-empty, whitespace-free TLA+ invariant name.
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidTlaSpecification`] with
    /// [`TlaSpecificationErrorKind::EmptyExpectedInvariantName`] if `value` is
    /// empty, or [`TlaSpecificationErrorKind::InvalidExpectedInvariantName`] if
    /// `value` contains whitespace.
    fn try_from(value: &str) -> Result<Self> {
        if value.is_empty() {
            return Err(XtaskError::InvalidTlaSpecification {
                reason: TlaSpecificationErrorKind::EmptyExpectedInvariantName,
            });
        }
        if value.chars().any(char::is_whitespace) {
            return Err(XtaskError::InvalidTlaSpecification {
                reason: TlaSpecificationErrorKind::InvalidExpectedInvariantName,
            });
        }

        Ok(Self(value.to_owned()))
    }
}

impl FromStr for TlaInvariantName {
    type Err = XtaskError;

    /// Parses `value` using [`TryFrom<&str>`](Self::try_from).
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidTlaSpecification`] if `value` is empty or
    /// contains whitespace.
    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value)
    }
}

impl fmt::Display for TlaInvariantName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for TlaInvariantName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Expected failure signature for a negative TLA+ model checking run
/// (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedTlaViolation {
    /// Expected TLC safety invariant violation matching exit code `12` and an
    /// exact `Error: Invariant <name> is violated.` line in stdout or stderr.
    SafetyInvariant {
        /// Validated name of the invariant expected to be violated.
        invariant_name: TlaInvariantName,
    },
}

impl ExpectedTlaViolation {
    /// Returns the non-zero TLC exit code expected for this violation (`12` for
    /// safety invariant violations).
    #[must_use]
    pub const fn tlc_exit_code(&self) -> NonZeroI32 {
        match self {
            Self::SafetyInvariant { .. } => TLC_SAFETY_INVARIANT_EXIT_CODE,
        }
    }

    /// Returns the exact TLC diagnostic line expected as a standalone line in
    /// `stdout` or `stderr` for this violation.
    #[must_use]
    pub fn expected_error_line(&self) -> String {
        match self {
            Self::SafetyInvariant { invariant_name } => {
                format!("Error: Invariant {invariant_name} is violated.")
            }
        }
    }
}

/// Pure, hermetic specification describing the pinned Docker build, passing TLC
/// run, and expected-failure TLC run (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlaModelCheckSpecification {
    module_file_name: String,
    pass_configuration_file_name: String,
    expected_failure_configuration_file_name: String,
    expected_violation: ExpectedTlaViolation,
}

fn validate_plain_file_name(
    file_name: &str,
    empty_reason: TlaSpecificationErrorKind,
) -> Result<()> {
    if file_name.is_empty() {
        return Err(XtaskError::InvalidTlaSpecification {
            reason: empty_reason,
        });
    }
    if file_name.contains('/') || file_name.contains('\\') || file_name == ".." {
        return Err(XtaskError::InvalidTlaSpecification {
            reason: TlaSpecificationErrorKind::InvalidFileNamePathSeparator,
        });
    }
    if file_name == "." {
        return Err(XtaskError::InvalidTlaSpecification {
            reason: TlaSpecificationErrorKind::CurrentDirectoryFileName,
        });
    }
    if file_name.starts_with('-') {
        return Err(XtaskError::InvalidTlaSpecification {
            reason: TlaSpecificationErrorKind::FileNameStartsWithDash,
        });
    }
    if file_name.chars().any(char::is_whitespace) {
        return Err(XtaskError::InvalidTlaSpecification {
            reason: TlaSpecificationErrorKind::FileNameContainsWhitespace,
        });
    }
    if file_name.chars().any(char::is_control) {
        return Err(XtaskError::InvalidTlaSpecification {
            reason: TlaSpecificationErrorKind::FileNameContainsControlCharacter,
        });
    }

    Ok(())
}

fn validate_docker_mount_workspace_root(workspace_root: &Path) -> Result<()> {
    if !workspace_root.is_absolute() {
        return Err(XtaskError::InvalidTlaWorkspaceRoot {
            path: workspace_root.to_path_buf(),
            reason: TlaWorkspaceRootErrorKind::NotAbsolute,
        });
    }
    if workspace_root
        .as_os_str()
        .as_encoded_bytes()
        .contains(&b':')
    {
        return Err(XtaskError::InvalidTlaWorkspaceRoot {
            path: workspace_root.to_path_buf(),
            reason: TlaWorkspaceRootErrorKind::ContainsColon,
        });
    }

    Ok(())
}

impl TlaModelCheckSpecification {
    /// Validates and constructs a [`TlaModelCheckSpecification`].
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidTlaSpecification`] with:
    /// - [`TlaSpecificationErrorKind::EmptyModuleFileName`],
    ///   [`TlaSpecificationErrorKind::EmptyPassConfigurationFileName`], or
    ///   [`TlaSpecificationErrorKind::EmptyExpectedFailureConfigurationFileName`]
    ///   if the corresponding file name is empty.
    /// - [`TlaSpecificationErrorKind::InvalidFileNamePathSeparator`] if any
    ///   file name contains `/`, `\`, or equals `..`.
    /// - [`TlaSpecificationErrorKind::CurrentDirectoryFileName`] if any file
    ///   name equals `.`.
    /// - [`TlaSpecificationErrorKind::FileNameStartsWithDash`] if any file name
    ///   starts with `-`.
    /// - [`TlaSpecificationErrorKind::FileNameContainsWhitespace`] if any file
    ///   name contains whitespace.
    /// - [`TlaSpecificationErrorKind::FileNameContainsControlCharacter`] if any
    ///   file name contains a control character.
    /// - [`TlaSpecificationErrorKind::IdenticalPassAndFailureConfigurationNames`]
    ///   if the passing and expected-failure configuration file names are
    ///   identical.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use xtask::{ExpectedTlaViolation, TlaInvariantName, TlaModelCheckSpecification};
    ///
    /// let invariant_name = TlaInvariantName::try_from("IntentionalViolation")?;
    /// let specification = TlaModelCheckSpecification::new(
    ///     "Model..v2.tla",
    ///     "Pass.cfg",
    ///     "Fail.cfg",
    ///     ExpectedTlaViolation::SafetyInvariant { invariant_name },
    /// )?;
    /// let pass_arguments = specification.docker_run_pass_arguments(Path::new("/workspace/mado"))?;
    /// assert!(pass_arguments.iter().any(|argument| argument == "Model..v2.tla"));
    /// # Ok::<(), xtask::XtaskError>(())
    /// ```
    pub fn new(
        module_file_name: &str,
        pass_configuration_file_name: &str,
        expected_failure_configuration_file_name: &str,
        expected_violation: ExpectedTlaViolation,
    ) -> Result<Self> {
        validate_plain_file_name(
            module_file_name,
            TlaSpecificationErrorKind::EmptyModuleFileName,
        )?;
        validate_plain_file_name(
            pass_configuration_file_name,
            TlaSpecificationErrorKind::EmptyPassConfigurationFileName,
        )?;
        validate_plain_file_name(
            expected_failure_configuration_file_name,
            TlaSpecificationErrorKind::EmptyExpectedFailureConfigurationFileName,
        )?;
        if pass_configuration_file_name == expected_failure_configuration_file_name {
            return Err(XtaskError::InvalidTlaSpecification {
                reason: TlaSpecificationErrorKind::IdenticalPassAndFailureConfigurationNames,
            });
        }

        Ok(Self {
            module_file_name: module_file_name.to_owned(),
            pass_configuration_file_name: pass_configuration_file_name.to_owned(),
            expected_failure_configuration_file_name: expected_failure_configuration_file_name
                .to_owned(),
            expected_violation,
        })
    }

    /// Returns the exact argument vector passed to `docker` to build the
    /// pinned TLC container image.
    #[must_use]
    pub fn docker_build_arguments(&self, workspace_root: &Path) -> Vec<OsString> {
        let formal_directory = workspace_root.join(FORMAL_DIRECTORY);
        let dockerfile_path = formal_directory.join(TLA_DOCKERFILE_NAME);
        vec![
            OsString::from("build"),
            OsString::from("-f"),
            dockerfile_path.into_os_string(),
            OsString::from("-t"),
            OsString::from(TLA_IMAGE_TAG),
            formal_directory.into_os_string(),
        ]
    }

    /// Returns the exact hardened `docker run` argument vector for the passing
    /// TLC configuration.
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidTlaWorkspaceRoot`] if `workspace_root` is
    /// not absolute or contains `:`.
    pub fn docker_run_pass_arguments(&self, workspace_root: &Path) -> Result<Vec<OsString>> {
        self.docker_run_arguments(
            workspace_root,
            TLC_PASS_METADATA_DIRECTORY,
            &self.pass_configuration_file_name,
        )
    }

    /// Returns the exact hardened `docker run` argument vector for the
    /// expected-failure TLC configuration.
    ///
    /// # Errors
    ///
    /// Returns [`XtaskError::InvalidTlaWorkspaceRoot`] if `workspace_root` is
    /// not absolute or contains `:`.
    pub fn docker_run_expected_failure_arguments(
        &self,
        workspace_root: &Path,
    ) -> Result<Vec<OsString>> {
        self.docker_run_arguments(
            workspace_root,
            TLC_EXPECTED_FAILURE_METADATA_DIRECTORY,
            &self.expected_failure_configuration_file_name,
        )
    }

    fn docker_run_arguments(
        &self,
        workspace_root: &Path,
        metadata_directory: &str,
        configuration_file_name: &str,
    ) -> Result<Vec<OsString>> {
        validate_docker_mount_workspace_root(workspace_root)?;

        let formal_directory = workspace_root.join(FORMAL_DIRECTORY);
        let mut bind_mount = formal_directory.into_os_string();
        bind_mount.push(CONTAINER_FORMAL_MOUNT_SUFFIX);

        Ok(vec![
            OsString::from("run"),
            OsString::from("--rm"),
            OsString::from("--read-only"),
            OsString::from("--tmpfs"),
            OsString::from(CONTAINER_TMPFS_SPECIFICATION),
            OsString::from("-v"),
            bind_mount,
            OsString::from("-w"),
            OsString::from(CONTAINER_SMOKE_WORKING_DIRECTORY),
            OsString::from(TLA_IMAGE_TAG),
            OsString::from("-workers"),
            OsString::from("1"),
            OsString::from("-cleanup"),
            OsString::from("-checkpoint"),
            OsString::from("0"),
            OsString::from("-metadir"),
            OsString::from(metadata_directory),
            OsString::from("-config"),
            OsString::from(configuration_file_name),
            OsString::from(&self.module_file_name),
        ])
    }
}

impl Default for TlaModelCheckSpecification {
    fn default() -> Self {
        Self {
            module_file_name: String::from(DEFAULT_SMOKE_MODULE_FILE_NAME),
            pass_configuration_file_name: String::from(DEFAULT_SMOKE_PASS_CONFIGURATION_FILE_NAME),
            expected_failure_configuration_file_name: String::from(
                DEFAULT_SMOKE_EXPECTED_FAILURE_CONFIGURATION_FILE_NAME,
            ),
            expected_violation: ExpectedTlaViolation::SafetyInvariant {
                // Constant matches `TlaInvariantName::try_from` rules; verified by unit test.
                invariant_name: TlaInvariantName(String::from(DEFAULT_SMOKE_INVARIANT_NAME)),
            },
        }
    }
}

/// Termination status of a `docker` child process invoked by [`TlaRunner`]
/// (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlaProcessExitStatus {
    /// The process exited with status code `0`.
    Success,
    /// The process exited with a non-zero code or was terminated by a signal.
    Failed(ProcessFailureStatus),
}

impl From<ExitStatus> for TlaProcessExitStatus {
    fn from(exit_status: ExitStatus) -> Self {
        match ProcessFailureStatus::try_from(exit_status) {
            Ok(failure_status) => Self::Failed(failure_status),
            Err(_success_status) => Self::Success,
        }
    }
}

/// Captured exit status and UTF-8 lossy streams returned by [`TlaRunner`]
/// (`spec: docs/development/testing.md §3.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlaProcessOutput {
    /// Process termination status.
    pub exit_status: TlaProcessExitStatus,
    /// Captured standard output stream.
    pub stdout: String,
    /// Captured standard error stream.
    pub stderr: String,
}

/// Process boundary for executing `docker` commands during TLA+ model checking
/// (`spec: docs/development/testing.md §3.5`).
pub trait TlaRunner {
    /// Invokes `docker` with `arguments` and `working_directory`, returning its
    /// captured status and streams.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if spawning or waiting on `docker` fails.
    fn run_docker(
        &self,
        arguments: &[OsString],
        working_directory: &Path,
    ) -> std::io::Result<TlaProcessOutput>;
}

/// Production [`TlaRunner`] executing the `docker` binary directly.
#[derive(Debug, Default, Clone, Copy)]
struct ProcessTlaRunner;

fn build_docker_command(arguments: &[OsString], working_directory: &Path) -> Command {
    let mut command = Command::new(DOCKER_PROGRAM);
    command.current_dir(working_directory);
    command.args(arguments);
    command
}

impl TlaRunner for ProcessTlaRunner {
    fn run_docker(
        &self,
        arguments: &[OsString],
        working_directory: &Path,
    ) -> std::io::Result<TlaProcessOutput> {
        let mut command = build_docker_command(arguments, working_directory);
        let output = command.output()?;

        Ok(TlaProcessOutput {
            exit_status: TlaProcessExitStatus::from(output.status),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

fn run_docker_step<Runner: TlaRunner>(
    runner: &Runner,
    arguments: &[OsString],
    working_directory: &Path,
) -> Result<TlaProcessOutput> {
    runner
        .run_docker(arguments, working_directory)
        .map_err(|source| XtaskError::CommandSpawnFailed {
            program: String::from(DOCKER_PROGRAM),
            source,
        })
}

fn build_output_excerpt(stdout: &str, stderr: &str) -> String {
    let trimmed_stdout = stdout.trim();
    let trimmed_stderr = stderr.trim();
    let combined = match (trimmed_stdout.is_empty(), trimmed_stderr.is_empty()) {
        (true, true) => return String::new(),
        (false, true) => trimmed_stdout.to_owned(),
        (true, false) => trimmed_stderr.to_owned(),
        (false, false) => format!("{trimmed_stdout}\n{trimmed_stderr}"),
    };
    combined
        .chars()
        .take(MAX_OUTPUT_EXCERPT_CHARACTERS)
        .collect()
}

pub(crate) fn format_output_excerpt_suffix(output_excerpt: &str) -> String {
    if output_excerpt.is_empty() {
        String::new()
    } else {
        format!(": {output_excerpt}")
    }
}

fn expected_violation_matches(
    expected_violation: &ExpectedTlaViolation,
    failure_status: ProcessFailureStatus,
    output: &TlaProcessOutput,
) -> bool {
    let ProcessFailureStatus::ExitedWithCode(exit_code) = failure_status else {
        return false;
    };
    if exit_code != expected_violation.tlc_exit_code() {
        return false;
    }

    let expected_error_line = expected_violation.expected_error_line();
    output
        .stdout
        .lines()
        .any(|line| line == expected_error_line)
        || output
            .stderr
            .lines()
            .any(|line| line == expected_error_line)
}

/// Executes the pinned TLA+ smoke model build, passing check, and
/// expected-failure check through a caller-supplied [`TlaRunner`]
/// (`spec: docs/development/testing.md §3.5`).
///
/// # Errors
///
/// - [`XtaskError::InvalidTlaWorkspaceRoot`] if `workspace_root` is not
///   absolute or contains `:` (checked before invoking `runner`).
/// - [`XtaskError::CommandSpawnFailed`] if spawning `docker` fails.
/// - [`XtaskError::TlaContainerBuildFailed`] if building `Dockerfile.tla` fails.
/// - [`XtaskError::TlaPassModelFailed`] if the passing smoke configuration fails.
/// - [`XtaskError::TlaExpectedViolationUnexpectedlyPassed`] if the
///   expected-failure configuration exits with code `0`.
/// - [`XtaskError::TlaExpectedViolationUnexpectedFailure`] if the
///   expected-failure configuration fails without both the expected TLC exit
///   code and an exact standalone violation line in `stdout` or `stderr`.
pub fn verify_tla_with_runner<Runner: TlaRunner>(
    workspace_root: &Path,
    runner: &Runner,
) -> Result<()> {
    let specification = TlaModelCheckSpecification::default();
    let pass_arguments = specification.docker_run_pass_arguments(workspace_root)?;
    let expected_failure_arguments =
        specification.docker_run_expected_failure_arguments(workspace_root)?;

    let build_arguments = specification.docker_build_arguments(workspace_root);
    let build_output = run_docker_step(runner, &build_arguments, workspace_root)?;
    if let TlaProcessExitStatus::Failed(failure_status) = build_output.exit_status {
        return Err(XtaskError::TlaContainerBuildFailed {
            failure_status,
            output_excerpt: build_output_excerpt(&build_output.stdout, &build_output.stderr),
        });
    }

    let pass_output = run_docker_step(runner, &pass_arguments, workspace_root)?;
    if let TlaProcessExitStatus::Failed(failure_status) = pass_output.exit_status {
        return Err(XtaskError::TlaPassModelFailed {
            module_file_name: specification.module_file_name,
            configuration_file_name: specification.pass_configuration_file_name,
            failure_status,
            output_excerpt: build_output_excerpt(&pass_output.stdout, &pass_output.stderr),
        });
    }

    let expected_failure_output =
        run_docker_step(runner, &expected_failure_arguments, workspace_root)?;
    match expected_failure_output.exit_status {
        TlaProcessExitStatus::Success => Err(XtaskError::TlaExpectedViolationUnexpectedlyPassed {
            module_file_name: specification.module_file_name,
            configuration_file_name: specification.expected_failure_configuration_file_name,
            expected_violation: specification.expected_violation,
        }),
        TlaProcessExitStatus::Failed(failure_status)
            if expected_violation_matches(
                &specification.expected_violation,
                failure_status,
                &expected_failure_output,
            ) =>
        {
            Ok(())
        }
        TlaProcessExitStatus::Failed(failure_status) => {
            Err(XtaskError::TlaExpectedViolationUnexpectedFailure {
                module_file_name: specification.module_file_name,
                configuration_file_name: specification.expected_failure_configuration_file_name,
                expected_violation: specification.expected_violation,
                failure_status,
                output_excerpt: build_output_excerpt(
                    &expected_failure_output.stdout,
                    &expected_failure_output.stderr,
                ),
            })
        }
    }
}

/// Builds the pinned TLA+ v1.7.4 container image and runs the smoke model's
/// passing and expected-failure configurations via Docker
/// (`spec: docs/development/testing.md §3.5`).
///
/// # Errors
///
/// - [`XtaskError::InvalidTlaWorkspaceRoot`] if `workspace_root` is not
///   absolute or contains `:` (checked before spawning `docker`).
/// - [`XtaskError::CommandSpawnFailed`] if spawning `docker` fails.
/// - [`XtaskError::TlaContainerBuildFailed`] if building `Dockerfile.tla` fails.
/// - [`XtaskError::TlaPassModelFailed`] if the passing smoke configuration fails.
/// - [`XtaskError::TlaExpectedViolationUnexpectedlyPassed`] if the
///   expected-failure configuration exits with code `0`.
/// - [`XtaskError::TlaExpectedViolationUnexpectedFailure`] if the
///   expected-failure configuration fails without both the expected TLC exit
///   code and an exact standalone violation line in `stdout` or `stderr`.
pub fn verify_tla(workspace_root: &Path) -> Result<()> {
    verify_tla_with_runner(workspace_root, &ProcessTlaRunner)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn build_docker_command_sets_program_args_and_working_directory() {
        let workspace_root = Path::new("/workspace/mado");
        let specification = TlaModelCheckSpecification::default();
        let arguments = specification.docker_build_arguments(workspace_root);

        let command = build_docker_command(&arguments, workspace_root);

        assert_eq!(command.get_program(), OsStr::new("docker"));
        assert_eq!(command.get_current_dir(), Some(workspace_root));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            arguments
                .iter()
                .map(OsString::as_os_str)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn default_specification_invariant_name_matches_validated_try_from() {
        let specification = TlaModelCheckSpecification::default();
        let validated_name = TlaInvariantName::try_from(DEFAULT_SMOKE_INVARIANT_NAME)
            .expect("default smoke invariant name must pass validation");
        assert_eq!(
            specification.expected_violation,
            ExpectedTlaViolation::SafetyInvariant {
                invariant_name: validated_name,
            }
        );
    }

    #[test]
    fn build_output_excerpt_combines_streams_and_truncates_utf8_safely() {
        assert_eq!(build_output_excerpt("  \n", "\t"), "");
        assert_eq!(
            build_output_excerpt("  stdout line  ", "  stderr line  "),
            "stdout line\nstderr line"
        );

        let multibyte_output = "窓".repeat(MAX_OUTPUT_EXCERPT_CHARACTERS + 50);
        let excerpt = build_output_excerpt(&multibyte_output, "trailing stderr");
        assert_eq!(excerpt.chars().count(), MAX_OUTPUT_EXCERPT_CHARACTERS);
        assert!(excerpt.chars().all(|character| character == '窓'));
    }
}
