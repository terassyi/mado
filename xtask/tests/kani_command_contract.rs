//! Contract tests for the `xtask verify-kani` command, validated Cargo package
//! names, process failure statuses, and hermetic Kani runner boundary
//! (`spec: docs/development/testing.md §3.5`, `spec: architecture.md §1`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::HashSet;
use std::error::Error as _;
use std::ffi::OsString;
use std::num::NonZeroI32;
use std::path::{Path, PathBuf};

use rstest::rstest;
use xtask::{
    BuildProfile, CargoPackageName, CargoPackageNameErrorKind, KaniRunner,
    KaniVerificationSpecification, ProcessFailureStatus, Result, XtaskCommand, XtaskError,
    parse_command, verify_kani_with_runner,
};

fn assert_implements_std_error(error: &dyn std::error::Error) {
    assert!(!error.to_string().trim().is_empty());
}

enum FakeKaniOutcome {
    Success,
    ExitCode(NonZeroI32),
    Signal(Option<i32>),
    SpawnNotFound,
}

struct RecordingKaniRunner {
    recorded_specifications: RefCell<Vec<KaniVerificationSpecification>>,
    outcome: FakeKaniOutcome,
}

impl RecordingKaniRunner {
    fn new(outcome: FakeKaniOutcome) -> Self {
        Self {
            recorded_specifications: RefCell::new(Vec::new()),
            outcome,
        }
    }
}

impl KaniRunner for RecordingKaniRunner {
    fn run_kani(&self, specification: &KaniVerificationSpecification) -> Result<()> {
        self.recorded_specifications
            .borrow_mut()
            .push(specification.clone());

        match self.outcome {
            FakeKaniOutcome::Success => Ok(()),
            FakeKaniOutcome::ExitCode(exit_code) => Err(XtaskError::KaniVerificationFailed {
                package_name: specification.package_name.clone(),
                failure_status: ProcessFailureStatus::ExitedWithCode(exit_code),
            }),
            FakeKaniOutcome::Signal(signal_number) => Err(XtaskError::KaniVerificationFailed {
                package_name: specification.package_name.clone(),
                failure_status: ProcessFailureStatus::TerminatedBySignal(signal_number),
            }),
            FakeKaniOutcome::SpawnNotFound => Err(XtaskError::CommandSpawnFailed {
                program: String::from("cargo"),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "cargo binary missing"),
            }),
        }
    }
}

// spec: docs/development/testing.md §3.5
// spec: architecture.md §1
#[test]
fn parse_command_accepts_verify_kani_invocation() {
    let parsed_from_slice: Result<XtaskCommand> = parse_command(["verify-kani"]);
    assert_eq!(
        parsed_from_slice.expect("verify-kani invocation must parse"),
        XtaskCommand::VerifyKani
    );

    let owned_arguments = vec![String::from("verify-kani")];
    let parsed_from_owned =
        parse_command(owned_arguments).expect("owned verify-kani arguments must parse");
    assert_eq!(parsed_from_owned, XtaskCommand::VerifyKani);
}

// spec: docs/development/testing.md §3.5
// spec: architecture.md §1
#[rstest]
#[case::release_flag(&["verify-kani", "--release"][..], "--release")]
#[case::extra_flag(&["verify-kani", "--extra"][..], "--extra")]
#[case::unexpected_package_argument(
    &["verify-kani", "mado-ebpf-common"][..],
    "mado-ebpf-common"
)]
fn parse_command_rejects_extra_arguments_for_verify_kani(
    #[case] arguments: &[&str],
    #[case] expected_flag: &str,
) {
    let error = parse_command(arguments.iter().copied())
        .expect_err("extra arguments for verify-kani must fail closed with UnknownFlag");
    assert!(matches!(
        error,
        XtaskError::UnknownFlag { ref flag } if flag == expected_flag
    ));
    assert_implements_std_error(&error);
}

// spec: architecture.md §1
#[test]
fn verify_kani_command_supports_copy_and_hash_in_command_set() {
    let original_command = XtaskCommand::VerifyKani;
    let copied_command = original_command;
    assert_eq!(copied_command, original_command);

    let commands: HashSet<XtaskCommand> = [
        XtaskCommand::VerifyKani,
        XtaskCommand::BuildEbpf {
            profile: BuildProfile::Debug,
        },
        XtaskCommand::BuildEbpf {
            profile: BuildProfile::Release,
        },
    ]
    .into_iter()
    .collect();
    assert_eq!(commands.len(), 3);
    assert!(commands.contains(&XtaskCommand::VerifyKani));
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::ebpf_common("mado-ebpf-common")]
#[case::xtask_crate("xtask")]
fn cargo_package_name_accepts_valid_names_via_try_from_and_from_str(#[case] raw_name: &str) {
    let from_try =
        CargoPackageName::try_from(raw_name).expect("valid package name must pass TryFrom");
    let from_parse = raw_name
        .parse::<CargoPackageName>()
        .expect("valid package name must pass FromStr");

    assert_eq!(from_try, from_parse);
    assert_eq!(from_try.as_ref(), raw_name);
    assert_eq!(from_try.to_string(), raw_name);
    assert_eq!(from_parse.as_ref(), raw_name);
    assert_eq!(from_parse.to_string(), raw_name);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::empty("", CargoPackageNameErrorKind::Empty)]
#[case::single_space(" ", CargoPackageNameErrorKind::ContainsWhitespace)]
#[case::embedded_space("mado ebpf", CargoPackageNameErrorKind::ContainsWhitespace)]
#[case::embedded_tab("mado\tebpf", CargoPackageNameErrorKind::ContainsWhitespace)]
#[case::embedded_newline("mado\nebpf", CargoPackageNameErrorKind::ContainsWhitespace)]
#[case::leading_space(" mado", CargoPackageNameErrorKind::ContainsWhitespace)]
#[case::trailing_space("mado ", CargoPackageNameErrorKind::ContainsWhitespace)]
#[case::single_dash("-", CargoPackageNameErrorKind::StartsWithDash)]
#[case::short_flag("-p", CargoPackageNameErrorKind::StartsWithDash)]
#[case::long_flag("--locked", CargoPackageNameErrorKind::StartsWithDash)]
#[case::leading_dash_before_name("-mado-ebpf-common", CargoPackageNameErrorKind::StartsWithDash)]
fn cargo_package_name_rejects_invalid_names_via_try_from_and_from_str(
    #[case] raw_name: &str,
    #[case] expected_reason: CargoPackageNameErrorKind,
) {
    let try_from_error = CargoPackageName::try_from(raw_name)
        .expect_err("invalid package name must fail closed in TryFrom");
    assert!(matches!(
        try_from_error,
        XtaskError::InvalidCargoPackageName { reason } if reason == expected_reason
    ));
    assert_implements_std_error(&try_from_error);

    let parse_error = raw_name
        .parse::<CargoPackageName>()
        .expect_err("invalid package name must fail closed in FromStr");
    assert!(matches!(
        parse_error,
        XtaskError::InvalidCargoPackageName { reason } if reason == expected_reason
    ));
    assert_implements_std_error(&parse_error);
}

// spec: docs/development/testing.md §3.5
#[test]
fn cargo_package_name_error_kind_has_distinct_display_and_error_contracts() {
    let kinds = [
        CargoPackageNameErrorKind::Empty,
        CargoPackageNameErrorKind::ContainsWhitespace,
        CargoPackageNameErrorKind::StartsWithDash,
    ];

    let mut rendered_messages = HashSet::new();
    for kind in kinds {
        let copied_kind = kind;
        assert_eq!(copied_kind, kind);

        let message = kind.to_string();
        assert!(!message.trim().is_empty());
        assert!(rendered_messages.insert(message));

        let error = XtaskError::InvalidCargoPackageName { reason: kind };
        assert_implements_std_error(&error);
    }
    assert_eq!(rendered_messages.len(), kinds.len());
}

// spec: docs/development/testing.md §3.5
#[cfg(unix)]
#[rstest]
#[case::exit_code_one(
    1 << 8,
    ProcessFailureStatus::ExitedWithCode(NonZeroI32::new(1).expect("1 is non-zero"))
)]
#[case::exit_code_one_hundred_one(
    101 << 8,
    ProcessFailureStatus::ExitedWithCode(NonZeroI32::new(101).expect("101 is non-zero"))
)]
#[case::terminated_by_sigkill(9, ProcessFailureStatus::TerminatedBySignal(Some(9)))]
fn process_failure_status_converts_non_success_unix_exit_statuses(
    #[case] raw_wait_status: i32,
    #[case] expected_status: ProcessFailureStatus,
) {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    let exit_status = ExitStatus::from_raw(raw_wait_status);
    let failure_status = ProcessFailureStatus::try_from(exit_status)
        .expect("non-success Unix ExitStatus must convert to ProcessFailureStatus");
    let copied_status = failure_status;
    assert_eq!(copied_status, expected_status);
}

// spec: docs/development/testing.md §3.5
#[cfg(unix)]
#[test]
fn process_failure_status_rejects_zero_unix_exit_status() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    let success_status = ExitStatus::from_raw(0);
    assert!(ProcessFailureStatus::try_from(success_status).is_err());
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::exit_code_one(
    ProcessFailureStatus::ExitedWithCode(NonZeroI32::new(1).expect("1 is non-zero")),
    "1"
)]
#[case::exit_code_one_hundred_one(
    ProcessFailureStatus::ExitedWithCode(NonZeroI32::new(101).expect("101 is non-zero")),
    "101"
)]
#[case::terminated_by_sigkill(ProcessFailureStatus::TerminatedBySignal(Some(9)), "9")]
fn process_failure_status_display_includes_code_or_signal(
    #[case] failure_status: ProcessFailureStatus,
    #[case] expected_substring: &str,
) {
    let rendered = failure_status.to_string();
    assert!(!rendered.trim().is_empty());
    assert!(
        rendered.contains(expected_substring),
        "expected `{rendered}` to contain `{expected_substring}`"
    );
}

// spec: docs/development/testing.md §3.5
#[test]
fn process_failure_status_display_describes_signal_termination() {
    let known_signal = ProcessFailureStatus::TerminatedBySignal(Some(9)).to_string();
    assert!(
        known_signal.to_ascii_lowercase().contains("signal"),
        "expected `{known_signal}` to mention signal termination"
    );

    let unknown_signal = ProcessFailureStatus::TerminatedBySignal(None).to_string();
    assert!(!unknown_signal.trim().is_empty());
    assert!(
        unknown_signal.to_ascii_lowercase().contains("signal"),
        "expected `{unknown_signal}` to mention signal termination"
    );
}

// spec: docs/development/testing.md §3.5
// spec: architecture.md §1
#[rstest]
#[case::absolute_workspace_root("/workspace/mado")]
#[case::relative_workspace_root("mado")]
fn kani_verification_specification_builds_locked_package_arguments(
    #[case] workspace_root_text: &str,
) {
    let workspace_root = Path::new(workspace_root_text);
    let package_name = CargoPackageName::try_from("mado-ebpf-common")
        .expect("mado-ebpf-common is a valid package name");
    let specification = KaniVerificationSpecification::new(workspace_root, package_name.clone());

    assert_eq!(
        specification.working_directory,
        PathBuf::from(workspace_root)
    );
    assert_eq!(specification.package_name, package_name);

    let expected_arguments = vec![
        OsString::from("kani"),
        OsString::from("--locked"),
        OsString::from("-p"),
        OsString::from("mado-ebpf-common"),
    ];
    let arguments = specification.cargo_kani_arguments();
    assert_eq!(arguments.len(), 4);
    assert_eq!(arguments, expected_arguments);
    assert!(arguments.iter().any(|argument| argument == "--locked"));
}

// spec: docs/development/testing.md §3.5
// spec: architecture.md §1
#[test]
fn verify_kani_with_runner_invokes_locked_ebpf_common_specification_once() {
    let workspace_root = Path::new("/workspace/mado");
    let runner = RecordingKaniRunner::new(FakeKaniOutcome::Success);

    verify_kani_with_runner(workspace_root, &runner)
        .expect("successful runner invocation must return Ok(())");

    let recorded_specifications = runner.recorded_specifications.borrow();
    assert_eq!(recorded_specifications.len(), 1);

    let specification = recorded_specifications
        .first()
        .expect("one Kani specification must be recorded");
    assert_eq!(
        specification.working_directory,
        PathBuf::from(workspace_root)
    );
    assert_eq!(specification.package_name.as_ref(), "mado-ebpf-common");
    assert_eq!(
        specification.cargo_kani_arguments(),
        vec![
            OsString::from("kani"),
            OsString::from("--locked"),
            OsString::from("-p"),
            OsString::from("mado-ebpf-common"),
        ]
    );
}

// spec: docs/development/testing.md §3.5
#[test]
fn verify_kani_with_runner_propagates_non_zero_exit_code_failure() {
    let expected_exit_code = NonZeroI32::new(1).expect("1 is non-zero");
    let runner = RecordingKaniRunner::new(FakeKaniOutcome::ExitCode(expected_exit_code));

    let error = verify_kani_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("non-zero Kani exit code must propagate as KaniVerificationFailed");

    assert_eq!(runner.recorded_specifications.borrow().len(), 1);
    assert!(matches!(
        error,
        XtaskError::KaniVerificationFailed {
            ref package_name,
            failure_status: ProcessFailureStatus::ExitedWithCode(exit_code),
        } if package_name.as_ref() == "mado-ebpf-common" && exit_code == expected_exit_code
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[test]
fn verify_kani_with_runner_propagates_signal_termination_failure() {
    let runner = RecordingKaniRunner::new(FakeKaniOutcome::Signal(Some(15)));

    let error = verify_kani_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("signal termination must propagate as KaniVerificationFailed");

    assert_eq!(runner.recorded_specifications.borrow().len(), 1);
    assert!(matches!(
        error,
        XtaskError::KaniVerificationFailed {
            ref package_name,
            failure_status: ProcessFailureStatus::TerminatedBySignal(Some(15)),
        } if package_name.as_ref() == "mado-ebpf-common"
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[test]
fn verify_kani_with_runner_propagates_command_spawn_failure() {
    let runner = RecordingKaniRunner::new(FakeKaniOutcome::SpawnNotFound);

    let error = verify_kani_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("spawn failure must propagate as CommandSpawnFailed");

    assert_eq!(runner.recorded_specifications.borrow().len(), 1);
    assert!(matches!(
        error,
        XtaskError::CommandSpawnFailed { ref program, .. } if program == "cargo"
    ));
    assert!(error.source().is_some());
    assert_implements_std_error(&error);
}
