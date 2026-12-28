//! Contract tests for the `xtask verify-tla` command, validated TLA+
//! specification types, process exit statuses, and hermetic Docker runner
//! boundary (`spec: docs/development/testing.md §3.5`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::error::Error as _;
use std::ffi::OsString;
use std::num::NonZeroI32;
use std::path::{Path, PathBuf};

use rstest::rstest;
use xtask::{
    BuildProfile, ExpectedTlaViolation, ProcessFailureStatus, Result, TlaInvariantName,
    TlaModelCheckSpecification, TlaProcessExitStatus, TlaProcessOutput, TlaRunner,
    TlaSpecificationErrorKind, TlaWorkspaceRootErrorKind, XtaskCommand, XtaskError, parse_command,
    verify_tla_with_runner,
};

const EXPECTED_TLC_SAFETY_VIOLATION_EXIT_CODE: i32 = 12;
const EXPECTED_SMOKE_MODULE_FILE_NAME: &str = "SmokeCounter.tla";
const EXPECTED_SMOKE_PASS_CONFIGURATION_FILE_NAME: &str = "SmokeCounterPass.cfg";
const EXPECTED_SMOKE_FAILURE_CONFIGURATION_FILE_NAME: &str = "SmokeCounterFail.cfg";
const EXPECTED_SMOKE_INVARIANT_NAME: &str = "IntentionalViolation";
const EXPECTED_IMAGE_TAG: &str = "mado-tla-tools:v1.7.4";

const fn check_const_tlc_exit_code(violation: &ExpectedTlaViolation) -> NonZeroI32 {
    violation.tlc_exit_code()
}

#[expect(
    clippy::expect_used,
    reason = "integration test helper fails loudly if given zero"
)]
fn non_zero_code(code: i32) -> NonZeroI32 {
    NonZeroI32::new(code).expect("test exit code must be non-zero")
}

fn assert_implements_std_error(error: &dyn std::error::Error) {
    assert!(!error.to_string().trim().is_empty());
}

#[expect(
    clippy::expect_used,
    reason = "integration test helper requires valid smoke invariant literal"
)]
fn default_expected_violation() -> ExpectedTlaViolation {
    let invariant_name = TlaInvariantName::try_from(EXPECTED_SMOKE_INVARIANT_NAME)
        .expect("default smoke invariant name must be valid");
    ExpectedTlaViolation::SafetyInvariant { invariant_name }
}

fn process_output(
    exit_status: TlaProcessExitStatus,
    stdout: &str,
    stderr: &str,
) -> TlaProcessOutput {
    TlaProcessOutput {
        exit_status,
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
    }
}

fn expected_build_arguments(workspace_root: &Path) -> Vec<OsString> {
    let formal_directory = workspace_root.join("formal");
    let dockerfile_path = formal_directory.join("Dockerfile.tla");
    vec![
        OsString::from("build"),
        OsString::from("-f"),
        dockerfile_path.into_os_string(),
        OsString::from("-t"),
        OsString::from(EXPECTED_IMAGE_TAG),
        formal_directory.into_os_string(),
    ]
}

fn expected_run_arguments(
    workspace_root: &Path,
    metadata_directory: &str,
    configuration_file_name: &str,
    module_file_name: &str,
) -> Vec<OsString> {
    let formal_directory = workspace_root.join("formal");
    let bind_mount = format!("{}:/formal:ro", formal_directory.display());
    vec![
        OsString::from("run"),
        OsString::from("--rm"),
        OsString::from("--read-only"),
        OsString::from("--tmpfs"),
        OsString::from("/tmp:rw,noexec,nosuid,size=64m"),
        OsString::from("-v"),
        OsString::from(bind_mount),
        OsString::from("-w"),
        OsString::from("/formal/smoke"),
        OsString::from(EXPECTED_IMAGE_TAG),
        OsString::from("-workers"),
        OsString::from("1"),
        OsString::from("-cleanup"),
        OsString::from("-checkpoint"),
        OsString::from("0"),
        OsString::from("-metadir"),
        OsString::from(metadata_directory),
        OsString::from("-config"),
        OsString::from(configuration_file_name),
        OsString::from(module_file_name),
    ]
}

fn assert_hardened_tlc_run_arguments(arguments: &[OsString], expected_metadata_directory: &str) {
    assert!(arguments.iter().any(|argument| argument == "--read-only"));
    assert!(
        arguments
            .iter()
            .any(|argument| argument.to_string_lossy().ends_with(":/formal:ro"))
    );
    assert!(arguments.windows(2).any(|window| {
        window
            == [
                OsString::from("--tmpfs"),
                OsString::from("/tmp:rw,noexec,nosuid,size=64m"),
            ]
    }));
    assert!(arguments.windows(2).any(|window| {
        window
            == [
                OsString::from("-metadir"),
                OsString::from(expected_metadata_directory),
            ]
    }));
    assert!(
        arguments
            .windows(2)
            .any(|window| window == [OsString::from("-workers"), OsString::from("1")])
    );
    assert!(arguments.iter().any(|argument| argument == "-cleanup"));
    assert!(
        arguments
            .windows(2)
            .any(|window| window == [OsString::from("-checkpoint"), OsString::from("0")])
    );
    assert!(
        !arguments.iter().any(|argument| argument == "-deadlock"),
        "TLC arguments must not pass `-deadlock`"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedInvocation {
    arguments: Vec<OsString>,
    working_directory: PathBuf,
}

struct ScriptedTlaRunner {
    recorded_invocations: RefCell<Vec<RecordedInvocation>>,
    scripted_outcomes: RefCell<VecDeque<std::io::Result<TlaProcessOutput>>>,
}

impl ScriptedTlaRunner {
    fn new(outcomes: Vec<std::io::Result<TlaProcessOutput>>) -> Self {
        Self {
            recorded_invocations: RefCell::new(Vec::new()),
            scripted_outcomes: RefCell::new(outcomes.into_iter().collect()),
        }
    }

    fn recorded_invocations(&self) -> Vec<RecordedInvocation> {
        self.recorded_invocations.borrow().clone()
    }
}

impl TlaRunner for ScriptedTlaRunner {
    #[expect(
        clippy::expect_used,
        reason = "fake test runner fails loudly on unexpected extra docker calls"
    )]
    fn run_docker(
        &self,
        arguments: &[OsString],
        working_directory: &Path,
    ) -> std::io::Result<TlaProcessOutput> {
        self.recorded_invocations
            .borrow_mut()
            .push(RecordedInvocation {
                arguments: arguments.to_vec(),
                working_directory: working_directory.to_path_buf(),
            });

        self.scripted_outcomes
            .borrow_mut()
            .pop_front()
            .expect("scripted TLA+ runner received an unexpected extra docker invocation")
    }
}

fn docker_not_found_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, "docker binary missing")
}

// spec: docs/development/testing.md §3.5
#[test]
fn parse_command_accepts_verify_tla_invocation() {
    let parsed_from_slice: Result<XtaskCommand> = parse_command(["verify-tla"]);
    assert_eq!(
        parsed_from_slice.expect("verify-tla invocation must parse"),
        XtaskCommand::VerifyTla
    );

    let owned_arguments = vec![String::from("verify-tla")];
    let parsed_from_owned =
        parse_command(owned_arguments).expect("owned verify-tla arguments must parse");
    assert_eq!(parsed_from_owned, XtaskCommand::VerifyTla);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::release_flag(&["verify-tla", "--release"][..], "--release")]
#[case::extra_flag(&["verify-tla", "--extra"][..], "--extra")]
#[case::unexpected_module_argument(
    &["verify-tla", "SmokeCounter.tla"][..],
    "SmokeCounter.tla"
)]
fn parse_command_rejects_extra_arguments_for_verify_tla(
    #[case] arguments: &[&str],
    #[case] expected_flag: &str,
) {
    let error = parse_command(arguments.iter().copied())
        .expect_err("extra arguments for verify-tla must fail closed with UnknownFlag");
    assert!(matches!(
        error,
        XtaskError::UnknownFlag { ref flag } if flag == expected_flag
    ));
    assert_implements_std_error(&error);
}

#[test]
fn verify_tla_command_supports_copy_and_hash_in_command_set() {
    let original_command = XtaskCommand::VerifyTla;
    let copied_command = original_command;
    assert_eq!(copied_command, original_command);

    let commands: HashSet<XtaskCommand> = [
        XtaskCommand::VerifyTla,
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
    assert_eq!(commands.len(), 4);
    assert!(commands.contains(&XtaskCommand::VerifyTla));
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::intentional_violation("IntentionalViolation")]
#[case::safety_property("Safety_Property_1")]
fn tla_invariant_name_accepts_valid_names_via_try_from_and_from_str(#[case] raw_name: &str) {
    let from_try =
        TlaInvariantName::try_from(raw_name).expect("valid invariant name must pass TryFrom");
    let from_parse = raw_name
        .parse::<TlaInvariantName>()
        .expect("valid invariant name must pass FromStr");

    assert_eq!(from_try, from_parse);
    assert_eq!(from_try.as_ref(), raw_name);
    assert_eq!(from_try.to_string(), raw_name);
    assert_eq!(from_parse.as_ref(), raw_name);
    assert_eq!(from_parse.to_string(), raw_name);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::empty("", TlaSpecificationErrorKind::EmptyExpectedInvariantName)]
#[case::single_space(" ", TlaSpecificationErrorKind::InvalidExpectedInvariantName)]
#[case::embedded_space("foo bar", TlaSpecificationErrorKind::InvalidExpectedInvariantName)]
#[case::embedded_tab("foo\tbar", TlaSpecificationErrorKind::InvalidExpectedInvariantName)]
#[case::embedded_newline("foo\nbar", TlaSpecificationErrorKind::InvalidExpectedInvariantName)]
#[case::leading_space(" foo", TlaSpecificationErrorKind::InvalidExpectedInvariantName)]
#[case::trailing_space("foo ", TlaSpecificationErrorKind::InvalidExpectedInvariantName)]
fn tla_invariant_name_rejects_invalid_names_via_try_from_and_from_str(
    #[case] raw_name: &str,
    #[case] expected_reason: TlaSpecificationErrorKind,
) {
    let try_from_error = TlaInvariantName::try_from(raw_name)
        .expect_err("invalid invariant name must fail closed in TryFrom");
    assert!(matches!(
        try_from_error,
        XtaskError::InvalidTlaSpecification { reason } if reason == expected_reason
    ));
    assert_implements_std_error(&try_from_error);

    let parse_error = raw_name
        .parse::<TlaInvariantName>()
        .expect_err("invalid invariant name must fail closed in FromStr");
    assert!(matches!(
        parse_error,
        XtaskError::InvalidTlaSpecification { reason } if reason == expected_reason
    ));
    assert_implements_std_error(&parse_error);
}

// spec: docs/development/testing.md §3.5
#[test]
fn expected_tla_violation_reports_tlc_exit_code_and_error_line() {
    let expected_violation = default_expected_violation();
    let expected_code = non_zero_code(EXPECTED_TLC_SAFETY_VIOLATION_EXIT_CODE);

    assert_eq!(expected_violation.tlc_exit_code(), expected_code);
    assert_eq!(
        check_const_tlc_exit_code(&expected_violation),
        expected_code
    );
    assert_eq!(
        expected_violation.expected_error_line(),
        "Error: Invariant IntentionalViolation is violated."
    );
}

// spec: docs/development/testing.md §3.5
#[test]
fn tla_specification_error_kind_has_distinct_display_and_error_contracts() {
    let kinds = [
        TlaSpecificationErrorKind::EmptyModuleFileName,
        TlaSpecificationErrorKind::EmptyPassConfigurationFileName,
        TlaSpecificationErrorKind::EmptyExpectedFailureConfigurationFileName,
        TlaSpecificationErrorKind::IdenticalPassAndFailureConfigurationNames,
        TlaSpecificationErrorKind::InvalidFileNamePathSeparator,
        TlaSpecificationErrorKind::CurrentDirectoryFileName,
        TlaSpecificationErrorKind::FileNameStartsWithDash,
        TlaSpecificationErrorKind::FileNameContainsWhitespace,
        TlaSpecificationErrorKind::FileNameContainsControlCharacter,
        TlaSpecificationErrorKind::EmptyExpectedInvariantName,
        TlaSpecificationErrorKind::InvalidExpectedInvariantName,
    ];

    let mut rendered_messages = HashSet::new();
    for kind in kinds {
        let copied_kind = kind;
        assert_eq!(copied_kind, kind);

        let message = kind.to_string();
        assert!(!message.trim().is_empty());
        assert!(rendered_messages.insert(message));

        let error = XtaskError::InvalidTlaSpecification { reason: kind };
        assert_implements_std_error(&error);
    }
    assert_eq!(rendered_messages.len(), kinds.len());
}

// spec: docs/development/testing.md §3.5
#[test]
fn tla_workspace_root_error_kind_has_distinct_display_and_error_contracts() {
    let kinds = [
        TlaWorkspaceRootErrorKind::NotAbsolute,
        TlaWorkspaceRootErrorKind::ContainsColon,
    ];

    let mut rendered_messages = HashSet::new();
    for kind in kinds {
        let copied_kind = kind;
        assert_eq!(copied_kind, kind);

        let message = kind.to_string();
        assert!(!message.trim().is_empty());
        assert!(rendered_messages.insert(message));

        let error = XtaskError::InvalidTlaWorkspaceRoot {
            path: PathBuf::from("mado"),
            reason: kind,
        };
        assert_implements_std_error(&error);
    }
    assert_eq!(rendered_messages.len(), kinds.len());
}

// spec: docs/development/testing.md §3.5
#[test]
fn tla_model_check_specification_default_builds_expected_docker_arguments() {
    let workspace_root = Path::new("/workspace/mado");
    let specification = TlaModelCheckSpecification::default();

    let build_arguments = specification.docker_build_arguments(workspace_root);
    assert_eq!(build_arguments, expected_build_arguments(workspace_root));

    let pass_arguments = specification
        .docker_run_pass_arguments(workspace_root)
        .expect("absolute colon-free workspace root must produce pass docker arguments");
    assert_eq!(
        pass_arguments,
        expected_run_arguments(
            workspace_root,
            "/tmp/tlc-pass",
            EXPECTED_SMOKE_PASS_CONFIGURATION_FILE_NAME,
            EXPECTED_SMOKE_MODULE_FILE_NAME,
        )
    );
    assert_hardened_tlc_run_arguments(&pass_arguments, "/tmp/tlc-pass");

    let expected_failure_arguments = specification
        .docker_run_expected_failure_arguments(workspace_root)
        .expect("absolute colon-free workspace root must produce fail docker arguments");
    assert_eq!(
        expected_failure_arguments,
        expected_run_arguments(
            workspace_root,
            "/tmp/tlc-fail",
            EXPECTED_SMOKE_FAILURE_CONFIGURATION_FILE_NAME,
            EXPECTED_SMOKE_MODULE_FILE_NAME,
        )
    );
    assert_hardened_tlc_run_arguments(&expected_failure_arguments, "/tmp/tlc-fail");
}

// spec: docs/development/testing.md §3.5
#[test]
fn tla_model_check_specification_allows_relative_root_for_build_only() {
    let workspace_root = Path::new("mado");
    let specification = TlaModelCheckSpecification::default();

    assert_eq!(
        specification.docker_build_arguments(workspace_root),
        expected_build_arguments(workspace_root)
    );
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::relative_workspace_root("mado", TlaWorkspaceRootErrorKind::NotAbsolute)]
#[case::colon_in_workspace_root("/workspace/ma:do", TlaWorkspaceRootErrorKind::ContainsColon)]
fn tla_model_check_specification_rejects_invalid_workspace_root_for_run_arguments(
    #[case] workspace_root_text: &str,
    #[case] expected_reason: TlaWorkspaceRootErrorKind,
) {
    let workspace_root = Path::new(workspace_root_text);
    let specification = TlaModelCheckSpecification::default();

    let pass_error = specification
        .docker_run_pass_arguments(workspace_root)
        .expect_err("invalid workspace root must fail closed for pass arguments");
    assert!(matches!(
        pass_error,
        XtaskError::InvalidTlaWorkspaceRoot { ref path, reason }
            if path == workspace_root && reason == expected_reason
    ));
    assert_implements_std_error(&pass_error);

    let expected_failure_error = specification
        .docker_run_expected_failure_arguments(workspace_root)
        .expect_err("invalid workspace root must fail closed for expected-failure arguments");
    assert!(matches!(
        expected_failure_error,
        XtaskError::InvalidTlaWorkspaceRoot { ref path, reason }
            if path == workspace_root && reason == expected_reason
    ));
    assert_implements_std_error(&expected_failure_error);
}

// spec: docs/development/testing.md §3.5
#[test]
fn tla_model_check_specification_new_builds_custom_docker_arguments() {
    let workspace_root = Path::new("/workspace/mado");
    let custom_invariant = TlaInvariantName::try_from("CustomSafetyViolation")
        .expect("custom invariant name must be valid");
    let expected_violation = ExpectedTlaViolation::SafetyInvariant {
        invariant_name: custom_invariant,
    };

    let specification = TlaModelCheckSpecification::new(
        "CustomModel.tla",
        "CustomPass.cfg",
        "CustomFail.cfg",
        expected_violation,
    )
    .expect("valid custom specification must succeed");

    assert_eq!(
        specification.docker_build_arguments(workspace_root),
        expected_build_arguments(workspace_root)
    );
    assert_eq!(
        specification
            .docker_run_pass_arguments(workspace_root)
            .expect("absolute colon-free workspace root must produce pass docker arguments"),
        expected_run_arguments(
            workspace_root,
            "/tmp/tlc-pass",
            "CustomPass.cfg",
            "CustomModel.tla",
        )
    );
    assert_eq!(
        specification
            .docker_run_expected_failure_arguments(workspace_root)
            .expect("absolute colon-free workspace root must produce fail docker arguments"),
        expected_run_arguments(
            workspace_root,
            "/tmp/tlc-fail",
            "CustomFail.cfg",
            "CustomModel.tla",
        )
    );
}

// spec: docs/development/testing.md §3.5
#[test]
fn tla_model_check_specification_new_accepts_double_dots_within_file_name() {
    let workspace_root = Path::new("/workspace/mado");
    let specification = TlaModelCheckSpecification::new(
        "Model..v2.tla",
        "Pass.cfg",
        "Fail.cfg",
        default_expected_violation(),
    )
    .expect("double dots inside a valid file name must be accepted");

    assert_eq!(
        specification
            .docker_run_pass_arguments(workspace_root)
            .expect("absolute colon-free workspace root must produce pass docker arguments"),
        expected_run_arguments(workspace_root, "/tmp/tlc-pass", "Pass.cfg", "Model..v2.tla")
    );
    assert_eq!(
        specification
            .docker_run_expected_failure_arguments(workspace_root)
            .expect("absolute colon-free workspace root must produce fail docker arguments"),
        expected_run_arguments(workspace_root, "/tmp/tlc-fail", "Fail.cfg", "Model..v2.tla")
    );
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::empty_module_name(
    "",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::EmptyModuleFileName
)]
#[case::empty_pass_configuration_name(
    "Model.tla",
    "",
    "Fail.cfg",
    TlaSpecificationErrorKind::EmptyPassConfigurationFileName
)]
#[case::empty_expected_failure_configuration_name(
    "Model.tla",
    "Pass.cfg",
    "",
    TlaSpecificationErrorKind::EmptyExpectedFailureConfigurationFileName
)]
#[case::identical_pass_and_failure_configuration_names(
    "Model.tla",
    "Same.cfg",
    "Same.cfg",
    TlaSpecificationErrorKind::IdenticalPassAndFailureConfigurationNames
)]
#[case::module_name_with_forward_slash(
    "nested/Model.tla",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::module_name_with_backslash(
    "nested\\Model.tla",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::module_name_with_parent_traversal(
    "..",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::pass_configuration_with_forward_slash(
    "Model.tla",
    "nested/Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::pass_configuration_with_backslash(
    "Model.tla",
    "nested\\Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::pass_configuration_with_parent_traversal(
    "Model.tla",
    "..",
    "Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::failure_configuration_with_forward_slash(
    "Model.tla",
    "Pass.cfg",
    "nested/Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::failure_configuration_with_backslash(
    "Model.tla",
    "Pass.cfg",
    "nested\\Fail.cfg",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::failure_configuration_with_parent_traversal(
    "Model.tla",
    "Pass.cfg",
    "..",
    TlaSpecificationErrorKind::InvalidFileNamePathSeparator
)]
#[case::module_name_current_directory(
    ".",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::CurrentDirectoryFileName
)]
#[case::pass_configuration_current_directory(
    "Model.tla",
    ".",
    "Fail.cfg",
    TlaSpecificationErrorKind::CurrentDirectoryFileName
)]
#[case::failure_configuration_current_directory(
    "Model.tla",
    "Pass.cfg",
    ".",
    TlaSpecificationErrorKind::CurrentDirectoryFileName
)]
#[case::module_name_starts_with_dash_deadlock(
    "-deadlock",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::FileNameStartsWithDash
)]
#[case::pass_configuration_starts_with_dash_config(
    "Model.tla",
    "-config",
    "Fail.cfg",
    TlaSpecificationErrorKind::FileNameStartsWithDash
)]
#[case::failure_configuration_starts_with_dash_deadlock(
    "Model.tla",
    "Pass.cfg",
    "-deadlock",
    TlaSpecificationErrorKind::FileNameStartsWithDash
)]
#[case::module_name_contains_space(
    "Model Name.tla",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::FileNameContainsWhitespace
)]
#[case::pass_configuration_contains_tab(
    "Model.tla",
    "Pass\tCfg.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::FileNameContainsWhitespace
)]
#[case::failure_configuration_contains_space(
    "Model.tla",
    "Pass.cfg",
    "Fail Name.cfg",
    TlaSpecificationErrorKind::FileNameContainsWhitespace
)]
#[case::module_name_contains_nul(
    "Model\0.tla",
    "Pass.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::FileNameContainsControlCharacter
)]
#[case::pass_configuration_contains_nul(
    "Model.tla",
    "Pass\0.cfg",
    "Fail.cfg",
    TlaSpecificationErrorKind::FileNameContainsControlCharacter
)]
#[case::failure_configuration_contains_escape(
    "Model.tla",
    "Pass.cfg",
    "Fail\x1b.cfg",
    TlaSpecificationErrorKind::FileNameContainsControlCharacter
)]
fn tla_model_check_specification_new_rejects_invalid_inputs(
    #[case] module_file_name: &str,
    #[case] pass_configuration_file_name: &str,
    #[case] expected_failure_configuration_file_name: &str,
    #[case] expected_reason: TlaSpecificationErrorKind,
) {
    let error = TlaModelCheckSpecification::new(
        module_file_name,
        pass_configuration_file_name,
        expected_failure_configuration_file_name,
        default_expected_violation(),
    )
    .expect_err("invalid TLA+ specification must fail closed");

    assert!(matches!(
        error,
        XtaskError::InvalidTlaSpecification { reason } if reason == expected_reason
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[cfg(unix)]
#[rstest]
#[case::exit_zero(0, TlaProcessExitStatus::Success)]
#[case::exit_twelve(
    12 << 8,
    TlaProcessExitStatus::Failed(ProcessFailureStatus::ExitedWithCode(non_zero_code(12)))
)]
#[case::terminated_by_sigkill(
    9,
    TlaProcessExitStatus::Failed(ProcessFailureStatus::TerminatedBySignal(Some(9)))
)]
fn tla_process_exit_status_converts_unix_exit_statuses(
    #[case] raw_wait_status: i32,
    #[case] expected_status: TlaProcessExitStatus,
) {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    let converted = TlaProcessExitStatus::from(ExitStatus::from_raw(raw_wait_status));
    let copied = converted;
    assert_eq!(copied, expected_status);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::violation_line_in_stdout("Error: Invariant IntentionalViolation is violated.\n", "")]
#[case::violation_line_in_stdout_with_crlf(
    "Error: Invariant IntentionalViolation is violated.\r\n",
    ""
)]
#[case::violation_line_in_stderr("", "Error: Invariant IntentionalViolation is violated.\n")]
fn verify_tla_with_runner_succeeds_when_expected_violation_appears_in_single_stream(
    #[case] failure_stdout: &str,
    #[case] failure_stderr: &str,
) {
    let workspace_root = Path::new("/workspace/mado");
    let specification = TlaModelCheckSpecification::default();
    let runner = ScriptedTlaRunner::new(vec![
        Ok(process_output(TlaProcessExitStatus::Success, "built", "")),
        Ok(process_output(
            TlaProcessExitStatus::Success,
            "Model checking completed. No error has been found.",
            "",
        )),
        Ok(process_output(
            TlaProcessExitStatus::Failed(ProcessFailureStatus::ExitedWithCode(non_zero_code(
                EXPECTED_TLC_SAFETY_VIOLATION_EXIT_CODE,
            ))),
            failure_stdout,
            failure_stderr,
        )),
    ]);

    verify_tla_with_runner(workspace_root, &runner)
        .expect("matching build, pass, and expected-failure runs must succeed");

    let recorded = runner.recorded_invocations();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        recorded,
        vec![
            RecordedInvocation {
                arguments: specification.docker_build_arguments(workspace_root),
                working_directory: workspace_root.to_path_buf(),
            },
            RecordedInvocation {
                arguments: specification
                    .docker_run_pass_arguments(workspace_root)
                    .expect("absolute colon-free workspace root must produce pass arguments"),
                working_directory: workspace_root.to_path_buf(),
            },
            RecordedInvocation {
                arguments: specification
                    .docker_run_expected_failure_arguments(workspace_root)
                    .expect("absolute colon-free workspace root must produce fail arguments"),
                working_directory: workspace_root.to_path_buf(),
            },
        ]
    );
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::relative_workspace_root("mado", TlaWorkspaceRootErrorKind::NotAbsolute)]
#[case::colon_in_workspace_root("/workspace/ma:do", TlaWorkspaceRootErrorKind::ContainsColon)]
fn verify_tla_with_runner_rejects_invalid_workspace_root_before_invoking_docker(
    #[case] workspace_root_text: &str,
    #[case] expected_reason: TlaWorkspaceRootErrorKind,
) {
    let workspace_root = Path::new(workspace_root_text);
    let runner = ScriptedTlaRunner::new(Vec::new());

    let error = verify_tla_with_runner(workspace_root, &runner)
        .expect_err("invalid workspace root must fail closed before running docker");

    assert!(runner.recorded_invocations().is_empty());
    assert!(matches!(
        error,
        XtaskError::InvalidTlaWorkspaceRoot { ref path, reason }
            if path == workspace_root && reason == expected_reason
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::exit_code_one(
    ProcessFailureStatus::ExitedWithCode(non_zero_code(1)),
    "",
    "dockerfile build error"
)]
#[case::terminated_by_sigkill(
    ProcessFailureStatus::TerminatedBySignal(Some(9)),
    "killed during layer unpack",
    ""
)]
fn verify_tla_with_runner_stops_on_container_build_failure(
    #[case] expected_failure_status: ProcessFailureStatus,
    #[case] stdout: &str,
    #[case] stderr: &str,
) {
    let expected_diagnostic = if stdout.is_empty() { stderr } else { stdout };
    let runner = ScriptedTlaRunner::new(vec![Ok(process_output(
        TlaProcessExitStatus::Failed(expected_failure_status),
        stdout,
        stderr,
    ))]);

    let error = verify_tla_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("container build failure must return TlaContainerBuildFailed");

    assert_eq!(runner.recorded_invocations().len(), 1);
    assert!(matches!(
        error,
        XtaskError::TlaContainerBuildFailed {
            failure_status,
            ref output_excerpt,
        } if failure_status == expected_failure_status
            && output_excerpt.contains(expected_diagnostic)
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::exit_code_twelve(
    ProcessFailureStatus::ExitedWithCode(non_zero_code(12)),
    "Error: Invariant TypeOK is violated.",
    ""
)]
#[case::terminated_by_sigterm(
    ProcessFailureStatus::TerminatedBySignal(Some(15)),
    "",
    "terminated by host"
)]
fn verify_tla_with_runner_stops_on_pass_model_failure(
    #[case] expected_failure_status: ProcessFailureStatus,
    #[case] stdout: &str,
    #[case] stderr: &str,
) {
    let expected_diagnostic = if stdout.is_empty() { stderr } else { stdout };
    let runner = ScriptedTlaRunner::new(vec![
        Ok(process_output(TlaProcessExitStatus::Success, "built", "")),
        Ok(process_output(
            TlaProcessExitStatus::Failed(expected_failure_status),
            stdout,
            stderr,
        )),
    ]);

    let error = verify_tla_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("pass model failure must return TlaPassModelFailed");

    assert_eq!(runner.recorded_invocations().len(), 2);
    assert!(matches!(
        error,
        XtaskError::TlaPassModelFailed {
            ref module_file_name,
            ref configuration_file_name,
            failure_status,
            ref output_excerpt,
        } if module_file_name == EXPECTED_SMOKE_MODULE_FILE_NAME
            && configuration_file_name == EXPECTED_SMOKE_PASS_CONFIGURATION_FILE_NAME
            && failure_status == expected_failure_status
            && !output_excerpt.trim().is_empty()
            && output_excerpt.contains(expected_diagnostic)
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[test]
fn verify_tla_with_runner_rejects_vacuous_pass_of_expected_failure_model() {
    let expected_violation_value = default_expected_violation();
    let runner = ScriptedTlaRunner::new(vec![
        Ok(process_output(TlaProcessExitStatus::Success, "built", "")),
        Ok(process_output(TlaProcessExitStatus::Success, "pass ok", "")),
        Ok(process_output(
            TlaProcessExitStatus::Success,
            "No error has been found.",
            "",
        )),
    ]);

    let error = verify_tla_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("exit 0 on expected-failure model must fail closed");

    assert_eq!(runner.recorded_invocations().len(), 3);
    assert!(matches!(
        error,
        XtaskError::TlaExpectedViolationUnexpectedlyPassed {
            ref module_file_name,
            ref configuration_file_name,
            ref expected_violation,
        } if module_file_name == EXPECTED_SMOKE_MODULE_FILE_NAME
            && configuration_file_name == EXPECTED_SMOKE_FAILURE_CONFIGURATION_FILE_NAME
            && *expected_violation == expected_violation_value
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::exit_code_one(ProcessFailureStatus::ExitedWithCode(non_zero_code(1)))]
#[case::exit_code_eleven(ProcessFailureStatus::ExitedWithCode(non_zero_code(11)))]
#[case::exit_code_one_fifty(ProcessFailureStatus::ExitedWithCode(non_zero_code(150)))]
#[case::exit_code_one_fifty_one(ProcessFailureStatus::ExitedWithCode(non_zero_code(151)))]
#[case::terminated_by_sigkill(ProcessFailureStatus::TerminatedBySignal(Some(9)))]
#[case::terminated_by_unknown_signal(ProcessFailureStatus::TerminatedBySignal(None))]
fn verify_tla_with_runner_rejects_unexpected_exit_status_on_expected_failure_model(
    #[case] unexpected_status: ProcessFailureStatus,
) {
    let expected_violation_value = default_expected_violation();
    let runner = ScriptedTlaRunner::new(vec![
        Ok(process_output(TlaProcessExitStatus::Success, "built", "")),
        Ok(process_output(TlaProcessExitStatus::Success, "pass ok", "")),
        Ok(process_output(
            TlaProcessExitStatus::Failed(unexpected_status),
            "Error: Invariant IntentionalViolation is violated.\n",
            "",
        )),
    ]);

    let error = verify_tla_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("non-12 exit status on expected-failure model must fail closed");

    assert_eq!(runner.recorded_invocations().len(), 3);
    assert!(matches!(
        error,
        XtaskError::TlaExpectedViolationUnexpectedFailure {
            ref module_file_name,
            ref configuration_file_name,
            ref expected_violation,
            failure_status,
            ..
        } if module_file_name == EXPECTED_SMOKE_MODULE_FILE_NAME
            && configuration_file_name == EXPECTED_SMOKE_FAILURE_CONFIGURATION_FILE_NAME
            && *expected_violation == expected_violation_value
            && failure_status == unexpected_status
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::empty_output("", "")]
#[case::wrong_invariant("Error: Invariant OtherInvariant is violated.\n", "")]
#[case::truncated_prefix("Error: Invariant IntentionalViolation", "")]
#[case::truncated_suffix("", "IntentionalViolation is violated.")]
#[case::split_across_stdout_and_stderr("Error: Invariant IntentionalViolation", " is violated.")]
#[case::leading_text("prefix Error: Invariant IntentionalViolation is violated.\n", "")]
#[case::trailing_annotation("Error: Invariant IntentionalViolation is violated. (ignored)\n", "")]
#[case::leading_and_trailing_text_with_crlf(
    "note: Error: Invariant IntentionalViolation is violated. extra\r\n",
    ""
)]
fn verify_tla_with_runner_rejects_missing_wrong_or_split_violation_message(
    #[case] failure_stdout: &str,
    #[case] failure_stderr: &str,
) {
    let expected_violation_value = default_expected_violation();
    let expected_failure_status = ProcessFailureStatus::ExitedWithCode(non_zero_code(
        EXPECTED_TLC_SAFETY_VIOLATION_EXIT_CODE,
    ));
    let runner = ScriptedTlaRunner::new(vec![
        Ok(process_output(TlaProcessExitStatus::Success, "built", "")),
        Ok(process_output(TlaProcessExitStatus::Success, "pass ok", "")),
        Ok(process_output(
            TlaProcessExitStatus::Failed(expected_failure_status),
            failure_stdout,
            failure_stderr,
        )),
    ]);

    let error = verify_tla_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("exit 12 without the exact expected invariant line in one stream must fail");

    assert_eq!(runner.recorded_invocations().len(), 3);
    assert!(matches!(
        error,
        XtaskError::TlaExpectedViolationUnexpectedFailure {
            ref module_file_name,
            ref configuration_file_name,
            ref expected_violation,
            failure_status,
            ..
        } if module_file_name == EXPECTED_SMOKE_MODULE_FILE_NAME
            && configuration_file_name == EXPECTED_SMOKE_FAILURE_CONFIGURATION_FILE_NAME
            && *expected_violation == expected_violation_value
            && failure_status == expected_failure_status
    ));
    assert_implements_std_error(&error);
}

// spec: docs/development/testing.md §3.5
#[rstest]
#[case::spawn_error_on_build(1)]
#[case::spawn_error_on_pass(2)]
#[case::spawn_error_on_expected_failure(3)]
fn verify_tla_with_runner_propagates_docker_spawn_failure(#[case] fail_on_call_number: usize) {
    let mut outcomes = Vec::new();
    for call_number in 1..=fail_on_call_number {
        if call_number == fail_on_call_number {
            outcomes.push(Err(docker_not_found_error()));
        } else {
            outcomes.push(Ok(process_output(TlaProcessExitStatus::Success, "ok", "")));
        }
    }

    let runner = ScriptedTlaRunner::new(outcomes);
    let error = verify_tla_with_runner(Path::new("/workspace/mado"), &runner)
        .expect_err("docker spawn failure must propagate as CommandSpawnFailed");

    assert_eq!(runner.recorded_invocations().len(), fail_on_call_number);
    assert!(matches!(
        error,
        XtaskError::CommandSpawnFailed { ref program, .. } if program == "docker"
    ));
    assert!(error.source().is_some());
    assert_implements_std_error(&error);
}
