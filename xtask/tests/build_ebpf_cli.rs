//! Contract tests for the `xtask` CLI parser and eBPF artifact path resolution
//! (`spec: architecture.md §1`, `docs/development/roadmap.md §2`).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::error::Error as _;
use std::path::{Path, PathBuf};

use rstest::rstest;
use xtask::{BuildProfile, Result, XtaskCommand, XtaskError, ebpf_artifact_path, parse_command};

fn assert_implements_std_error(error: &dyn std::error::Error) {
    assert!(!error.to_string().trim().is_empty());
}

// spec: architecture.md §1
#[rstest]
#[case::build_ebpf_default_debug_profile(
    &["build-ebpf"][..],
    XtaskCommand::BuildEbpf {
        profile: BuildProfile::Debug,
    }
)]
#[case::build_ebpf_release_profile(
    &["build-ebpf", "--release"][..],
    XtaskCommand::BuildEbpf {
        profile: BuildProfile::Release,
    }
)]
fn parse_command_accepts_valid_build_ebpf_invocations(
    #[case] arguments: &[&str],
    #[case] expected_command: XtaskCommand,
) {
    let parsed_command: Result<XtaskCommand> = parse_command(arguments.iter().copied());
    assert_eq!(
        parsed_command.expect("valid xtask arguments must parse"),
        expected_command
    );
}

// spec: architecture.md §1
#[test]
fn parse_command_accepts_owned_string_iterators() {
    let owned_arguments = vec![String::from("build-ebpf"), String::from("--release")];
    let parsed_command =
        parse_command(owned_arguments).expect("owned string arguments must parse cleanly");
    assert_eq!(
        parsed_command,
        XtaskCommand::BuildEbpf {
            profile: BuildProfile::Release,
        }
    );
}

// spec: architecture.md §1
#[test]
fn parse_command_rejects_empty_arguments_with_missing_subcommand() {
    let empty_arguments: [&str; 0] = [];
    let error = parse_command(empty_arguments)
        .expect_err("missing subcommand must fail closed with MissingSubcommand");
    assert!(matches!(error, XtaskError::MissingSubcommand));
    assert_implements_std_error(&error);
}

// spec: architecture.md §1
#[rstest]
#[case::unknown_subcommand(&["unknown"][..], "unknown")]
#[case::flag_without_subcommand(&["--release"][..], "--release")]
#[case::unknown_subcommand_with_extra_flag(&["lint-ebpf", "--release"][..], "lint-ebpf")]
fn parse_command_rejects_unknown_subcommands(
    #[case] arguments: &[&str],
    #[case] expected_subcommand: &str,
) {
    let error = parse_command(arguments.iter().copied())
        .expect_err("unknown subcommand must fail closed with UnknownSubcommand");
    assert!(matches!(
        error,
        XtaskError::UnknownSubcommand { ref subcommand } if subcommand == expected_subcommand
    ));
    assert_implements_std_error(&error);
}

// spec: architecture.md §1
#[rstest]
#[case::bogus_flag(&["build-ebpf", "--bogus"][..], "--bogus")]
#[case::extra_flag_after_release(&["build-ebpf", "--release", "--extra"][..], "--extra")]
#[case::unsupported_debug_flag(&["build-ebpf", "--debug"][..], "--debug")]
fn parse_command_rejects_unknown_flags(#[case] arguments: &[&str], #[case] expected_flag: &str) {
    let error = parse_command(arguments.iter().copied())
        .expect_err("unknown flag must fail closed with UnknownFlag");
    assert!(matches!(
        error,
        XtaskError::UnknownFlag { ref flag } if flag == expected_flag
    ));
    assert_implements_std_error(&error);
}

// spec: architecture.md §1
#[rstest]
#[case::absolute_workspace_debug_profile(
    "/workspace/mado",
    BuildProfile::Debug,
    "/workspace/mado/ebpf/target/bpfel-unknown-none/debug/mado-ebpf"
)]
#[case::absolute_workspace_release_profile(
    "/workspace/mado",
    BuildProfile::Release,
    "/workspace/mado/ebpf/target/bpfel-unknown-none/release/mado-ebpf"
)]
#[case::relative_workspace_debug_profile(
    "mado",
    BuildProfile::Debug,
    "mado/ebpf/target/bpfel-unknown-none/debug/mado-ebpf"
)]
#[case::relative_workspace_release_profile(
    "mado",
    BuildProfile::Release,
    "mado/ebpf/target/bpfel-unknown-none/release/mado-ebpf"
)]
fn ebpf_artifact_path_resolves_target_profile_binary(
    #[case] workspace_root: &str,
    #[case] profile: BuildProfile,
    #[case] expected_path: &str,
) {
    let resolved_path = ebpf_artifact_path(Path::new(workspace_root), profile);
    assert_eq!(resolved_path, PathBuf::from(expected_path));
}

// spec: architecture.md §1
#[test]
fn build_profile_and_command_support_copy_hash_and_error_contracts() {
    let profiles: HashSet<BuildProfile> = [BuildProfile::Debug, BuildProfile::Release]
        .into_iter()
        .collect();
    assert_eq!(profiles.len(), 2);

    let commands: HashSet<XtaskCommand> = [
        XtaskCommand::BuildEbpf {
            profile: BuildProfile::Debug,
        },
        XtaskCommand::BuildEbpf {
            profile: BuildProfile::Release,
        },
    ]
    .into_iter()
    .collect();
    assert_eq!(commands.len(), 2);

    let spawn_error = XtaskError::CommandSpawnFailed {
        program: String::from("cargo"),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "cargo binary missing"),
    };
    assert!(spawn_error.source().is_some());
    assert_implements_std_error(&spawn_error);

    let build_failed_with_code = XtaskError::BuildFailed { exit_code: Some(1) };
    let build_failed_by_signal = XtaskError::BuildFailed { exit_code: None };
    let missing_artifact = XtaskError::MissingArtifact {
        path: PathBuf::from("/workspace/mado/ebpf/target/bpfel-unknown-none/debug/mado-ebpf"),
    };

    assert_implements_std_error(&build_failed_with_code);
    assert_implements_std_error(&build_failed_by_signal);
    assert_implements_std_error(&missing_artifact);
}
