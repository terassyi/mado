//! Workspace automation CLI (`cargo xtask`) for AOT eBPF builds and
//! verification harnesses (`docs/development/roadmap.md §2`).

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use xtask::{XtaskCommand, build_ebpf, parse_command, verify_kani, verify_tla};

fn main() -> ExitCode {
    let Some(workspace_root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() else {
        eprintln!(
            "xtask error: failed to locate workspace root from manifest directory `{}`",
            env!("CARGO_MANIFEST_DIR")
        );
        return ExitCode::FAILURE;
    };

    let command = match parse_command(std::env::args().skip(1)) {
        Ok(parsed_command) => parsed_command,
        Err(error) => {
            eprintln!("xtask error: {error}");
            return ExitCode::FAILURE;
        }
    };

    match command {
        XtaskCommand::BuildEbpf { profile } => match build_ebpf(workspace_root, profile) {
            Ok(artifact_path) => {
                println!("{}", artifact_path.display());
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("xtask error: {error}");
                ExitCode::FAILURE
            }
        },
        XtaskCommand::VerifyKani => match verify_kani(workspace_root) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("xtask error: {error}");
                ExitCode::FAILURE
            }
        },
        XtaskCommand::VerifyTla => match verify_tla(workspace_root) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("xtask error: {error}");
                ExitCode::FAILURE
            }
        },
    }
}
