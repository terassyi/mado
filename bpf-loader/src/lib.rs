//! Userspace eBPF program loading and Linux >= 6.7 `netkit` / `TCX` domain
//! primitives for `mado-node-agent` and `mado-router`
//! (`spec: architecture.md §2`, `spec: datapath.md §1`).
//!
//! All userspace code in this crate forbids `unsafe` and parses untrusted ELF
//! inputs fail-closed at the boundary. Test-only `BPF_PROG_TEST_RUN` utilities
//! (including kernel verdict decoding) live strictly under `bpf-loader/tests/`
//! and are never compiled into production binaries.

#![forbid(unsafe_code)]

pub mod program;

pub use program::{
    AyaSchedClassifierLoader, BpfLoaderError, EbpfObjectBytes, ElfValidationError,
    LoadedSchedClassifier, ProgramName, ProgramNameError, Result, SchedClassifierLoader,
};
