//! AOT-compiled eBPF programs for Mado targeting Linux >= 6.7 (`netkit` +
//! `TCX`, `spec: architecture.md §1`, `spec: datapath.md §1`,
//! `docs/design/datapath-and-ebpf.md §0`).
//!
//! # Scope Notice (M0.2)
//!
//! At milestone M0.2, this crate contains only the read-only
//! `mado_router_tcx_smoke` classifier used to validate the AOT build pipeline
//! (`cargo xtask build-ebpf`) and kernel `BPF_PROG_TEST_RUN` L2A harness.
//! Before embedding `mado-ebpf` ELF artifacts into production binaries
//! (`mado-node-agent`, `mado-router`) in M3.2/M4.3, `mado_router_tcx_smoke`
//! **must** be removed or gated behind a non-default test feature so that no
//! test-only eBPF program is shipped in production ELF artifacts
//! (`spec: datapath.md`, `docs/development/testing.md §2`).

#![no_std]
#![no_main]

use aya_ebpf::bindings::tcx_action_base::TCX_PASS;
use aya_ebpf::macros::classifier;
use aya_ebpf::programs::TcContext;

/// Read-only M0.2 TCX test-harness smoke classifier (`spec: datapath.md §1`).
///
/// Always returns `TCX_PASS` (`0`) without mutating packet bytes so the
/// privileged L2A `BPF_PROG_TEST_RUN` suite can verify end-to-end AOT ELF
/// loading, verifier acceptance, and read-only packet handling.
///
/// **Not for production shipment or attachment**: must be removed or excluded
/// via a non-default feature before production ELF embedding in M3.2/M4.3
/// (`router_mado_in_ingress`, `spec: datapath.md`,
/// `docs/development/testing.md §2`).
#[classifier]
fn mado_router_tcx_smoke(_context: TcContext) -> i32 {
    // spec: datapath.md §1 — read-only classifier must return TCX_PASS without
    // modifying packet data.
    TCX_PASS
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
