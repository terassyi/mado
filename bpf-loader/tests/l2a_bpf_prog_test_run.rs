//! Privileged L2A `BPF_PROG_TEST_RUN` integration tests for the AOT-compiled
//! `mado-ebpf` TCX smoke classifier (`spec: architecture.md §1`,
//! `spec: datapath.md §1`).
//!
//! Run explicitly with `CAP_SYS_ADMIN` / `CAP_BPF` after `cargo xtask build-ebpf`:
//! `sudo --preserve-env=MADO_EBPF_OBJECT_PATH <test-binary> --ignored`

#![forbid(unsafe_code)]

mod common;

use std::env;
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use common::{AyaTestBackend, EthernetTestFrame, LoadedTestClassifier, TestRunError};
use mado_bpf_loader::{BpfLoaderError, EbpfObjectBytes, ProgramName, TcxVerdict};
use rstest::rstest;

const SMOKE_TCX_PROGRAM_NAME: &str = "mado_router_tcx_smoke";
const EBPF_OBJECT_PATH_ENVIRONMENT_VARIABLE: &str = "MADO_EBPF_OBJECT_PATH";
const NONEXISTENT_PROGRAM_NAME: &str = "mado_nonexistent_classifier_symbol";

fn default_ebpf_object_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("ebpf")
        .join("target")
        .join("bpfel-unknown-none")
        .join("debug")
        .join("mado-ebpf")
}

fn resolve_ebpf_object_path() -> std::result::Result<PathBuf, String> {
    match env::var_os(EBPF_OBJECT_PATH_ENVIRONMENT_VARIABLE) {
        Some(value) if !value.is_empty() => Ok(PathBuf::from(value)),
        Some(_) => Err(format!(
            "{EBPF_OBJECT_PATH_ENVIRONMENT_VARIABLE} is set but empty; run `cargo xtask build-ebpf` first"
        )),
        None => Ok(default_ebpf_object_path()),
    }
}

fn read_prebuilt_ebpf_object() -> std::result::Result<Vec<u8>, String> {
    let object_path = resolve_ebpf_object_path()?;
    fs::read(&object_path).map_err(|error| {
        format!(
            "failed to read prebuilt mado-ebpf ELF at `{}` (run `cargo xtask build-ebpf` before L2A tests): {error}",
            object_path.display()
        )
    })
}

fn minimum_ipv4_ethernet_frame() -> Vec<u8> {
    // 14-byte Ethernet header + minimal 20-byte IPv4 header = 34 bytes total.
    // Recent Linux kernels reject frames claiming EtherType IPv4 (0x0800) with
    // fewer than 20 bytes of IPv4 header in `bpf_prog_test_run_skb`.
    vec![
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Destination MAC
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Source MAC
        0x08, 0x00, // EtherType: IPv4
        0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 244, 0, 10,
        198, 51, 100, 42,
    ]
}

fn ipv4_tcp_ethernet_frame() -> Vec<u8> {
    // 14-byte Ethernet header + 20-byte IPv4 header + 20-byte TCP header = 54 bytes total.
    vec![
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Destination MAC
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Source MAC
        0x08, 0x00, // EtherType: IPv4
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 244, 0, 10,
        198, 51, 100, 42, // IPv4 header
        0xc3, 0x50, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa,
        0xf0, 0x00, 0x00, 0x00, 0x00, // TCP header
    ]
}

fn ipv6_udp_ethernet_frame() -> Vec<u8> {
    let mut frame = vec![
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Destination MAC
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Source MAC
        0x86, 0xdd, // EtherType: IPv6
    ];
    // Minimal 40-byte IPv6 header + 8-byte UDP header = 62 bytes total.
    frame.extend_from_slice(&[
        0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 0x11, 0x40, // IPv6 version/len/next/hop
        0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, // Source IPv6
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x42, // Destination IPv6
    ]);
    frame.extend_from_slice(&[0x11, 0x51, 0x01, 0xbb, 0x00, 0x08, 0x00, 0x00]);
    frame
}

// spec: architecture.md §1, spec: datapath.md §1
#[rstest]
#[case::minimum_ipv4_frame_single_run(minimum_ipv4_ethernet_frame(), 1)]
#[case::minimum_ipv4_frame_repeated_run(minimum_ipv4_ethernet_frame(), 4)]
#[case::ipv4_tcp_frame_single_run(ipv4_tcp_ethernet_frame(), 1)]
#[case::ipv4_tcp_frame_repeated_run(ipv4_tcp_ethernet_frame(), 4)]
#[case::ipv6_udp_frame_single_run(ipv6_udp_ethernet_frame(), 1)]
#[case::ipv6_udp_frame_repeated_run(ipv6_udp_ethernet_frame(), 4)]
#[ignore = "L2A: requires CAP_SYS_ADMIN / CAP_BPF and prebuilt mado-ebpf ELF"]
fn smoke_tcx_program_returns_pass_without_modifying_packet(
    #[case] raw_frame: Vec<u8>,
    #[case] repeat_count: u32,
) {
    let elf_bytes = match read_prebuilt_ebpf_object() {
        Ok(bytes) => bytes,
        Err(message) => panic!("{message}"),
    };
    let object_bytes =
        EbpfObjectBytes::try_from(elf_bytes.as_slice()).expect("prebuilt mado-ebpf must be ELF");
    let program_name =
        ProgramName::try_from(SMOKE_TCX_PROGRAM_NAME).expect("smoke program name is valid");
    let frame = EthernetTestFrame::try_from(raw_frame.as_slice()).expect("valid Ethernet frame");
    let repeat = NonZeroU32::new(repeat_count).expect("repeat count must be non-zero");

    let classifier = LoadedTestClassifier::load(AyaTestBackend, object_bytes, &program_name)
        .expect("loading mado_router_tcx_smoke via AyaTestBackend must succeed under CAP_SYS_ADMIN / CAP_BPF");
    let outcome = classifier
        .run_test(&frame, repeat)
        .expect("BPF_PROG_TEST_RUN must succeed under CAP_SYS_ADMIN / CAP_BPF");

    assert_eq!(outcome.verdict(), TcxVerdict::Pass);
    assert!(outcome.is_packet_unchanged(&frame));
    assert_eq!(outcome.output_packet(), frame.as_ref());
    let _duration = outcome.duration();
}

// spec: architecture.md §1, spec: datapath.md §1
#[ignore = "L2A: requires CAP_SYS_ADMIN / CAP_BPF and prebuilt mado-ebpf ELF"]
#[test]
fn loading_nonexistent_program_from_real_ebpf_elf_fails_with_program_not_found() {
    let elf_bytes = match read_prebuilt_ebpf_object() {
        Ok(bytes) => bytes,
        Err(message) => panic!("{message}"),
    };
    let object_bytes =
        EbpfObjectBytes::try_from(elf_bytes.as_slice()).expect("prebuilt mado-ebpf must be ELF");
    let missing_name =
        ProgramName::try_from(NONEXISTENT_PROGRAM_NAME).expect("nonexistent program name is valid");

    let result = LoadedTestClassifier::load(AyaTestBackend, object_bytes, &missing_name);
    assert!(matches!(
        result,
        Err(TestRunError::Loader(BpfLoaderError::ProgramNotFound { program_name }))
            if program_name == missing_name
    ));
}
