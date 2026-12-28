//! L1 unprivileged contract tests for `mado-bpf-loader` production domain types
//! (`ProgramName`, `EbpfObjectBytes`, `SchedClassifierLoader`,
//! `AyaSchedClassifierLoader`, `LoadedSchedClassifier`, `BpfLoaderError`) and
//! the test-only `BPF_PROG_TEST_RUN` runner (`spec: architecture.md §1`,
//! `spec: architecture.md §2`, `spec: datapath.md §1`).

#![forbid(unsafe_code)]

mod common;

use std::borrow::Borrow;
use std::collections::HashSet;
use std::error::Error as StdError;
use std::io;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use aya::EbpfError;
use aya::programs::ProgramError;
use common::{
    AyaTestBackend, ClassifierTestBackend, EthernetTestFrame, EthernetTestFrameError,
    LoadedTestClassifier, RawTestRunResult, TcxVerdict, TestRunError, TestRunOutcome,
    TestRunResult, UnknownTcxVerdictError,
};
use mado_bpf_loader::{
    AyaSchedClassifierLoader, BpfLoaderError, EbpfObjectBytes, ElfValidationError, ProgramName,
    ProgramNameError, Result as BpfLoaderResult, SchedClassifierLoader,
};
use rstest::rstest;

const SAMPLE_ELF_BYTES: &[u8] = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SAMPLE_PROGRAM_NAME: &str = "router_mado_in_ingress";

const fn read_unknown_verdict_in_const_context(error: UnknownTcxVerdictError) -> u32 {
    error.raw_return_value()
}

fn assert_implements_std_error(error: &dyn std::error::Error) {
    assert!(!error.to_string().trim().is_empty());
}

fn sample_ethernet_frame_bytes(length: usize) -> Vec<u8> {
    (0_u8..=250).cycle().take(length).collect()
}

fn mutated_ethernet_frame_bytes(mut bytes: Vec<u8>, mutated_offset: usize) -> Vec<u8> {
    if let Some(byte) = bytes.get_mut(mutated_offset) {
        *byte ^= 0xff;
    }
    bytes
}

#[derive(Debug, Clone)]
enum FakeLoadBehavior {
    Succeed,
    FailEbpfLoad(io::ErrorKind),
    FailProgramNotFound,
    FailUnexpectedProgramType,
    FailProgramLoad(io::ErrorKind),
}

#[derive(Debug, Clone)]
enum FakeTestRunBehavior {
    Return {
        return_value: u32,
        duration: Duration,
        output_packet: Option<Vec<u8>>,
    },
    FailInvalidOutputLength {
        reported_bytes: u32,
        buffer_capacity: usize,
    },
    Fail(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedLoadCall {
    object_bytes: Vec<u8>,
    program_name: ProgramName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedTestRunCall {
    loaded_program_name: ProgramName,
    frame_bytes: Vec<u8>,
    repeat: NonZeroU32,
}

#[derive(Debug)]
struct FakeTestBackend {
    load_behavior: FakeLoadBehavior,
    test_run_behavior: FakeTestRunBehavior,
    recorded_loads: Mutex<Vec<RecordedLoadCall>>,
    recorded_runs: Mutex<Vec<RecordedTestRunCall>>,
}

impl FakeTestBackend {
    fn new(load_behavior: FakeLoadBehavior, test_run_behavior: FakeTestRunBehavior) -> Self {
        Self {
            load_behavior,
            test_run_behavior,
            recorded_loads: Mutex::new(Vec::new()),
            recorded_runs: Mutex::new(Vec::new()),
        }
    }
}

impl SchedClassifierLoader for FakeTestBackend {
    type LoadedClassifier = ProgramName;

    fn load_classifier(
        &self,
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> BpfLoaderResult<Self::LoadedClassifier> {
        if let Ok(mut loads) = self.recorded_loads.lock() {
            loads.push(RecordedLoadCall {
                object_bytes: object_bytes.as_ref().to_vec(),
                program_name: program_name.clone(),
            });
        }

        match &self.load_behavior {
            FakeLoadBehavior::Succeed => Ok(program_name.clone()),
            FakeLoadBehavior::FailEbpfLoad(error_kind) => Err(BpfLoaderError::EbpfLoadFailed {
                source: EbpfError::BtfSourceError(io::Error::new(
                    *error_kind,
                    "simulated ELF/BTF load failure",
                )),
            }),
            FakeLoadBehavior::FailProgramNotFound => Err(BpfLoaderError::ProgramNotFound {
                program_name: program_name.clone(),
            }),
            FakeLoadBehavior::FailUnexpectedProgramType => {
                Err(BpfLoaderError::UnexpectedProgramType {
                    program_name: program_name.clone(),
                })
            }
            FakeLoadBehavior::FailProgramLoad(error_kind) => {
                Err(BpfLoaderError::ProgramLoadFailed {
                    program_name: program_name.clone(),
                    source: ProgramError::IOError(io::Error::new(
                        *error_kind,
                        "simulated kernel BPF_PROG_LOAD failure",
                    )),
                })
            }
        }
    }
}

impl ClassifierTestBackend for FakeTestBackend {
    fn test_run_classifier(
        &self,
        program: &Self::LoadedClassifier,
        frame: &EthernetTestFrame<'_>,
        repeat: NonZeroU32,
    ) -> TestRunResult<RawTestRunResult> {
        let mut runs = self
            .recorded_runs
            .lock()
            .map_err(|_| TestRunError::TestRunFailed {
                reason: String::from("fake backend run lock poisoned"),
            })?;
        runs.push(RecordedTestRunCall {
            loaded_program_name: program.clone(),
            frame_bytes: frame.as_ref().to_vec(),
            repeat,
        });

        match &self.test_run_behavior {
            FakeTestRunBehavior::Return {
                return_value,
                duration,
                output_packet,
            } => Ok(RawTestRunResult {
                return_value: *return_value,
                duration: *duration,
                output_packet: output_packet
                    .clone()
                    .unwrap_or_else(|| frame.as_ref().to_vec()),
            }),
            FakeTestRunBehavior::FailInvalidOutputLength {
                reported_bytes,
                buffer_capacity,
            } => Err(TestRunError::InvalidTestRunOutputLength {
                reported_bytes: *reported_bytes,
                buffer_capacity: *buffer_capacity,
            }),
            FakeTestRunBehavior::Fail(reason) => Err(TestRunError::TestRunFailed {
                reason: reason.clone(),
            }),
        }
    }
}

// spec: datapath.md §1
#[rstest]
#[case::next(TcxVerdict::Next, u32::MAX, -1_i32)]
#[case::pass(TcxVerdict::Pass, 0_u32, 0_i32)]
#[case::drop(TcxVerdict::Drop, 2_u32, 2_i32)]
#[case::redirect(TcxVerdict::Redirect, 7_u32, 7_i32)]
fn tcx_verdict_round_trips_unsigned_and_signed_kernel_codes(
    #[case] expected_verdict: TcxVerdict,
    #[case] expected_u32: u32,
    #[case] expected_i32: i32,
) {
    assert_eq!(u32::from(expected_verdict), expected_u32);
    assert_eq!(i32::from(expected_verdict), expected_i32);
    assert_eq!(TcxVerdict::try_from(expected_u32), Ok(expected_verdict));
    assert_eq!(TcxVerdict::try_from(expected_i32), Ok(expected_verdict));
    assert!(!expected_verdict.to_string().trim().is_empty());
}

// spec: datapath.md §1
#[rstest]
#[case::one(1_u32)]
#[case::three(3_u32)]
#[case::six(6_u32)]
#[case::eight(8_u32)]
#[case::max_minus_one(u32::MAX - 1)]
fn tcx_verdict_rejects_unknown_u32_return_values(#[case] unknown_raw_value: u32) {
    let error = TcxVerdict::try_from(unknown_raw_value)
        .expect_err("unknown u32 TCX return value must fail closed");
    assert_eq!(error.raw_return_value(), unknown_raw_value);
    assert_eq!(
        read_unknown_verdict_in_const_context(error),
        unknown_raw_value
    );
    assert_implements_std_error(&error);
}

// spec: datapath.md §1
#[rstest]
#[case::minus_two(-2_i32, u32::MAX - 1)]
#[case::one(1_i32, 1_u32)]
#[case::three(3_i32, 3_u32)]
#[case::six(6_i32, 6_u32)]
#[case::eight(8_i32, 8_u32)]
fn tcx_verdict_rejects_unknown_i32_return_values(
    #[case] unknown_signed_value: i32,
    #[case] expected_raw_u32: u32,
) {
    let error = TcxVerdict::try_from(unknown_signed_value)
        .expect_err("unknown i32 TCX return value must fail closed");
    assert_eq!(error.raw_return_value(), expected_raw_u32);
    assert_implements_std_error(&error);
}

// spec: datapath.md §1
#[rstest]
#[case::minimum_ethernet_header(EthernetTestFrame::MINIMUM_LENGTH_BYTES)]
#[case::typical_tcp_frame(64)]
#[case::maximum_frame_length(EthernetTestFrame::MAXIMUM_LENGTH_BYTES)]
fn ethernet_test_frame_accepts_valid_lengths(#[case] frame_length: usize) {
    assert_eq!(EthernetTestFrame::MINIMUM_LENGTH_BYTES, 14);
    assert_eq!(EthernetTestFrame::MAXIMUM_LENGTH_BYTES, 65_535);

    let raw_bytes = sample_ethernet_frame_bytes(frame_length);
    let borrowed: &[u8] = {
        let frame =
            EthernetTestFrame::try_from(raw_bytes.as_slice()).expect("valid Ethernet test frame");
        assert_eq!(frame.as_ref(), raw_bytes.as_slice());
        <&[u8]>::from(frame)
    };
    assert_eq!(borrowed, raw_bytes.as_slice());
}

// spec: datapath.md §1
#[rstest]
#[case::empty_frame(
    0,
    EthernetTestFrameError::TooShort {
        actual_bytes: 0,
        minimum_bytes: EthernetTestFrame::MINIMUM_LENGTH_BYTES,
    }
)]
#[case::one_byte_below_minimum(
    13,
    EthernetTestFrameError::TooShort {
        actual_bytes: 13,
        minimum_bytes: EthernetTestFrame::MINIMUM_LENGTH_BYTES,
    }
)]
#[case::one_byte_above_maximum(
    65_536,
    EthernetTestFrameError::TooLarge {
        actual_bytes: 65_536,
        maximum_bytes: EthernetTestFrame::MAXIMUM_LENGTH_BYTES,
    }
)]
fn ethernet_test_frame_rejects_out_of_range_lengths(
    #[case] frame_length: usize,
    #[case] expected_error: EthernetTestFrameError,
) {
    let raw_bytes = sample_ethernet_frame_bytes(frame_length);
    let error = EthernetTestFrame::try_from(raw_bytes.as_slice())
        .expect_err("out-of-range Ethernet test frame must fail closed");
    assert_eq!(error, expected_error);
    assert_implements_std_error(&error);
}

// spec: architecture.md §1, spec: datapath.md §1
#[rstest]
#[case::symbol_exceeds_fifteen_bytes(SAMPLE_PROGRAM_NAME)]
#[case::short_symbol("tcx_guard")]
#[case::long_symbol_name("mado_netkit_peer_urpf_source_ip_lock")]
fn program_name_accepts_valid_elf_symbol_names(#[case] raw_name: &str) {
    assert!(SAMPLE_PROGRAM_NAME.len() > 15);

    let from_str_ref = ProgramName::try_from(raw_name).expect("valid ELF symbol name");
    let from_owned = ProgramName::try_from(raw_name.to_owned()).expect("valid owned symbol name");
    let parsed = ProgramName::from_str(raw_name).expect("valid FromStr symbol name");

    assert_eq!(from_str_ref, from_owned);
    assert_eq!(from_str_ref, parsed);
    assert_eq!(from_str_ref.as_ref(), raw_name);
    assert_eq!(
        <ProgramName as Borrow<str>>::borrow(&from_str_ref),
        raw_name
    );
    assert_eq!(from_str_ref.to_string(), raw_name);

    let mut set = HashSet::new();
    set.insert(from_str_ref.clone());
    assert!(set.contains(raw_name));
    assert_eq!(String::from(from_owned), raw_name);
}

// spec: architecture.md §1
#[rstest]
#[case::empty("", ProgramNameError::Empty)]
#[case::spaces_only("   ", ProgramNameError::Empty)]
#[case::tabs_and_newlines("\t\n", ProgramNameError::Empty)]
#[case::interior_nul("foo\0bar", ProgramNameError::ContainsInteriorNul)]
#[case::single_nul("\0", ProgramNameError::ContainsInteriorNul)]
fn program_name_rejects_empty_whitespace_and_nul(
    #[case] raw_name: &str,
    #[case] expected_error: ProgramNameError,
) {
    assert_eq!(ProgramName::try_from(raw_name), Err(expected_error));
    assert_eq!(
        ProgramName::try_from(raw_name.to_owned()),
        Err(expected_error)
    );
    assert_eq!(ProgramName::from_str(raw_name), Err(expected_error));
    assert_implements_std_error(&expected_error);
}

// spec: architecture.md §1
#[rstest]
#[case::exact_four_byte_elf_magic(b"\x7fELF")]
#[case::elf_header_with_payload(SAMPLE_ELF_BYTES)]
fn ebpf_object_bytes_accepts_elf_magic_prefix(#[case] raw_bytes: &[u8]) {
    assert_eq!(EbpfObjectBytes::ELF_MAGIC, *b"\x7fELF");
    let borrowed: &[u8] = {
        let object = EbpfObjectBytes::try_from(raw_bytes).expect("valid ELF prefix");
        assert_eq!(object.as_ref(), raw_bytes);
        <&[u8]>::from(object)
    };
    assert_eq!(borrowed, raw_bytes);
}

// spec: architecture.md §1
#[rstest]
#[case::empty_slice(
    b"",
    ElfValidationError::TooShort {
        actual_bytes: 0,
        minimum_bytes: 4,
    }
)]
#[case::three_byte_truncated_magic(
    b"\x7fEL",
    ElfValidationError::TooShort {
        actual_bytes: 3,
        minimum_bytes: 4,
    }
)]
#[case::ascii_non_elf(b"NOT!", ElfValidationError::InvalidMagic { actual_magic: *b"NOT!" })]
#[case::reversed_elf_magic(
    b"FLE\x7f\x02\x01",
    ElfValidationError::InvalidMagic { actual_magic: *b"FLE\x7f" }
)]
fn ebpf_object_bytes_rejects_short_or_non_elf_inputs(
    #[case] raw_bytes: &[u8],
    #[case] expected_error: ElfValidationError,
) {
    let error =
        EbpfObjectBytes::try_from(raw_bytes).expect_err("short or non-ELF bytes must fail closed");
    assert_eq!(error, expected_error);
    assert_implements_std_error(&error);
}

// spec: datapath.md §1
#[rstest]
#[case::next(TcxVerdict::Next)]
#[case::pass(TcxVerdict::Pass)]
#[case::drop(TcxVerdict::Drop)]
#[case::redirect(TcxVerdict::Redirect)]
fn test_run_outcome_decodes_verdict_and_checks_packet_immutability(#[case] verdict: TcxVerdict) {
    let input_bytes = sample_ethernet_frame_bytes(64);
    let input_frame =
        EthernetTestFrame::try_from(input_bytes.as_slice()).expect("valid 64-byte Ethernet frame");
    let expected_duration = Duration::from_nanos(320);

    let unchanged_outcome = TestRunOutcome::try_from(RawTestRunResult {
        return_value: u32::from(verdict),
        duration: expected_duration,
        output_packet: input_bytes.clone(),
    })
    .expect("known TCX verdict should decode");

    assert_eq!(unchanged_outcome.verdict(), verdict);
    assert_eq!(unchanged_outcome.duration(), expected_duration);
    assert_eq!(unchanged_outcome.output_packet(), input_bytes.as_slice());
    assert!(unchanged_outcome.is_packet_unchanged(&input_frame));

    let mutated_outcome = TestRunOutcome::try_from(RawTestRunResult {
        return_value: u32::from(verdict),
        duration: expected_duration,
        output_packet: mutated_ethernet_frame_bytes(input_bytes.clone(), 20),
    })
    .expect("known TCX verdict should decode");
    assert!(!mutated_outcome.is_packet_unchanged(&input_frame));

    let truncated_outcome = TestRunOutcome::try_from(RawTestRunResult {
        return_value: u32::from(verdict),
        duration: expected_duration,
        output_packet: input_bytes.iter().copied().take(63).collect(),
    })
    .expect("known TCX verdict should decode");
    assert!(!truncated_outcome.is_packet_unchanged(&input_frame));
}

// spec: datapath.md §1
#[rstest]
#[case::pass_single_repeat(TcxVerdict::Pass, 1, 54)]
#[case::drop_single_repeat(TcxVerdict::Drop, 1, 64)]
#[case::pass_multiple_repeats(TcxVerdict::Pass, 4, 14)]
fn loaded_test_classifier_runs_with_fake_backend_happy_path(
    #[case] expected_verdict: TcxVerdict,
    #[case] repeat_count: u32,
    #[case] frame_length: usize,
) {
    let object_bytes = EbpfObjectBytes::try_from(SAMPLE_ELF_BYTES).expect("valid ELF prefix");
    let program_name = ProgramName::try_from(SAMPLE_PROGRAM_NAME).expect("valid program name");
    let frame_bytes = sample_ethernet_frame_bytes(frame_length);
    let frame = EthernetTestFrame::try_from(frame_bytes.as_slice()).expect("valid Ethernet frame");
    let repeat = NonZeroU32::new(repeat_count).expect("repeat count must be non-zero");

    let backend = FakeTestBackend::new(
        FakeLoadBehavior::Succeed,
        FakeTestRunBehavior::Return {
            return_value: u32::from(expected_verdict),
            duration: Duration::from_nanos(125),
            output_packet: None,
        },
    );

    let classifier = LoadedTestClassifier::load(backend, object_bytes, &program_name)
        .expect("fake backend load should succeed");
    let outcome = classifier
        .run_test(&frame, repeat)
        .expect("fake backend test run should succeed");

    assert_eq!(outcome.verdict(), expected_verdict);
    assert_eq!(outcome.duration(), Duration::from_nanos(125));
    assert_eq!(outcome.output_packet(), frame_bytes.as_slice());
    assert!(outcome.is_packet_unchanged(&frame));
}

// spec: architecture.md §2, spec: datapath.md §1
#[rstest]
#[case::ebpf_load_failed(FakeLoadBehavior::FailEbpfLoad(io::ErrorKind::InvalidData))]
#[case::program_not_found(FakeLoadBehavior::FailProgramNotFound)]
#[case::unexpected_program_type(FakeLoadBehavior::FailUnexpectedProgramType)]
#[case::program_load_failed(FakeLoadBehavior::FailProgramLoad(io::ErrorKind::PermissionDenied))]
fn loaded_test_classifier_propagates_backend_load_failures(
    #[case] load_behavior: FakeLoadBehavior,
) {
    let object_bytes = EbpfObjectBytes::try_from(SAMPLE_ELF_BYTES).expect("valid ELF prefix");
    let program_name = ProgramName::try_from(SAMPLE_PROGRAM_NAME).expect("valid program name");
    let backend = FakeTestBackend::new(
        load_behavior.clone(),
        FakeTestRunBehavior::Return {
            return_value: u32::from(TcxVerdict::Pass),
            duration: Duration::ZERO,
            output_packet: None,
        },
    );

    let error = LoadedTestClassifier::load(backend, object_bytes, &program_name)
        .expect_err("backend load failure must propagate fail-closed");
    assert_implements_std_error(&error);

    match (load_behavior, &error) {
        (
            FakeLoadBehavior::FailEbpfLoad(expected_kind),
            TestRunError::Loader(loader_error @ BpfLoaderError::EbpfLoadFailed { source }),
        ) => {
            assert!(matches!(
                source,
                EbpfError::BtfSourceError(io_error) if io_error.kind() == expected_kind
            ));
            assert!(
                loader_error
                    .source()
                    .and_then(|err| err.downcast_ref::<EbpfError>())
                    .is_some(),
                "BpfLoaderError::EbpfLoadFailed must preserve aya::EbpfError in Error::source()"
            );
        }
        (
            FakeLoadBehavior::FailProgramNotFound,
            TestRunError::Loader(BpfLoaderError::ProgramNotFound {
                program_name: missing,
            }),
        ) => assert_eq!(missing, &program_name),
        (
            FakeLoadBehavior::FailUnexpectedProgramType,
            TestRunError::Loader(BpfLoaderError::UnexpectedProgramType {
                program_name: mismatched,
            }),
        ) => assert_eq!(mismatched, &program_name),
        (
            FakeLoadBehavior::FailProgramLoad(expected_kind),
            TestRunError::Loader(
                loader_error @ BpfLoaderError::ProgramLoadFailed {
                    program_name: failed,
                    source,
                },
            ),
        ) => {
            assert_eq!(failed, &program_name);
            assert!(matches!(
                source,
                ProgramError::IOError(io_error) if io_error.kind() == expected_kind
            ));
            assert!(
                loader_error
                    .source()
                    .and_then(|err| err.downcast_ref::<ProgramError>())
                    .is_some(),
                "BpfLoaderError::ProgramLoadFailed must preserve aya::programs::ProgramError in Error::source()"
            );
        }
        (_, unexpected) => panic!("unexpected load error variant: {unexpected:?}"),
    }
}

// spec: datapath.md §1
#[test]
fn loaded_test_classifier_propagates_test_run_and_output_length_and_unknown_verdict_failures() {
    let object_bytes = EbpfObjectBytes::try_from(SAMPLE_ELF_BYTES).expect("valid ELF prefix");
    let program_name = ProgramName::try_from(SAMPLE_PROGRAM_NAME).expect("valid program name");
    let frame_bytes = sample_ethernet_frame_bytes(64);
    let frame = EthernetTestFrame::try_from(frame_bytes.as_slice()).expect("valid frame");

    let run_fail_classifier = LoadedTestClassifier::load(
        FakeTestBackend::new(
            FakeLoadBehavior::Succeed,
            FakeTestRunBehavior::Fail(String::from("EPERM")),
        ),
        object_bytes,
        &program_name,
    )
    .expect("load succeeds");
    let run_fail = run_fail_classifier
        .run_test(&frame, NonZeroU32::MIN)
        .expect_err("test run error must propagate");
    assert!(matches!(run_fail, TestRunError::TestRunFailed { ref reason } if reason == "EPERM"));
    assert_implements_std_error(&run_fail);

    let invalid_len_classifier = LoadedTestClassifier::load(
        FakeTestBackend::new(
            FakeLoadBehavior::Succeed,
            FakeTestRunBehavior::FailInvalidOutputLength {
                reported_bytes: 70_000,
                buffer_capacity: EthernetTestFrame::MAXIMUM_LENGTH_BYTES,
            },
        ),
        object_bytes,
        &program_name,
    )
    .expect("load succeeds");
    let invalid_len = invalid_len_classifier
        .run_test(&frame, NonZeroU32::MIN)
        .expect_err("invalid output length must fail closed");
    assert!(matches!(
        invalid_len,
        TestRunError::InvalidTestRunOutputLength {
            reported_bytes: 70_000,
            buffer_capacity: EthernetTestFrame::MAXIMUM_LENGTH_BYTES,
        }
    ));
    assert_implements_std_error(&invalid_len);

    let unknown_verdict_classifier = LoadedTestClassifier::load(
        FakeTestBackend::new(
            FakeLoadBehavior::Succeed,
            FakeTestRunBehavior::Return {
                return_value: 99,
                duration: Duration::ZERO,
                output_packet: None,
            },
        ),
        object_bytes,
        &program_name,
    )
    .expect("load succeeds");
    let unknown_verdict = unknown_verdict_classifier
        .run_test(&frame, NonZeroU32::MIN)
        .expect_err("unknown verdict must fail closed");
    assert!(matches!(
        unknown_verdict,
        TestRunError::UnknownTcxVerdict(error) if error.raw_return_value() == 99
    ));
    assert_implements_std_error(&unknown_verdict);
}

fn load_via_production_trait<Loader: SchedClassifierLoader>(
    loader: &Loader,
    object_bytes: EbpfObjectBytes<'_>,
    program_name: &ProgramName,
) -> BpfLoaderResult<Loader::LoadedClassifier> {
    loader.load_classifier(object_bytes, program_name)
}

// spec: architecture.md §1, spec: architecture.md §2
#[test]
fn production_sched_classifier_loader_supports_static_dispatch_fakes() {
    let object_bytes = EbpfObjectBytes::try_from(SAMPLE_ELF_BYTES).expect("valid ELF prefix");
    let program_name = ProgramName::try_from(SAMPLE_PROGRAM_NAME).expect("valid program name");
    let fake_loader = FakeTestBackend::new(
        FakeLoadBehavior::Succeed,
        FakeTestRunBehavior::Return {
            return_value: u32::from(TcxVerdict::Pass),
            duration: Duration::ZERO,
            output_packet: None,
        },
    );

    let loaded = load_via_production_trait(&fake_loader, object_bytes, &program_name)
        .expect("static-dispatch production trait load must succeed with fake");
    assert_eq!(loaded, program_name);

    let recorded = fake_loader
        .recorded_loads
        .lock()
        .expect("fake load recorder lock should not be poisoned");
    assert_eq!(
        recorded.as_slice(),
        &[RecordedLoadCall {
            object_bytes: SAMPLE_ELF_BYTES.to_vec(),
            program_name,
        }]
    );
}

// spec: architecture.md §1, spec: architecture.md §2
#[test]
fn production_aya_sched_classifier_loader_rejects_truncated_elf_with_typed_source() {
    let truncated_elf =
        EbpfObjectBytes::try_from(b"\x7fELF\x02\x01\x01\x00".as_slice()).expect("valid ELF magic");
    let program_name = ProgramName::try_from(SAMPLE_PROGRAM_NAME).expect("valid program name");

    let error = load_via_production_trait(&AyaSchedClassifierLoader, truncated_elf, &program_name)
        .expect_err("truncated ELF must fail before any kernel BPF syscall");
    assert!(matches!(error, BpfLoaderError::EbpfLoadFailed { .. }));
    assert!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<EbpfError>())
            .is_some(),
        "truncated ELF failure must preserve typed aya::EbpfError source"
    );
    assert_implements_std_error(&error);

    let backend_error = LoadedTestClassifier::load(AyaTestBackend, truncated_elf, &program_name)
        .expect_err("AyaTestBackend must propagate EbpfLoadFailed");
    assert!(matches!(
        backend_error,
        TestRunError::Loader(BpfLoaderError::EbpfLoadFailed { .. })
    ));
    assert_implements_std_error(&backend_error);
}

// spec: architecture.md §1, spec: datapath.md §1
#[test]
fn bpf_loader_error_converts_from_production_validation_errors() {
    let elf_error = EbpfObjectBytes::try_from(b"BAD!".as_slice()).expect_err("bad magic");
    let from_elf = BpfLoaderError::from(elf_error);
    assert!(matches!(from_elf, BpfLoaderError::InvalidElfObject(inner) if inner == elf_error));
    assert_implements_std_error(&from_elf);

    let name_error = ProgramName::try_from("").expect_err("empty name");
    let from_name = BpfLoaderError::from(name_error);
    assert!(matches!(from_name, BpfLoaderError::InvalidProgramName(inner) if inner == name_error));
    assert_implements_std_error(&from_name);

    let verdict_error = TcxVerdict::try_from(42_u32).expect_err("unknown verdict");
    let from_verdict = TestRunError::from(verdict_error);
    assert!(
        matches!(from_verdict, TestRunError::UnknownTcxVerdict(inner) if inner == verdict_error)
    );
    assert_implements_std_error(&from_verdict);

    let frame_error = EthernetTestFrame::try_from([0_u8; 13].as_slice()).expect_err("short frame");
    let from_frame = TestRunError::from(frame_error);
    assert!(
        matches!(from_frame, TestRunError::InvalidEthernetTestFrame(inner) if inner == frame_error)
    );
    assert_implements_std_error(&from_frame);
}
