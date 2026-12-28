//! Test-only `BPF_PROG_TEST_RUN` runner utilities for `mado-bpf-loader`
//! integration tests (`spec: architecture.md §1`, `spec: datapath.md §1`).
//!
//! Because this module lives strictly under `bpf-loader/tests/`, it is compiled
//! only during `cargo test` and can never leak into production binaries.

use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use aya::{TestRun as _, TestRunOptions};
use mado_bpf_loader::{BpfLoaderError, EbpfObjectBytes, LoadedSchedClassifier, ProgramName};

const TCX_ACTION_NEXT_SIGNED: i32 = -1;
const TCX_ACTION_NEXT_UNSIGNED: u32 = u32::MAX;
const TCX_ACTION_PASS: u32 = 0;
const TCX_ACTION_DROP: u32 = 2;
const TCX_ACTION_REDIRECT: u32 = 7;

/// Kernel TCX classifier verdict values from Linux `include/uapi/linux/bpf.h`
/// (`enum tcx_action_base`, `spec: datapath.md §1`), decoded solely for
/// `BPF_PROG_TEST_RUN` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcxVerdict {
    Next,
    Pass,
    Drop,
    Redirect,
}

impl TryFrom<u32> for TcxVerdict {
    type Error = UnknownTcxVerdictError;

    fn try_from(raw_return_value: u32) -> std::result::Result<Self, Self::Error> {
        match raw_return_value {
            TCX_ACTION_NEXT_UNSIGNED => Ok(Self::Next),
            TCX_ACTION_PASS => Ok(Self::Pass),
            TCX_ACTION_DROP => Ok(Self::Drop),
            TCX_ACTION_REDIRECT => Ok(Self::Redirect),
            unknown_value => Err(UnknownTcxVerdictError {
                raw_return_value: unknown_value,
            }),
        }
    }
}

impl From<TcxVerdict> for u32 {
    fn from(verdict: TcxVerdict) -> Self {
        match verdict {
            TcxVerdict::Next => TCX_ACTION_NEXT_UNSIGNED,
            TcxVerdict::Pass => TCX_ACTION_PASS,
            TcxVerdict::Drop => TCX_ACTION_DROP,
            TcxVerdict::Redirect => TCX_ACTION_REDIRECT,
        }
    }
}

impl TryFrom<i32> for TcxVerdict {
    type Error = UnknownTcxVerdictError;

    fn try_from(raw_return_value: i32) -> std::result::Result<Self, Self::Error> {
        Self::try_from(u32::from_ne_bytes(raw_return_value.to_ne_bytes()))
    }
}

impl From<TcxVerdict> for i32 {
    fn from(verdict: TcxVerdict) -> Self {
        match verdict {
            TcxVerdict::Next => TCX_ACTION_NEXT_SIGNED,
            TcxVerdict::Pass => 0,
            TcxVerdict::Drop => 2,
            TcxVerdict::Redirect => 7,
        }
    }
}

impl fmt::Display for TcxVerdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Next => "TCX_NEXT",
            Self::Pass => "TCX_PASS",
            Self::Drop => "TCX_DROP",
            Self::Redirect => "TCX_REDIRECT",
        };
        formatter.write_str(label)
    }
}

/// Fail-closed error returned when `BPF_PROG_TEST_RUN` yields an unrecognized
/// TCX verdict code (`spec: datapath.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown TCX verdict return value: {raw_return_value:#010x} ({raw_return_value})")]
pub struct UnknownTcxVerdictError {
    raw_return_value: u32,
}

impl UnknownTcxVerdictError {
    #[must_use]
    pub const fn raw_return_value(self) -> u32 {
        self.raw_return_value
    }
}

/// Fail-closed validation error for [`EthernetTestFrame`] construction
/// (`spec: datapath.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EthernetTestFrameError {
    /// Frame slice is shorter than the 14-byte Ethernet header minimum required
    /// by `BPF_PROG_TEST_RUN` for `BPF_PROG_TYPE_SCHED_CLS`.
    #[error(
        "Ethernet test frame is too short: got {actual_bytes} bytes, minimum is {minimum_bytes} bytes"
    )]
    TooShort {
        actual_bytes: usize,
        minimum_bytes: usize,
    },

    /// Frame slice exceeds the 65,535-byte maximum test frame size.
    #[error(
        "Ethernet test frame is too large: got {actual_bytes} bytes, maximum is {maximum_bytes} bytes"
    )]
    TooLarge {
        actual_bytes: usize,
        maximum_bytes: usize,
    },
}

/// Borrowed Ethernet frame validated to lie within Linux `BPF_PROG_TEST_RUN`
/// `SCHED_CLS` length bounds (`14..=65_535` bytes, `spec: datapath.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetTestFrame<'a> {
    bytes: &'a [u8],
}

impl EthernetTestFrame<'_> {
    /// Minimum Ethernet header length accepted by `BPF_PROG_TEST_RUN`
    /// (`ETH_HLEN = 14`).
    pub const MINIMUM_LENGTH_BYTES: usize = 14;

    /// Maximum Ethernet test frame length accepted by this test runner
    /// (`65_535`).
    pub const MAXIMUM_LENGTH_BYTES: usize = 65_535;
}

impl<'a> TryFrom<&'a [u8]> for EthernetTestFrame<'a> {
    type Error = EthernetTestFrameError;

    fn try_from(bytes: &'a [u8]) -> std::result::Result<Self, Self::Error> {
        let actual_bytes = bytes.len();
        if actual_bytes < Self::MINIMUM_LENGTH_BYTES {
            return Err(EthernetTestFrameError::TooShort {
                actual_bytes,
                minimum_bytes: Self::MINIMUM_LENGTH_BYTES,
            });
        }
        if actual_bytes > Self::MAXIMUM_LENGTH_BYTES {
            return Err(EthernetTestFrameError::TooLarge {
                actual_bytes,
                maximum_bytes: Self::MAXIMUM_LENGTH_BYTES,
            });
        }
        Ok(Self { bytes })
    }
}

impl AsRef<[u8]> for EthernetTestFrame<'_> {
    fn as_ref(&self) -> &[u8] {
        self.bytes
    }
}

impl<'a> From<EthernetTestFrame<'a>> for &'a [u8] {
    fn from(frame: EthernetTestFrame<'a>) -> Self {
        frame.bytes
    }
}

/// Raw unvalidated output returned by a [`ClassifierTestBackend`] invocation of
/// `BPF_PROG_TEST_RUN` (`spec: datapath.md §1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTestRunResult {
    pub return_value: u32,
    pub duration: Duration,
    pub output_packet: Vec<u8>,
}

/// Validated outcome of a single `BPF_PROG_TEST_RUN` classifier invocation
/// (`spec: datapath.md §1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRunOutcome {
    verdict: TcxVerdict,
    duration: Duration,
    output_packet: Vec<u8>,
}

impl TestRunOutcome {
    #[must_use]
    pub const fn verdict(&self) -> TcxVerdict {
        self.verdict
    }

    #[must_use]
    pub const fn duration(&self) -> Duration {
        self.duration
    }

    #[must_use]
    pub fn output_packet(&self) -> &[u8] {
        &self.output_packet
    }

    #[must_use]
    pub fn is_packet_unchanged(&self, input: &EthernetTestFrame<'_>) -> bool {
        self.output_packet.as_slice() == input.as_ref()
    }
}

impl TryFrom<RawTestRunResult> for TestRunOutcome {
    type Error = UnknownTcxVerdictError;

    fn try_from(raw_result: RawTestRunResult) -> std::result::Result<Self, Self::Error> {
        let verdict = TcxVerdict::try_from(raw_result.return_value)?;
        Ok(Self {
            verdict,
            duration: raw_result.duration,
            output_packet: raw_result.output_packet,
        })
    }
}

/// Test-only error enum wrapping production [`BpfLoaderError`] and
/// `BPF_PROG_TEST_RUN` execution errors.
#[derive(Debug, thiserror::Error)]
pub enum TestRunError {
    #[error(transparent)]
    Loader(#[from] BpfLoaderError),

    #[error(transparent)]
    InvalidEthernetTestFrame(#[from] EthernetTestFrameError),

    #[error(transparent)]
    UnknownTcxVerdict(#[from] UnknownTcxVerdictError),

    #[error(
        "BPF_PROG_TEST_RUN reported output packet length {reported_bytes} exceeding buffer capacity {buffer_capacity}"
    )]
    InvalidTestRunOutputLength {
        reported_bytes: u32,
        buffer_capacity: usize,
    },

    #[error("BPF_PROG_TEST_RUN execution failed: {reason}")]
    TestRunFailed { reason: String },
}

pub type TestRunResult<T> = std::result::Result<T, TestRunError>;

/// Mockable kernel boundary for `BPF_PROG_TEST_RUN` integration tests.
pub trait ClassifierTestBackend {
    type LoadedProgram;

    fn load_classifier(
        &self,
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> TestRunResult<Self::LoadedProgram>;

    fn test_run_classifier(
        &self,
        program: &Self::LoadedProgram,
        frame: &EthernetTestFrame<'_>,
        repeat: NonZeroU32,
    ) -> TestRunResult<RawTestRunResult>;
}

/// Real kernel [`ClassifierTestBackend`] built on production
/// [`LoadedSchedClassifier`] and `aya::TestRun`.
#[derive(Debug, Default, Clone, Copy)]
pub struct AyaTestBackend;

impl ClassifierTestBackend for AyaTestBackend {
    type LoadedProgram = LoadedSchedClassifier;

    fn load_classifier(
        &self,
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> TestRunResult<Self::LoadedProgram> {
        Ok(LoadedSchedClassifier::load(object_bytes, program_name)?)
    }

    fn test_run_classifier(
        &self,
        program: &Self::LoadedProgram,
        frame: &EthernetTestFrame<'_>,
        repeat: NonZeroU32,
    ) -> TestRunResult<RawTestRunResult> {
        let classifier = program
            .classifier()
            .map_err(|error| TestRunError::TestRunFailed {
                reason: error.to_string(),
            })?;

        let mut output_buffer = vec![0_u8; EthernetTestFrame::MAXIMUM_LENGTH_BYTES];
        let mut options = TestRunOptions::new();
        options.data_in = Some(frame.as_ref());
        options.data_out = Some(&mut output_buffer);
        options.repeat = repeat.get();

        let result = classifier
            .test_run(options)
            .map_err(|error| TestRunError::TestRunFailed {
                reason: format!("{error:?}"),
            })?;

        let buffer_capacity = output_buffer.len();
        let output_length = usize::try_from(result.data_size_out).map_err(|_| {
            TestRunError::InvalidTestRunOutputLength {
                reported_bytes: result.data_size_out,
                buffer_capacity,
            }
        })?;

        let output_packet = output_buffer
            .get(..output_length)
            .ok_or(TestRunError::InvalidTestRunOutputLength {
                reported_bytes: result.data_size_out,
                buffer_capacity,
            })?
            .to_vec();

        Ok(RawTestRunResult {
            return_value: result.return_value,
            duration: result.duration,
            output_packet,
        })
    }
}

/// Loaded classifier test wrapper making unloaded test execution
/// unrepresentable at compile time.
#[derive(Debug)]
pub struct LoadedTestClassifier<Backend: ClassifierTestBackend> {
    backend: Backend,
    loaded_program: Backend::LoadedProgram,
}

impl<Backend: ClassifierTestBackend> LoadedTestClassifier<Backend> {
    pub fn load(
        backend: Backend,
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> TestRunResult<Self> {
        let loaded_program = backend.load_classifier(object_bytes, program_name)?;
        Ok(Self {
            backend,
            loaded_program,
        })
    }

    pub fn run_test(
        &self,
        frame: &EthernetTestFrame<'_>,
        repeat: NonZeroU32,
    ) -> TestRunResult<TestRunOutcome> {
        let raw_result = self
            .backend
            .test_run_classifier(&self.loaded_program, frame, repeat)?;
        Ok(TestRunOutcome::try_from(raw_result)?)
    }
}
