//! Validated eBPF ELF object loading and TCX classifier primitives
//! (`spec: architecture.md §1`, `spec: architecture.md §2`,
//! `spec: datapath.md §1`).
//!
//! All boundary inputs (ELF object bytes, ELF symbol names, and kernel TCX
//! verdicts) are parsed into validated types fail-closed before touching kernel
//! BPF syscalls.

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use aya::Ebpf;
use aya::programs::{ProgramError, SchedClassifier};

const TCX_ACTION_NEXT_SIGNED: i32 = -1;
const TCX_ACTION_NEXT_UNSIGNED: u32 = u32::MAX;
const TCX_ACTION_PASS: u32 = 0;
const TCX_ACTION_DROP: u32 = 2;
const TCX_ACTION_REDIRECT: u32 = 7;

/// Kernel TCX classifier verdict values from Linux `include/uapi/linux/bpf.h`
/// (`enum tcx_action_base`, `spec: datapath.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcxVerdict {
    /// `TCX_NEXT` (`-1` / `u32::MAX`): continue to the next TCX program.
    Next,
    /// `TCX_PASS` (`0`): pass packet to the network stack.
    Pass,
    /// `TCX_DROP` (`2`): drop packet.
    Drop,
    /// `TCX_REDIRECT` (`7`): redirect packet to a peer or target device.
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
        // Reinterpret the kernel two's-complement bit pattern without lossy
        // numeric casting so `TCX_NEXT` (`-1`) maps to `u32::MAX` and unknown
        // negative codes preserve their exact bit pattern.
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

/// Fail-closed error returned when a BPF classifier returns an unrecognized
/// TCX verdict code (`spec: datapath.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown TCX verdict return value: {raw_return_value:#010x} ({raw_return_value})")]
pub struct UnknownTcxVerdictError {
    raw_return_value: u32,
}

impl UnknownTcxVerdictError {
    /// Returns the raw kernel `u32` return value that failed TCX verdict
    /// decoding.
    #[must_use]
    pub const fn raw_return_value(self) -> u32 {
        self.raw_return_value
    }
}

/// Fail-closed validation error for [`ProgramName`] construction
/// (`spec: architecture.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProgramNameError {
    /// Program name was empty or contained only whitespace characters.
    #[error("eBPF program name must not be empty or whitespace-only")]
    Empty,

    /// Program name contained a NUL (`\0`) byte.
    #[error("eBPF program name must not contain interior NUL bytes")]
    ContainsInteriorNul,
}

/// Validated ELF symbol name for an eBPF program (`spec: architecture.md §1`).
///
/// # Preconditions
///
/// - Must not be empty or whitespace-only ([`ProgramNameError::Empty`]).
/// - Must not contain interior NUL (`\0`) bytes
///   ([`ProgramNameError::ContainsInteriorNul`]).
///
/// Full ELF symbol names longer than the kernel's 15-byte `BPF_OBJ_NAME_LEN`
/// runtime truncation limit are permitted because Aya looks up programs in the
/// ELF symbol table by full symbol name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProgramName {
    inner: String,
}

fn validate_program_name(raw_name: &str) -> std::result::Result<(), ProgramNameError> {
    if raw_name.contains('\0') {
        return Err(ProgramNameError::ContainsInteriorNul);
    }
    if raw_name.trim().is_empty() {
        return Err(ProgramNameError::Empty);
    }
    Ok(())
}

impl TryFrom<&str> for ProgramName {
    type Error = ProgramNameError;

    fn try_from(raw_name: &str) -> std::result::Result<Self, Self::Error> {
        validate_program_name(raw_name)?;
        Ok(Self {
            inner: raw_name.to_owned(),
        })
    }
}

impl TryFrom<String> for ProgramName {
    type Error = ProgramNameError;

    fn try_from(raw_name: String) -> std::result::Result<Self, Self::Error> {
        validate_program_name(&raw_name)?;
        Ok(Self { inner: raw_name })
    }
}

impl FromStr for ProgramName {
    type Err = ProgramNameError;

    fn from_str(raw_name: &str) -> std::result::Result<Self, Self::Err> {
        Self::try_from(raw_name)
    }
}

impl From<ProgramName> for String {
    fn from(program_name: ProgramName) -> Self {
        program_name.inner
    }
}

impl AsRef<str> for ProgramName {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl Borrow<str> for ProgramName {
    fn borrow(&self) -> &str {
        &self.inner
    }
}

impl fmt::Display for ProgramName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.inner)
    }
}

/// Fail-closed validation error for [`EbpfObjectBytes`] ELF magic checks
/// (`spec: architecture.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ElfValidationError {
    /// Input buffer was shorter than the 4-byte ELF magic header.
    #[error(
        "eBPF object buffer is too short for ELF header: got {actual_bytes} bytes, minimum is {minimum_bytes} bytes"
    )]
    TooShort {
        /// Actual byte length of the rejected buffer.
        actual_bytes: usize,
        /// Minimum byte length required for the ELF magic prefix (`4`).
        minimum_bytes: usize,
    },

    /// Input buffer did not begin with the 4-byte ELF magic sequence
    /// (`\x7fELF`).
    #[error(
        "eBPF object buffer does not start with ELF magic \\x7fELF (got {:02x?})",
        actual_magic
    )]
    InvalidMagic {
        /// First 4 bytes observed at the start of the buffer.
        actual_magic: [u8; 4],
    },
}

/// Borrowed eBPF object bytes verified to start with the 4-byte ELF magic
/// prefix (`\x7fELF`, `spec: architecture.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfObjectBytes<'a> {
    bytes: &'a [u8],
}

impl EbpfObjectBytes<'_> {
    /// Standard 4-byte ELF identification magic (`\x7fELF`).
    pub const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
}

impl<'a> TryFrom<&'a [u8]> for EbpfObjectBytes<'a> {
    type Error = ElfValidationError;

    fn try_from(bytes: &'a [u8]) -> std::result::Result<Self, Self::Error> {
        match bytes.first_chunk::<4>() {
            None => Err(ElfValidationError::TooShort {
                actual_bytes: bytes.len(),
                minimum_bytes: Self::ELF_MAGIC.len(),
            }),
            Some(&magic) if magic == Self::ELF_MAGIC => Ok(Self { bytes }),
            Some(&actual_magic) => Err(ElfValidationError::InvalidMagic { actual_magic }),
        }
    }
}

impl AsRef<[u8]> for EbpfObjectBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self.bytes
    }
}

impl<'a> From<EbpfObjectBytes<'a>> for &'a [u8] {
    fn from(object_bytes: EbpfObjectBytes<'a>) -> Self {
        object_bytes.bytes
    }
}

/// Fail-closed error enum covering ELF validation and `SCHED_CLS` / TCX
/// classifier loading in `mado-bpf-loader` (`spec: architecture.md §2`,
/// `spec: datapath.md §1`).
#[derive(Debug, thiserror::Error)]
pub enum BpfLoaderError {
    /// Input bytes failed ELF header validation.
    #[error(transparent)]
    InvalidElfObject(#[from] ElfValidationError),

    /// Program symbol name failed validation.
    #[error(transparent)]
    InvalidProgramName(#[from] ProgramNameError),

    /// Kernel or caller supplied an unrecognized TCX verdict code.
    #[error(transparent)]
    UnknownTcxVerdict(#[from] UnknownTcxVerdictError),

    /// Parsing or initializing the eBPF ELF object in Aya failed.
    #[error("failed to load eBPF ELF object: {reason}")]
    EbpfLoadFailed {
        /// Diagnostic message from the underlying Aya loader.
        reason: String,
    },

    /// Requested ELF symbol was not present in the loaded eBPF object.
    #[error("eBPF program `{program_name}` was not found in the loaded ELF object")]
    ProgramNotFound {
        /// Validated program name that could not be located.
        program_name: ProgramName,
    },

    /// Located ELF program was not a `BPF_PROG_TYPE_SCHED_CLS` classifier.
    #[error("eBPF program `{program_name}` is not a TC/TCX classifier (`SchedClassifier`)")]
    UnexpectedProgramType {
        /// Validated program name whose section type did not match.
        program_name: ProgramName,
    },

    /// Loading the classifier into the kernel (`BPF_PROG_LOAD`) failed.
    #[error("failed to load TCX classifier `{program_name}` into kernel: {reason}")]
    ProgramLoadFailed {
        /// Validated program name that failed verification or loading.
        program_name: ProgramName,
        /// Diagnostic message (including verifier output when available).
        reason: String,
    },
}

/// Convenience result alias for `mado-bpf-loader` operations.
pub type Result<T> = std::result::Result<T, BpfLoaderError>;

/// Kernel-loaded `BPF_PROG_TYPE_SCHED_CLS` (TCX-compatible) classifier handle
/// (`spec: architecture.md §2`, `spec: datapath.md §1`).
///
/// An instance can only be constructed through [`LoadedSchedClassifier::load`],
/// ensuring the underlying [`Ebpf`] object stays alive for as long as the
/// loaded classifier handle exists.
#[derive(Debug)]
pub struct LoadedSchedClassifier {
    ebpf: Ebpf,
    program_name: ProgramName,
}

impl LoadedSchedClassifier {
    /// Parses `object_bytes`, locates `program_name` as a [`SchedClassifier`],
    /// and loads it into the kernel via `BPF_PROG_LOAD`.
    ///
    /// # Errors
    ///
    /// - [`BpfLoaderError::EbpfLoadFailed`] if ELF parsing fails.
    /// - [`BpfLoaderError::ProgramNotFound`] if `program_name` is absent.
    /// - [`BpfLoaderError::UnexpectedProgramType`] if `program_name` is not a
    ///   `SchedClassifier`.
    /// - [`BpfLoaderError::ProgramLoadFailed`] if kernel verification or
    ///   `BPF_PROG_LOAD` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use mado_bpf_loader::{
    ///     BpfLoaderError, EbpfObjectBytes, LoadedSchedClassifier, ProgramName, TcxVerdict,
    /// };
    ///
    /// let verdict = TcxVerdict::try_from(0_u32)?;
    /// assert_eq!(verdict, TcxVerdict::Pass);
    ///
    /// let truncated_elf = EbpfObjectBytes::try_from(b"\x7fELF\x02\x01\x01\x00".as_slice())?;
    /// let program_name = ProgramName::try_from("router_mado_in_ingress")?;
    /// let result = LoadedSchedClassifier::load(truncated_elf, &program_name);
    /// assert!(matches!(result, Err(BpfLoaderError::EbpfLoadFailed { .. })));
    /// # Ok::<(), mado_bpf_loader::BpfLoaderError>(())
    /// ```
    pub fn load(object_bytes: EbpfObjectBytes<'_>, program_name: &ProgramName) -> Result<Self> {
        let mut ebpf =
            Ebpf::load(object_bytes.as_ref()).map_err(|error| BpfLoaderError::EbpfLoadFailed {
                reason: error.to_string(),
            })?;

        let program = ebpf.program_mut(program_name.as_ref()).ok_or_else(|| {
            BpfLoaderError::ProgramNotFound {
                program_name: program_name.clone(),
            }
        })?;

        let classifier: &mut SchedClassifier = program.try_into().map_err(|error| match error {
            ProgramError::UnexpectedProgramType => BpfLoaderError::UnexpectedProgramType {
                program_name: program_name.clone(),
            },
            other_error => BpfLoaderError::ProgramLoadFailed {
                program_name: program_name.clone(),
                reason: other_error.to_string(),
            },
        })?;

        classifier
            .load()
            .map_err(|error| BpfLoaderError::ProgramLoadFailed {
                program_name: program_name.clone(),
                reason: error.to_string(),
            })?;

        Ok(Self {
            ebpf,
            program_name: program_name.clone(),
        })
    }

    /// Returns the validated ELF symbol name of the loaded classifier.
    #[must_use]
    pub const fn program_name(&self) -> &ProgramName {
        &self.program_name
    }

    /// Borrows the loaded Aya [`SchedClassifier`] handle for kernel operations
    /// such as TCX attachment or `BPF_PROG_TEST_RUN`.
    ///
    /// # Errors
    ///
    /// - [`BpfLoaderError::ProgramNotFound`] or
    ///   [`BpfLoaderError::UnexpectedProgramType`] if the internal Aya handle
    ///   no longer contains the loaded classifier.
    pub fn classifier(&self) -> Result<&SchedClassifier> {
        let program_entry = self
            .ebpf
            .program(self.program_name.as_ref())
            .ok_or_else(|| BpfLoaderError::ProgramNotFound {
                program_name: self.program_name.clone(),
            })?;

        program_entry.try_into().map_err(|error| match error {
            ProgramError::UnexpectedProgramType => BpfLoaderError::UnexpectedProgramType {
                program_name: self.program_name.clone(),
            },
            other_error => BpfLoaderError::ProgramLoadFailed {
                program_name: self.program_name.clone(),
                reason: other_error.to_string(),
            },
        })
    }
}
