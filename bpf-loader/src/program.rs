//! Validated eBPF ELF object loading and `SCHED_CLS` / TCX classifier
//! primitives (`spec: architecture.md §1`, `spec: architecture.md §2`,
//! `spec: datapath.md §1`).
//!
//! All boundary inputs (ELF object bytes and ELF symbol names) are parsed into
//! validated types fail-closed before touching kernel BPF syscalls.

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use aya::programs::{ProgramError, SchedClassifier};
use aya::{Ebpf, EbpfError};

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

    /// Parsing or initializing the eBPF ELF object in Aya failed.
    #[error("failed to load eBPF ELF object: {source}")]
    EbpfLoadFailed {
        /// Underlying Aya loader error.
        #[source]
        source: EbpfError,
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
    #[error("failed to load TCX classifier `{program_name}` into kernel: {source}")]
    ProgramLoadFailed {
        /// Validated program name that failed verification or loading.
        program_name: ProgramName,
        /// Underlying Aya program error (including verifier output when
        /// available).
        #[source]
        source: ProgramError,
    },
}

/// Convenience result alias for `mado-bpf-loader` operations.
pub type Result<T> = std::result::Result<T, BpfLoaderError>;

/// Mockable OS/kernel boundary for loading validated eBPF `SCHED_CLS` / TCX
/// classifiers (`spec: architecture.md §2`, `spec: datapath.md §1`).
///
/// Production callers depend on this trait via static dispatch
/// (`impl SchedClassifierLoader`) and instantiate [`AyaSchedClassifierLoader`]
/// at the binary boundary, while tests substitute hand-written fakes without
/// invoking kernel BPF syscalls.
pub trait SchedClassifierLoader {
    /// Opaque handle representing a classifier already loaded into the kernel.
    type LoadedClassifier;

    /// Parses `object_bytes`, locates `program_name` as a `SCHED_CLS`
    /// classifier, and loads it into the kernel (`BPF_PROG_LOAD`).
    ///
    /// # Errors
    ///
    /// - [`BpfLoaderError::EbpfLoadFailed`] if ELF parsing fails.
    /// - [`BpfLoaderError::ProgramNotFound`] if `program_name` is absent.
    /// - [`BpfLoaderError::UnexpectedProgramType`] if `program_name` is not a
    ///   `SchedClassifier`.
    /// - [`BpfLoaderError::ProgramLoadFailed`] if kernel verification or
    ///   `BPF_PROG_LOAD` fails.
    fn load_classifier(
        &self,
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> Result<Self::LoadedClassifier>;
}

/// Production [`SchedClassifierLoader`] implementation backed by Aya and Linux
/// BPF syscalls (`spec: architecture.md §2`, `spec: datapath.md §1`).
///
/// # Examples
///
/// ```
/// use mado_bpf_loader::{
///     AyaSchedClassifierLoader, BpfLoaderError, EbpfObjectBytes, ProgramName,
///     SchedClassifierLoader,
/// };
///
/// let loader = AyaSchedClassifierLoader;
/// let truncated_elf = EbpfObjectBytes::try_from(b"\x7fELF\x02\x01\x01\x00".as_slice())?;
/// let program_name = ProgramName::try_from("router_mado_in_ingress")?;
/// let result = loader.load_classifier(truncated_elf, &program_name);
/// assert!(matches!(result, Err(BpfLoaderError::EbpfLoadFailed { .. })));
/// # Ok::<(), mado_bpf_loader::BpfLoaderError>(())
/// ```
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AyaSchedClassifierLoader;

impl SchedClassifierLoader for AyaSchedClassifierLoader {
    type LoadedClassifier = LoadedSchedClassifier;

    fn load_classifier(
        &self,
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> Result<Self::LoadedClassifier> {
        LoadedSchedClassifier::load(object_bytes, program_name)
    }
}

/// Kernel-loaded `BPF_PROG_TYPE_SCHED_CLS` (TCX-compatible) classifier handle
/// (`spec: architecture.md §2`, `spec: datapath.md §1`).
///
/// An instance can only be constructed through [`AyaSchedClassifierLoader`]
/// (via [`SchedClassifierLoader::load_classifier`]), ensuring the underlying
/// [`Ebpf`] object stays alive for as long as the loaded classifier handle
/// exists.
#[derive(Debug)]
pub struct LoadedSchedClassifier {
    ebpf: Ebpf,
    program_name: ProgramName,
}

impl LoadedSchedClassifier {
    pub(crate) fn load(
        object_bytes: EbpfObjectBytes<'_>,
        program_name: &ProgramName,
    ) -> Result<Self> {
        let mut ebpf = Ebpf::load(object_bytes.as_ref())
            .map_err(|source| BpfLoaderError::EbpfLoadFailed { source })?;

        let program = ebpf.program_mut(program_name.as_ref()).ok_or_else(|| {
            BpfLoaderError::ProgramNotFound {
                program_name: program_name.clone(),
            }
        })?;

        let classifier: &mut SchedClassifier =
            program.try_into().map_err(|source| match source {
                ProgramError::UnexpectedProgramType => BpfLoaderError::UnexpectedProgramType {
                    program_name: program_name.clone(),
                },
                other_error => BpfLoaderError::ProgramLoadFailed {
                    program_name: program_name.clone(),
                    source: other_error,
                },
            })?;

        classifier
            .load()
            .map_err(|source| BpfLoaderError::ProgramLoadFailed {
                program_name: program_name.clone(),
                source,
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

    /// Borrows the loaded Aya [`SchedClassifier`] handle for read-only kernel
    /// operations such as `BPF_PROG_TEST_RUN`.
    ///
    /// Mutable attachment operations (such as TCX attachment on `netkit`
    /// interfaces) are intentionally withheld until dedicated
    /// invariant-preserving attachment methods are introduced on
    /// [`LoadedSchedClassifier`].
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

        program_entry.try_into().map_err(|source| match source {
            ProgramError::UnexpectedProgramType => BpfLoaderError::UnexpectedProgramType {
                program_name: self.program_name.clone(),
            },
            other_error => BpfLoaderError::ProgramLoadFailed {
                program_name: self.program_name.clone(),
                source: other_error,
            },
        })
    }
}
