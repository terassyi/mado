//! Shared `no_std` eBPF ABI types for Mado host and router programs.
//!
//! All BPF-shared structs defined in this crate are `#[repr(C)]` with explicit
//! padding and zero external dependencies (`docs/design/abi-and-proto.md §2`,
//! `spec: datapath.md §1`, `spec: operations.md §1`).

#![no_std]
#![forbid(unsafe_code)]
