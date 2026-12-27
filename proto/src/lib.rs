//! Pure protocol, policy compilation, and sharding core for Mado.
//!
//! This crate has zero async runtime, I/O, or syscall dependencies so all
//! invariants can be exhaustively verified with unit tests, property tests,
//! and Kani (`docs/design/abi-and-proto.md`).

#![forbid(unsafe_code)]
