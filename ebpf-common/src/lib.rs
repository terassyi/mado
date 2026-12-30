//! Shared `no_std` eBPF ABI types for Mado host and router programs.
//!
//! All BPF-shared structs defined in this crate are `#[repr(C)]` with explicit
//! padding and zero external dependencies (`docs/design/abi-and-proto.md §2`,
//! `spec: datapath.md §1`, `spec: operations.md §1`).

#![no_std]
#![forbid(unsafe_code)]

// spec: docs/development/testing.md §3.5
#[cfg(kani)]
mod verification_smoke {
    const UPPER_BOUND: u8 = 8;

    #[kani::proof]
    fn verify_smoke_bounded_increment_holds() {
        let value: u8 = kani::any();
        kani::assume(value < UPPER_BOUND);

        let incremented = value + 1;

        kani::assert(
            incremented <= UPPER_BOUND,
            "incremented value must remain within UPPER_BOUND",
        );
        kani::cover!(
            incremented == UPPER_BOUND,
            "upper boundary must remain reachable after kani::assume"
        );
    }

    #[kani::proof]
    #[kani::should_panic]
    fn verify_smoke_intentional_violation_fails() {
        let value: u8 = kani::any();
        kani::assume(value == UPPER_BOUND - 1);

        let incremented = value + 1;

        core::assert!(incremented < UPPER_BOUND);
    }
}
