//! Integration smoke harness verifying deterministic `proptest` execution for `mado-proto`.
//!
//! This file exercises `proptest` with only `default-features = false, features = ["std"]`
//! APIs, pins a fixed RNG seed and algorithm for reproducibility, and disables failure
//! persistence so test runs never leave `proptest-regressions/` artifacts in the working tree.
//! All helpers below are private smoke fixtures rather than production `mado-proto` domain logic.
//!
//! - spec: docs/development/roadmap.md §4 (M0.3)
//! - spec: docs/development/testing.md §1, §3.1, §3.4

#![forbid(unsafe_code)]

use std::fmt::Debug;

use proptest::prelude::{ProptestConfig, Strategy, any, prop_assert, prop_assert_eq};
use proptest::test_runner::{RngAlgorithm, RngSeed, TestCaseError, TestRunner};

const IPV4_MAXIMUM_PREFIX_LENGTH: u8 = 32;
// Fixed seed ("MADO" + M0.3 + 1) for deterministic, reproducible smoke runs.
const SMOKE_RANDOM_SEED: u64 = 0x4d41_444f_0003_0001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndpointPair {
    source_address: u32,
    destination_address: u32,
    source_port: u16,
    destination_port: u16,
}

impl EndpointPair {
    fn reversed(self) -> Self {
        Self {
            source_address: self.destination_address,
            destination_address: self.source_address,
            source_port: self.destination_port,
            destination_port: self.source_port,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SmokeValidationError {
    PrefixLengthOutOfRange {
        prefix_length: u8,
        maximum_prefix_length: u8,
    },
    CapacityOverflow,
    ReturnTableSmallerThanConntrack {
        conntrack_capacity: u32,
        return_table_capacity: u32,
    },
}

fn smoke_configuration() -> ProptestConfig {
    // Disable failure persistence so repeated CI and local runs never write
    // `proptest-regressions/` artifacts into the working tree (Gate A contract).
    // Pin the RNG algorithm and seed explicitly to override ambient
    // `PROPTEST_RNG_ALGORITHM` and `PROPTEST_RNG_SEED` while still inheriting
    // non-RNG defaults (such as `PROPTEST_CASES`) from `ProptestConfig::default()`.
    // spec: docs/development/testing.md §3.4
    ProptestConfig {
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(SMOKE_RANDOM_SEED),
        ..ProptestConfig::default()
    }
}

fn run_boundary_cases<T, F>(cases: &[T], check: &F) -> Result<(), String>
where
    T: Copy + Debug,
    F: Fn(T) -> Result<(), TestCaseError>,
{
    for &boundary_case in cases {
        check(boundary_case)
            .map_err(|error| format!("boundary case {boundary_case:?} failed: {error:?}"))?;
    }

    Ok(())
}

fn run_smoke_property<S, F>(strategy: &S, check: F) -> Result<(), String>
where
    S: Strategy,
    F: Fn(S::Value) -> Result<(), TestCaseError>,
{
    let configuration = smoke_configuration();
    let algorithm = configuration.rng_algorithm;
    let seed = configuration.rng_seed;
    let mut runner = TestRunner::new(configuration);

    // Include algorithm and seed explicitly because failure persistence is disabled.
    // spec: docs/development/testing.md §3.4
    runner.run(strategy, check).map_err(|failure| {
        format!("property failed (algorithm={algorithm}, seed={seed}): {failure}")
    })
}

fn checked_capacity_budget(
    base_capacity: u32,
    margin_capacity: u32,
) -> Result<u32, SmokeValidationError> {
    base_capacity
        .checked_add(margin_capacity)
        .ok_or(SmokeValidationError::CapacityOverflow)
}

fn validate_ipv4_prefix_length(prefix_length: u8) -> Result<u8, SmokeValidationError> {
    if prefix_length > IPV4_MAXIMUM_PREFIX_LENGTH {
        return Err(SmokeValidationError::PrefixLengthOutOfRange {
            prefix_length,
            maximum_prefix_length: IPV4_MAXIMUM_PREFIX_LENGTH,
        });
    }

    Ok(prefix_length)
}

fn validate_return_table_capacity(
    conntrack_capacity: u32,
    return_table_capacity: u32,
) -> Result<u32, SmokeValidationError> {
    // Models only the minimum lower-bound rule (`>= conntrack`) from
    // `docs/spec/datapath.md §4` (so `0` is allowed when `conntrack_capacity == 0`),
    // not the recommended 1.5x-2x sizing ratio in `docs/spec/datapath.md §2.2`.
    if return_table_capacity < conntrack_capacity {
        return Err(SmokeValidationError::ReturnTableSmallerThanConntrack {
            conntrack_capacity,
            return_table_capacity,
        });
    }

    Ok(return_table_capacity)
}

#[test]
fn endpoint_pair_reversal_is_an_involution() -> Result<(), String> {
    // spec: docs/development/roadmap.md §4 (M0.3)
    let strategy = (any::<u32>(), any::<u32>(), any::<u16>(), any::<u16>()).prop_map(
        |(source_address, destination_address, source_port, destination_port)| EndpointPair {
            source_address,
            destination_address,
            source_port,
            destination_port,
        },
    );

    run_smoke_property(&strategy, |endpoint_pair| {
        let reversed_once = endpoint_pair.reversed();
        let reversed_twice = reversed_once.reversed();

        prop_assert_eq!(
            reversed_once.source_address,
            endpoint_pair.destination_address
        );
        prop_assert_eq!(
            reversed_once.destination_address,
            endpoint_pair.source_address
        );
        prop_assert_eq!(reversed_once.source_port, endpoint_pair.destination_port);
        prop_assert_eq!(reversed_once.destination_port, endpoint_pair.source_port);
        prop_assert_eq!(reversed_twice, endpoint_pair);
        Ok(())
    })
}

#[test]
fn checked_capacity_budget_is_monotonic_and_commutative() -> Result<(), String> {
    // Cover the full non-overflowing sum range up to and including `u32::MAX`.
    // spec: docs/development/roadmap.md §4 (M0.3)
    let strategy = (0u32..=u32::MAX).prop_flat_map(|base_capacity| {
        (0u32..=(u32::MAX - base_capacity))
            .prop_map(move |margin_capacity| (base_capacity, margin_capacity))
    });
    let check_case = |(base_capacity, margin_capacity)| {
        let first_total =
            checked_capacity_budget(base_capacity, margin_capacity).map_err(|error| {
                TestCaseError::fail(format!("unexpected capacity overflow: {error:?}"))
            })?;
        let second_total =
            checked_capacity_budget(margin_capacity, base_capacity).map_err(|error| {
                TestCaseError::fail(format!("unexpected capacity overflow: {error:?}"))
            })?;

        prop_assert_eq!(first_total, second_total);
        prop_assert!(first_total >= base_capacity);
        prop_assert!(first_total >= margin_capacity);
        prop_assert_eq!(
            first_total.checked_sub(margin_capacity),
            Some(base_capacity)
        );
        Ok(())
    };

    run_boundary_cases(&[(0, 0), (u32::MAX, 0), (0, u32::MAX)], &check_case)?;
    run_smoke_property(&strategy, check_case)
}

#[test]
fn checked_capacity_budget_rejects_overflowing_inputs() -> Result<(), String> {
    // Every generated pair exceeds u32::MAX when added and must fail closed.
    // spec: docs/development/testing.md §3.1
    let strategy = (1u32..=u32::MAX).prop_flat_map(|base_capacity| {
        let minimum_overflowing_margin = (u32::MAX - base_capacity).saturating_add(1);
        (minimum_overflowing_margin..=u32::MAX)
            .prop_map(move |margin_capacity| (base_capacity, margin_capacity))
    });
    let check_case = |(base_capacity, margin_capacity)| {
        prop_assert_eq!(
            checked_capacity_budget(base_capacity, margin_capacity),
            Err(SmokeValidationError::CapacityOverflow)
        );
        Ok(())
    };

    run_boundary_cases(&[(1, u32::MAX), (u32::MAX, 1)], &check_case)?;
    run_smoke_property(&strategy, check_case)
}

#[test]
fn ipv4_prefix_length_validation_accepts_valid_range() -> Result<(), String> {
    // Every IPv4 prefix length from 0 through 32 inclusive must be accepted.
    // spec: docs/development/roadmap.md §4 (M0.3)
    let strategy = 0u8..=IPV4_MAXIMUM_PREFIX_LENGTH;
    let check_case = |prefix_length| {
        prop_assert_eq!(
            validate_ipv4_prefix_length(prefix_length),
            Ok(prefix_length)
        );
        Ok(())
    };

    run_boundary_cases(&[0, IPV4_MAXIMUM_PREFIX_LENGTH], &check_case)?;
    run_smoke_property(&strategy, check_case)
}

#[test]
fn ipv4_prefix_length_validation_rejects_out_of_range_values() -> Result<(), String> {
    // Every IPv4 prefix length above 32 must be rejected with the exact typed error.
    // spec: docs/development/testing.md §3.1
    let strategy = IPV4_MAXIMUM_PREFIX_LENGTH.saturating_add(1)..=u8::MAX;
    let check_case = |prefix_length| {
        let expected_error = SmokeValidationError::PrefixLengthOutOfRange {
            prefix_length,
            maximum_prefix_length: IPV4_MAXIMUM_PREFIX_LENGTH,
        };

        prop_assert_eq!(
            validate_ipv4_prefix_length(prefix_length),
            Err(expected_error)
        );
        Ok(())
    };

    run_boundary_cases(
        &[IPV4_MAXIMUM_PREFIX_LENGTH.saturating_add(1), u8::MAX],
        &check_case,
    )?;
    run_smoke_property(&strategy, check_case)
}

#[test]
fn return_table_capacity_validation_accepts_sized_tables() -> Result<(), String> {
    // Models only the minimum lower-bound rule (`>= conntrack`) from
    // `docs/spec/datapath.md §4`, allowing 0 when `conntrack_capacity == 0`,
    // rather than the recommended 1.5x-2x sizing ratio in `§2.2`.
    let strategy = (0u32..=u32::MAX).prop_flat_map(|conntrack_capacity| {
        (conntrack_capacity..=u32::MAX)
            .prop_map(move |return_table_capacity| (conntrack_capacity, return_table_capacity))
    });
    let check_case = |(conntrack_capacity, return_table_capacity)| {
        prop_assert_eq!(
            validate_return_table_capacity(conntrack_capacity, return_table_capacity),
            Ok(return_table_capacity)
        );
        Ok(())
    };

    run_boundary_cases(&[(0, 0), (u32::MAX, u32::MAX)], &check_case)?;
    run_smoke_property(&strategy, check_case)
}

#[test]
fn return_table_capacity_validation_rejects_undersized_tables() -> Result<(), String> {
    // Negative boundary property mirroring undersized return-table rejection.
    // spec: docs/development/testing.md §3.1
    let strategy = (1u32..=u32::MAX).prop_flat_map(|conntrack_capacity| {
        (0u32..conntrack_capacity)
            .prop_map(move |return_table_capacity| (conntrack_capacity, return_table_capacity))
    });
    let check_case = |(conntrack_capacity, return_table_capacity)| {
        let expected_error = SmokeValidationError::ReturnTableSmallerThanConntrack {
            conntrack_capacity,
            return_table_capacity,
        };

        prop_assert_eq!(
            validate_return_table_capacity(conntrack_capacity, return_table_capacity),
            Err(expected_error)
        );
        Ok(())
    };

    run_boundary_cases(&[(1, 0), (u32::MAX, u32::MAX - 1)], &check_case)?;
    run_smoke_property(&strategy, check_case)
}
