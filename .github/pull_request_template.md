## What & Why

<!-- Describe the change, roadmap step (e.g., M0.4), and related spec references (e.g., docs/spec/datapath.md §4.1). -->

- Roadmap step:
- Related spec: `spec: `

## Public Types & Signatures

<!-- Summarize new or changed types, typestates, traits, error enums, and function signatures. -->

## Stack

<!-- For stacked PRs, show the base branch and order (e.g., `main <- #12 <- **#13** <- #14`). Otherwise write `N/A`. -->

- Base branch: `main`
- Order: N/A

## Verification

- [ ] `cargo fmt -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`
- [ ] Tests (unit / doctest / Kani / TLA+ / `BPF_PROG_TEST_RUN` / `setup-envtest` / E2E as applicable)
- [ ] `bash .agents/skills/mado-verify/scripts/check-boundaries.sh`
- [ ] Independent 3-perspective review (Gate B) completed

## Scope / Non-Goals

<!-- Explicitly note anything intentionally deferred or out of scope for v0.1.0. -->
