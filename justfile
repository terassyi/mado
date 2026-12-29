set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes.
default:
    @just --list

# Fast workspace type check.
check:
    cargo check --workspace --all-targets --locked

# Format all workspace and standalone ebpf Rust code.
format:
    cargo fmt --all
    cargo fmt --manifest-path ebpf/Cargo.toml

# Check formatting without modifying files (workspace + standalone ebpf crate).
format-check:
    cargo fmt --all -- --check
    cargo fmt --manifest-path ebpf/Cargo.toml -- --check

# Run Clippy with -D warnings (default features).
lint-default:
    cargo clippy --workspace --all-targets --locked -- -D warnings

# Run Clippy with -D warnings (--all-features, including FIPS).
lint-all-features:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Run Clippy for both default and --all-features builds.
lint: lint-default lint-all-features

# Build Rustdoc with warnings denied (default features).
doc-default:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Build Rustdoc with warnings denied (--all-features, including FIPS).
doc-all-features:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked

# Build Rustdoc for both default and --all-features builds.
doc: doc-default doc-all-features

# Run workspace unit and integration tests (prefers cargo-nextest; fail-closed in CI).
test:
    if command -v cargo-nextest >/dev/null 2>&1; then \
        cargo nextest run --workspace --locked; \
    elif [ "${CI:-}" = "true" ]; then \
        echo "error: cargo-nextest is required in CI" >&2; \
        exit 1; \
    else \
        cargo test --workspace --locked --lib --bins --tests; \
    fi

# Run FIPS 140-3 tests (`aws-lc-fips`) for mado-tls (fail-closed in CI if cargo-nextest is missing).
test-fips:
    if command -v cargo-nextest >/dev/null 2>&1; then \
        cargo nextest run -p mado-tls --features fips --locked; \
    elif [ "${CI:-}" = "true" ]; then \
        echo "error: cargo-nextest is required in CI" >&2; \
        exit 1; \
    else \
        cargo test -p mado-tls --features fips --locked --lib --tests; \
    fi

# Run workspace doctests (default features).
test-doc-default:
    cargo test --workspace --locked --doc

# Run FIPS doctests for mado-tls.
test-doc-fips:
    cargo test -p mado-tls --features fips --locked --doc

# Run all workspace doctests (default + FIPS).
test-doc: test-doc-default test-doc-fips

# Build the standalone mado-ebpf AOT ELF artifact (bpfel-unknown-none).
build-ebpf:
    cargo xtask build-ebpf

# Build mado-ebpf AOT and run privileged L2A BPF_PROG_TEST_RUN integration tests (requires CAP_SYS_ADMIN / CAP_BPF).
test-ebpf: build-ebpf
    cargo test -p mado-bpf-loader --test l2a_bpf_prog_test_run --locked -- --ignored

# Run Kani formal verification proofs for mado-ebpf-common (requires cargo-kani 0.69.0).
verify-kani:
    cargo run --locked --package xtask -- verify-kani

# Run TLA+ v1.7.4 smoke model checks inside the pinned Docker container (requires Docker).
verify-tla:
    cargo run --locked --package xtask -- verify-tla

# Run all standalone formal verification checks (Kani + TLA+).
verify-formal: verify-kani verify-tla

# Run formatting, Clippy, Rustdoc, and zero-ring checks for the standalone mado-envtest crate.
lint-envtest:
    cargo fmt --manifest-path test-support/envtest/Cargo.toml -- --check
    cargo clippy --manifest-path test-support/envtest/Cargo.toml --all-targets --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path test-support/envtest/Cargo.toml --no-deps --locked
    ring_tree="$(cargo tree --manifest-path test-support/envtest/Cargo.toml --locked --target all --all-features -i ring -e all)"; \
    if [ -n "${ring_tree}" ]; then \
        echo "error: forbidden ring dependency detected in mado-envtest:" >&2; \
        printf '%s\n' "${ring_tree}" >&2; \
        exit 1; \
    fi

# Run unit, compile-time, and doctests for the standalone mado-envtest crate.
test-envtest-unit:
    cargo test --manifest-path test-support/envtest/Cargo.toml --locked --lib --tests
    cargo test --manifest-path test-support/envtest/Cargo.toml --locked --doc

# Run ignored L2B envtest v1.37 smoke tests (requires KUBEBUILDER_ASSETS).
test-envtest:
    cargo test --manifest-path test-support/envtest/Cargo.toml --locked --test l2b_apiserver_smoke -- --ignored

# Verify 5-binary Cargo dependency boundaries (direct + transitive via cargo tree).
check-boundaries:
    bash .agents/skills/mado-verify/scripts/check-boundaries.sh

# Verify rust-toolchain.toml channel matches Dockerfile RUST_IMAGE tag.
check-toolchain-sync:
    toolchain_version="$(sed -n 's/^channel = "\([^"]*\)"/\1/p' rust-toolchain.toml)"; \
    docker_version="$(sed -n 's/^ARG RUST_IMAGE=rust:\([^@-]*\)-bookworm.*/\1/p' Dockerfile)"; \
    if [ -z "${toolchain_version}" ] || [ "${toolchain_version}" != "${docker_version}" ]; then \
        echo "error: Rust version mismatch: rust-toolchain.toml='${toolchain_version}' vs Dockerfile='${docker_version}'" >&2; \
        exit 1; \
    fi

# Validate GitHub Actions SHA pinning (+ tag verification), workflow syntax, shell scripts, and toolchain sync.
# Tip: set GITHUB_TOKEN locally if running repeatedly to avoid unauthenticated GitHub API rate limits.
ci-lint: check-toolchain-sync
    pinact run --check --verify
    actionlint
    shellcheck .agents/skills/mado-verify/scripts/check-boundaries.sh

# Run full local CI verification suite (standalone `test-ebpf`, `verify-kani`, and `verify-tla` run in dedicated jobs / explicitly).
ci: format-check check-boundaries lint doc test test-fips test-doc ci-lint
