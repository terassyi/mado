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

# Validate tests/envtest/envtest.sha512 strictly and emit key=value metadata.
envtest-metadata:
    @checksum_file="tests/envtest/envtest.sha512"; \
    line_count="$(awk 'END { print NR }' "${checksum_file}")"; \
    last_byte="$(tail -c 1 "${checksum_file}" | od -An -tx1 | tr -d '[:space:]')"; \
    if [ "${line_count}" -ne 1 ] || [ "${last_byte}" != "0a" ]; then \
        echo "error: ${checksum_file} must contain exactly one newline-terminated line" >&2; \
        exit 1; \
    fi; \
    line="$(cat "${checksum_file}")"; \
    if [[ ! "${line}" =~ ^[0-9a-f]{128}\ \ (envtest-v(([0-9]+\.[0-9]+)\.[0-9]+)-linux-amd64\.tar\.gz)$ ]]; then \
        echo "error: unexpected format in ${checksum_file}: ${line}" >&2; \
        exit 1; \
    fi; \
    printf 'archive=%s\nversion=envtest-v%s\nminor=%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"

# Verify tests/envtest/envtest.sha512 minor version matches Cargo.toml k8s-openapi feature.
check-envtest-version-sync:
    envtest_minor="$(just envtest-metadata | sed -n 's/^minor=//p')"; \
    openapi_feature="$(sed -nE 's/^k8s-openapi = .*features = \["v([0-9]+)_([0-9]+)"\].*/\1.\2/p' Cargo.toml)"; \
    if [ -z "${envtest_minor}" ] || [ -z "${openapi_feature}" ] || [ "${envtest_minor}" != "${openapi_feature}" ]; then \
        echo "error: Kubernetes version mismatch: tests/envtest/envtest.sha512='${envtest_minor}' vs Cargo.toml k8s-openapi='${openapi_feature}'" >&2; \
        exit 1; \
    fi

# Run version-sync, Clippy, Rustdoc, and zero-ring checks for mado-envtest.
lint-envtest: check-envtest-version-sync
    cargo clippy -p mado-envtest --all-targets --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc -p mado-envtest --no-deps --locked
    ring_tree="$(cargo tree -p mado-envtest --locked --target all --all-features -i ring -e all)"; \
    if [ -n "${ring_tree}" ]; then \
        echo "error: forbidden ring dependency detected in mado-envtest:" >&2; \
        printf '%s\n' "${ring_tree}" >&2; \
        exit 1; \
    fi

# Run unit, compile-time, and doctests for mado-envtest.
test-envtest-unit:
    cargo test -p mado-envtest --locked --lib --tests
    cargo test -p mado-envtest --locked --doc

# Run ignored L2B envtest smoke tests (requires KUBEBUILDER_ASSETS).
test-envtest:
    cargo test -p mado-envtest --locked --test l2b_apiserver_smoke -- --ignored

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
ci-lint: check-toolchain-sync check-envtest-version-sync
    pinact run --check --verify
    actionlint
    shellcheck .agents/skills/mado-verify/scripts/check-boundaries.sh

# Run full local CI verification suite (standalone `test-ebpf`, `verify-kani`, and `verify-tla` run in dedicated jobs / explicitly).
ci: format-check check-boundaries lint doc test test-fips test-doc ci-lint
