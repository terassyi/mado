set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes.
default:
    @just --list

# Fast workspace type check.
check:
    cargo check --workspace --all-targets --locked

# Format all workspace Rust code.
format:
    cargo fmt --all

# Check formatting without modifying files.
format-check:
    cargo fmt --all -- --check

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

# Run full local CI verification suite (matches GitHub Actions CI).
ci: format-check check-boundaries lint doc test test-fips test-doc ci-lint
