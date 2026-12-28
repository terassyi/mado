# syntax=docker/dockerfile:1.10

# Pinned Rust toolchain (matching rust-toolchain.toml) and distroless runtime images.
ARG RUST_IMAGE=rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG DISTROLESS_IMAGE=gcr.io/distroless/cc-debian12:latest@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa
ARG DISTROLESS_NONROOT_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG CARGO_CHEF_VERSION=0.1.79

# Shared build environment with pinned cargo-chef, mold, and aws-lc-fips toolchain.
FROM ${RUST_IMAGE} AS chef
ARG CARGO_CHEF_VERSION
WORKDIR /workspace

ENV CC=clang \
    CXX=clang++

RUN apt-get update && apt-get install -y --no-install-recommends \
        clang \
        cmake \
        golang-go \
        mold \
        perl \
    && rm -rf /var/lib/apt/lists/* \
    && cargo install --locked --version "${CARGO_CHEF_VERSION}" cargo-chef

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# Per-binary isolated builder stages prevent Cargo feature unification across
# the 5 binaries and exclude dev-only xtask from release builds
# (spec: architecture.md §2, AGENTS.md §4).
# .cargo/config.toml is copied before `cargo chef cook` so rustflags (-fuse-ld=mold)
# match identically between cook and build.

FROM chef AS builder-node-agent
COPY .cargo/config.toml .cargo/config.toml
COPY --from=planner /workspace/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release --locked --package mado-node-agent --bin mado-node-agent --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --package mado-node-agent --bin mado-node-agent

FROM chef AS builder-router
COPY .cargo/config.toml .cargo/config.toml
COPY --from=planner /workspace/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release --locked --package mado-router --bin mado-router --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --package mado-router --bin mado-router

FROM chef AS builder-gateway
COPY .cargo/config.toml .cargo/config.toml
COPY --from=planner /workspace/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release --locked --package mado-gateway --bin mado-gateway --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --package mado-gateway --bin mado-gateway

FROM chef AS builder-controller
COPY .cargo/config.toml .cargo/config.toml
COPY --from=planner /workspace/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release --locked --package mado-controller --bin mado-controller --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --package mado-controller --bin mado-controller

FROM chef AS builder-ctl
COPY .cargo/config.toml .cargo/config.toml
COPY --from=planner /workspace/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release --locked --package madoctl --bin madoctl --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --package madoctl --bin madoctl

# Verification target ensuring the container toolchain builds mado-tls with FIPS 140-3
# (aws-lc-fips-sys) cleanly (spec: architecture.md §1).
FROM chef AS fips-toolchain-check
COPY .cargo/config.toml .cargo/config.toml
COPY --from=planner /workspace/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release --locked --package mado-tls --features fips --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --package mado-tls --features fips

# 5 isolated single-binary runtime images enforcing privilege separation (spec: architecture.md §2).

# Host-privileged netkit/bpffs wiring DaemonSet; network unexposed (no EXPOSE),
# CAP_SYS_ADMIN + CAP_NET_ADMIN + CAP_BPF only, readOnlyRootFilesystem + seccomp.
FROM ${DISTROLESS_IMAGE} AS mado-node-agent
LABEL org.opencontainers.image.source="https://github.com/terassyi/mado" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="mado-node-agent" \
      org.opencontainers.image.description="Mado host-privileged pod wiring and bpffs lifecycle DaemonSet"
USER 0:0
COPY --from=builder-node-agent /workspace/target/release/mado-node-agent /usr/local/bin/mado-node-agent
ENTRYPOINT ["/usr/local/bin/mado-node-agent"]

# Starts as UID 0 with allowPrivilegeEscalation: false and startup-only
# CAP_SETUID + CAP_SETGID, retains Pod-scoped CAP_BPF + CAP_NET_ADMIN + CAP_NET_RAW
# via PR_SET_KEEPCAPS, then drops to a dedicated non-root UID/GID and clears
# CAP_SETUID/CAP_SETGID before connecting to /run/mado/agent.sock (spec: architecture.md §2, ADR 0005).
FROM ${DISTROLESS_IMAGE} AS mado-router
LABEL org.opencontainers.image.source="https://github.com/terassyi/mado" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="mado-router" \
      org.opencontainers.image.description="Mado Workload-side L4 transparent RFC 9484 QUIC router DaemonSet"
USER 0:0
COPY --from=builder-router /workspace/target/release/mado-router /usr/local/bin/mado-router
ENTRYPOINT ["/usr/local/bin/mado-router"]

# Runs inside Kubernetes v1.37+ GA User Namespace (hostUsers: false) where UID 0
# maps to an unprivileged host UID with capabilities.drop: [ALL] and Pod-scoped
# CAP_NET_ADMIN + CAP_NET_RAW only (zero CAP_BPF / eBPF, spec: architecture.md §2, ADR 0008).
FROM ${DISTROLESS_IMAGE} AS mado-gateway
LABEL org.opencontainers.image.source="https://github.com/terassyi/mado" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="mado-gateway" \
      org.opencontainers.image.description="Mado Gateway-side RFC 9484 QUIC egress terminator and NAT Deployment"
USER 0:0
EXPOSE 4433/udp
COPY --from=builder-gateway /workspace/target/release/mado-gateway /usr/local/bin/mado-gateway
ENTRYPOINT ["/usr/local/bin/mado-gateway"]

FROM ${DISTROLESS_NONROOT_IMAGE} AS mado-controller
LABEL org.opencontainers.image.source="https://github.com/terassyi/mado" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="mado-controller" \
      org.opencontainers.image.description="Mado Kubernetes CRD reconciler and PodCertificateRequest signer"
USER 65532:65532
COPY --from=builder-controller /workspace/target/release/mado-controller /usr/local/bin/mado-controller
ENTRYPOINT ["/usr/local/bin/mado-controller"]

FROM ${DISTROLESS_NONROOT_IMAGE} AS madoctl
LABEL org.opencontainers.image.source="https://github.com/terassyi/mado" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="madoctl" \
      org.opencontainers.image.description="Mado operator diagnostic CLI"
USER 65532:65532
COPY --from=builder-ctl /workspace/target/release/madoctl /usr/local/bin/madoctl
ENTRYPOINT ["/usr/local/bin/madoctl"]
