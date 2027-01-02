#!/usr/bin/env bash
set -euo pipefail

# Mado 5-binary forbidden dependency boundary check (direct + transitive via cargo tree)
# Canonical rules: AGENTS.md §4 / docs/development/roadmap.md §2

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -f "Cargo.toml" ]]; then
  echo "[mado-check-boundaries] Cargo.toml not found yet; skipping."
  exit 0
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: [mado-check-boundaries] cargo is required to run boundary checks." >&2
  exit 1
fi

violations=0

check_package() {
  local pkg="$1"
  local manifest="$2"
  shift 2
  local forbidden=("$@")

  if [[ ! -f "$manifest" ]]; then
    return 0
  fi

  local deps_output
  if ! deps_output="$(cargo tree --locked -p "$pkg" --all-features -e normal,build --prefix none --format '{p}')"; then
    echo "ERROR: [$pkg] failed to inspect dependency graph via cargo tree." >&2
    violations=$((violations + 1))
    return 0
  fi

  local dep
  for dep in "${forbidden[@]}"; do
    # Match exact crate name at start of line (e.g. "kube v0.98.0 ...")
    if printf '%s\n' "$deps_output" | awk -v d="$dep" '$1 == d { found=1 } END { exit !found }'; then
      echo "ERROR: [$pkg] forbidden dependency detected (direct or transitive): $dep" >&2
      cargo tree --locked -p "$pkg" -e normal,build -i "$dep" >&2 || true
      violations=$((violations + 1))
    fi
  done
}

check_package "mado-node-agent" "node-agent/Cargo.toml" mado-tls mado-tunnel quinn h3 rustls mado-envtest
check_package "mado-router" "router/Cargo.toml" rtnetlink mado-envtest
check_package "mado-gateway" "gateway/Cargo.toml" aya aya-ebpf mado-bpf-loader rtnetlink mado-envtest
check_package "mado-controller" "controller/Cargo.toml" aya aya-ebpf mado-bpf-loader rtnetlink mado-envtest
check_package "madoctl" "ctl/Cargo.toml" aya aya-ebpf mado-bpf-loader mado-tunnel mado-envtest

if [[ "$violations" -gt 0 ]]; then
  echo "[mado-check-boundaries] Found $violations boundary violation(s)." >&2
  exit 1
fi

echo "[mado-check-boundaries] OK"
