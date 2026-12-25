#!/usr/bin/env bash
set -euo pipefail

# Mado 5 バイナリの禁止依存境界チェック
# 正本: AGENTS.md §4 / docs/development/roadmap.md §2

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -f "Cargo.toml" ]]; then
  echo "[mado-check-boundaries] Cargo.toml not found yet; skipping."
  exit 0
fi

violations=0

check_manifest() {
  local manifest="$1"
  local component="$2"
  shift 2
  local forbidden=("$@")

  if [[ ! -f "$manifest" ]]; then
    return 0
  fi

  local dep
  for dep in "${forbidden[@]}"; do
    # 依存セクション内のキー名として禁止依存が存在するか簡易チェック
    if python3 - "$manifest" "$dep" <<'PY'
import sys, tomllib
from pathlib import Path

manifest = Path(sys.argv[1])
forbidden = sys.argv[2]
data = tomllib.loads(manifest.read_text(encoding="utf-8"))

sections = [
    data.get("dependencies", {}),
    data.get("build-dependencies", {}),
]
for target in data.get("target", {}).values():
    sections.append(target.get("dependencies", {}))
    sections.append(target.get("build-dependencies", {}))

found = False
for sec in sections:
    if not isinstance(sec, dict):
        continue
    if forbidden in sec:
        found = True
        break
    for k, v in sec.items():
        if isinstance(v, dict) and v.get("package") == forbidden:
            found = True
            break
    if found:
        break

sys.exit(0 if found else 1)
PY
    then
      echo "ERROR: [$component] $manifest has forbidden dependency: $dep" >&2
      violations=$((violations + 1))
    fi
  done
}

check_manifest "node-agent/Cargo.toml" "mado-node-agent" mado-tls mado-tunnel quinn h3 rustls
check_manifest "gateway/Cargo.toml" "mado-gateway" kube-rs kube mado-crd
check_manifest "controller/Cargo.toml" "mado-controller" aya aya-ebpf mado-bpf-loader rtnetlink
check_manifest "ctl/Cargo.toml" "madoctl" aya aya-ebpf mado-bpf-loader mado-tunnel

if [[ "$violations" -gt 0 ]]; then
  echo "[mado-check-boundaries] Found $violations boundary violation(s)." >&2
  exit 1
fi

echo "[mado-check-boundaries] OK"
