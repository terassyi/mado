---
name: mado-verify
description: >-
  Use when verifying Cargo dependency boundaries, running checks/tests/clippy,
  or checking workspace readiness before finishing an implementation step in Mado.
---

# Mado Verification Skill

## 1. 依存境界チェック（常時実行可能）

5 バイナリの禁止依存違反（直接依存＋**`cargo tree` による間接・推移的依存**）がないかを検証する：

```bash
bash .agents/skills/mado-verify/scripts/check-boundaries.sh
```

- ワークスペースの `Cargo.toml` が未作成の段階ではスキップして終了コード 0 を返す。
- 禁止依存が見つかると `cargo tree -i` で依存経路を表示し、非 0 で終了する。

## 2. Cargo / 形式検証チェック（Workspace 作成後）

変更範囲に応じて以下を実行する：

- 全体チェック（高速・基本）:
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo nextest run --workspace`（`cargo-nextest` 未導入時は `cargo test --workspace`）
- 形式検証（`ebpf-common/`・`proto/`・`formal/` 変更時）:
  - `cargo kani`（導入時）
  - TLA+ / Quint（`xtask` 整備後）
- eBPF 変更時:
  - `ebpf/` を対象にビルド & `BPF_PROG_TEST_RUN` の `rstest` を実行
