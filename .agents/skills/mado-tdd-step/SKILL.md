---
name: mado-tdd-step
description: >-
  Use when implementing a milestone step (M0.1 through M7.3) from docs/development/roadmap.md
  using Mado's strict clean-room TDD and formal verification workflow (Red -> Green -> Refactor).
---

# Mado TDD Step Workflow

[docs/development/roadmap.md](../../../docs/development/roadmap.md) の 1 ステップを、クリーンルーム・厳格 TDD で進める手順。

## 手順

1. **対象ステップの前提確認**
   - `docs/development/roadmap.md` で対象ステップ（例: `M0.4`, `M2.1`）の **先行テスト / 証明 (Red)** の定義を読む。
   - 対応する正本仕様 `docs/spec/*.md` を読み、必須不変条件・エラー条件・境界値を洗い出す（必要なら `mado-spec-review` スキルを併用）。

2. **依存境界の確認**
   - 追加・変更するクレートが 5 バイナリの禁止依存（`AGENTS.md` §4）に違反しないことを確認する。
   - v0.1.0 スコープ外（SPIFFE 実体実装・実機 NIC 前提）を持ち込まない。

3. **【必須ゲート】型定義・Trait・関数シグネチャの事前提示 & レビュー**
   - テストや実装を書く前に、型体（newtype / enum / typestate / `#[repr(C)]`）、I/O・OS 境界の Mockable Trait（静的ディスパッチ既定 / 必要時のみ `Arc<dyn Trait>`）、関数の外部仕様（純粋/副作用・1:1 `thiserror` enum）を提示し、ユーザーの確認を得てから次へ進む（詳細: [docs/development/agent-workflow.md](../../../docs/development/agent-workflow.md)）。

4. **Red（失敗するテスト / 形式不変条件を先に書く）**
   - 対象層に応じたテストを作成する：
     - L0: TLA+ / Quint モデル検査、Kani proof harness
     - L1: `rstest`（テーブルドリブン）＋ `proptest`（手書き Fake は `test_support`）
     - L2A: `aya-ebpf` × `rstest` × `BPF_PROG_TEST_RUN`
     - L2B: `setup-envtest` × `kube-rs`
     - L3A/L3B: `netns` / `kind` E2E
   - 実行して **期待どおり Red になること** を確認する（まだ実装コードを書かない）。

5. **Green（最小実装）**
   - Red を通すための最小限のコードだけを書く。
   - 仕様にない機能や過度な抽象化は入れない。
   - テストが Green になることを確認する。

6. **Refactor & Verify**
   - 重複整理・命名改善を行い、テスト・`clippy -D warnings`・依存境界チェックを再実行する。
   - 実装の完了内容と実行した検証コマンドの結果を報告する。
