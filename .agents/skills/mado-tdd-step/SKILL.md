---
name: mado-tdd-step
description: >-
  Use when implementing a milestone step (M0.1 through M7.3) from docs/development/roadmap.md
  using Mado's strict clean-room TDD and formal verification workflow (Gate A -> Red -> Green -> Refactor -> Gate B).
---

# Mado TDD Step Workflow

[docs/development/roadmap.md](../../../docs/development/roadmap.md) の 1 ステップ（原則 **1 ステップ＝1 セッション / 1 ブランチ / 1 PR**）を、厳格 TDD で進める手順。
正本: [docs/development/agent-workflow.md](../../../docs/development/agent-workflow.md)

## 手順

1. **対象ステップの前提確認**
   - `docs/development/roadmap.md` で対象ステップの先行テスト／証明 (Red) を読む。
   - 対応する `docs/spec/*.md` の必須不変条件・境界値と 5 バイナリ禁止依存（`AGENTS.md` §4）を確認する。
   - v0.1.0 スコープ外（SPIFFE 実体実装・実機 NIC 前提）を持ち込まない。

2. **【人間確認①】ゲート A：外部仕様カード提示**
   - Red や実装を書く前に、**Spec / API 2 観点の事前チェック** を通し、以下を 1 画面の「外部仕様カード」として人間に提示して合意を得る：
     - 型定義（newtype / enum / typestate 遷移図 / `#[repr(C)]` ABI 型）
     - I/O・OS 境界の Mockable Trait（静的ディスパッチ既定 / 必要時のみ `Arc<dyn Trait>`）
     - 関数の外部仕様（引数・戻り値・純粋/副作用・1:1 の細かい `thiserror` enum）
     - 仕様参照（`spec: <file>.md §X.Y`）、事前チェック結果、迷っている点

3. **Red（独立サブエージェント）**
   - 実装担当とは **別のサブエージェント** でテスト（L0〜L3）と必要なら手書き Fake（`test_support`）を作成する。
   - 重要な不変条件には `spec: <file>.md §X.Y` 参照タグを必須で残す。
   - 実行して期待どおり **Red** になることを確認する。

4. **Green（別サブエージェント・テスト編集禁止）**
   - 合意した外部仕様に沿って最小実装を行い、Green にする。
   - **Green 側は Red テストの編集を原則禁止**。テスト不備を見つけたら親へ差し戻し、Red 担当（または人間）のみが修正する。

5. **Refactor & ゲート B（3 観点独立レビュー・自律実行）**
   - `cargo fmt -- --check`、`cargo clippy --workspace --all-targets --all-features -- -D warnings`、`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`、対象テスト（doctest 含）、`bash .agents/skills/mado-verify/scripts/check-boundaries.sh` を実行する。
   - `mado-orchestrate-review` スキルで 3 観点（仕様検証・外部仕様・技術的妥当性）の並列レビューを実行する。
   - 同一エラーまたは `BLOCK` 指摘が **2 回連続** したら停止して人間にエスカレーションする。

6. **【人間確認②】最終 PR / コミット確認**
   - サマリー（変更概要・3 観点 Verdict・検証結果・未検証事項・残るリスク）＋外部仕様の差分を簡潔に提示する。
