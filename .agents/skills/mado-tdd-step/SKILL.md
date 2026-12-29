---
name: mado-tdd-step
description: >-
  Use in the coordinator session when preparing, reviewing Gate A, handing off to `/goal`,
  and finalizing a milestone step (M0.1 through M7.3) from docs/development/roadmap.md
  using Mado's two-phase clean-room TDD workflow.
---

# Mado TDD Step Workflow (Coordinator Flow)

[docs/development/roadmap.md](../../../docs/development/roadmap.md) の 1 ステップを最小 PR 粒度へ切り出し、**フェーズ 1（同期ゲート A）→ フェーズ 2（専用 worktree での `/goal` 自律実行）→ フェーズ 3（最終確認・公開）** で進める手順。
正本: [docs/development/agent-workflow.md](../../../docs/development/agent-workflow.md)

## フェーズ 1: 設計合意 & Worktree 準備（人間と同期）

1. **対象ステップの前提確認 & 最小粒度分割**
   - `docs/development/roadmap.md` で対象ステップの先行テスト／証明 (Red) を読む。
   - 対応する `docs/spec/*.md` の必須不変条件・境界値と 5 バイナリ禁止依存（`AGENTS.md` §4）を確認する。
   - **ロードマップ整合 & 単一正本チェック**: ディレクトリ配置・`Cargo.toml` の `members`/`exclude`・`[workspace.dependencies]` 集中管理が `docs/development/roadmap.md §2` および `docs/development/code-style.md §1` に一致することを確認する（新規トップレベルディレクトリや別 `Cargo.lock` の暗黙追加を禁止）。外部ツール／Kubernetes バージョンの正本は 1 箇所（`formal/*.sha256` や `tests/envtest/envtest.sha512` 等＋ `justfile` 同期検査）とし、`ci.yml` へバージョン文字列をハードコードしない。正本ドキュメント間に矛盾を見つけた場合は、Gate A 承認前に先に指摘する。
   - v0.1.0 スコープ外（SPIFFE 実体実装・Geneve Opt-Out 実装・実機 NIC 前提）を持ち込まない。
   - 責務が大きい場合は 1 PR でレビュー可能な最小単位（例: `M0.3a`, `M0.3b`）に分割する。

2. **【人間確認①】ゲート A：外部仕様カード & Goal 契約提示**
   - Red や実装を書く前に、**Spec / API 2 観点の事前チェック**（`mado-orchestrate-review`）を通し、以下を 1 画面の「外部仕様カード＋Goal 契約」として人間に提示して合意を得る：
     - 型定義（newtype / enum / typestate 遷移図 / `#[repr(C)]` ABI 型）
     - **許可される `pub` 契約一覧**（最小可視性、標準 Trait 適用、`pub(crate)` 既定）
     - I/O・OS 境界の Mockable Trait（静的ディスパッチ既定 / 必要時のみ `Arc<dyn Trait>`）
     - 関数の外部仕様（引数・戻り値・純粋/副作用・1:1 の細かい `thiserror` enum）
     - 仕様参照（`spec: <file>.md §X.Y`）、事前チェック結果、迷っている点・トレードオフ
     - **完了証跡リスト（Verification Matrix）**: `/goal` が PASS すべき検証コマンド一式

3. **専用 Worktree 作成 & `/goal` 起動ハンドオフ**
   - 合意後、`.worktrees/<slug>` とブランチを作成する。
   - 実行セッションでユーザーがそのまま実行できる **`/goal` プロンプト**（`mado-goal-execute` スキル・worktree パス・合意済み Goal 契約を含む）を提示する：
     ```text
     /goal Follow the `mado-goal-execute` skill inside `<worktree-path>` (branch `<branch>`) to complete `<step>` strictly under the approved Gate A Goal Contract below. Do NOT run `git commit`, `git push`, or GitHub writes; stop with the Evidence Bundle once Red -> Green -> Verify -> Gate B PASS all succeed (or stop immediately with BLOCKED if any escalation trigger fires).

     [Approved Gate A Goal Contract]
     ...
     ```

## フェーズ 2: `/goal` 自律実行（専用 worktree セッション）

- 専用 worktree の実行セッションで `mado-goal-execute` スキルにより `Red（sha256sum 記録） -> Green（テスト編集厳禁） -> テスト無改変確認 & 全検証 -> ゲート B（3 観点並列レビュー） -> 完了証跡レポート出力` を自律実行する。
- `/goal` を使わず同一セッションで直列実行する場合も、`mado-goal-execute` の Phase 1〜5 と同じ証跡・停止条件を満たすこと。

## フェーズ 3: 【人間確認②】最終確認 & 公開

- 実行セッションが出力した **Goal 完了証跡レポート** と `git diff` を確認する。
- 承認後、責務別にコミットを作成し、ユーザーの確認を経て `git push` および PR 作成を行う。
- PR にレビューや CI 失敗が来たら、同じ worktree の独立レビューセッションで客観評価・対応する。
