---
name: mado-goal-execute
description: >-
  Use inside a dedicated worktree session running `/goal` (Goal Mode) to autonomously
  execute Phase 2 of a Mado roadmap step (Red -> Green -> Verify -> Gate B PASS)
  strictly under an approved Gate A Goal Contract, ending with an evidence bundle
  without running `git commit`, `git push`, or GitHub writes.
---

# Mado Goal Execution Skill (Phase 2: Autonomous `/goal` Loop)

ゲート A で人間と合意済みの **Goal 契約（外部仕様カード・許可 `pub` 一覧・完了証跡条件・停止条件）** に従い、専用 worktree 内で `Red -> Green -> Refactor -> ゲート B PASS` までを無停止で自律完遂する手順。
正本: [docs/development/agent-workflow.md](../../../docs/development/agent-workflow.md)

---

## 0. 起動前提と絶対制約

1. **専用 worktree 隔離**: 必ず指定された `.worktrees/<slug>` 内のみで作業する。メインワークツリーおよび他ブランチには一切触れない。
2. **Goal 契約の事前確認**: 入力に「対象ステップ」「作業 worktree」「外部仕様カード（型・Trait・シグネチャ・エラー enum・許可 `pub` 一覧）」「仕様参照（`spec: ...`）」「完了検証コマンド」が揃っていることを確認する。欠落・矛盾があれば推測せず即座に `BLOCKED` で停止する。
3. **サンドボックス内完結（外部公開・Git 履歴操作禁止）**:
   - このスキルは **`git commit`・`git push`・`gh` による PR 作成/コメント投稿を一切実行しない**。
   - ワーキングツリー上の完成コード＋全検証 Green＋ゲート B PASS＋完了証跡レポートの出力をもってゴール達成とする。
4. **設計契約からの逸脱禁止**:
   - ゲート A で合意した公開 API・`pub` 範囲・エラー enum・依存境界を勝手に変更しない。
   - `.agents/rules/engineering-principles.md`（最小 `pub`、標準 Trait 最優先、本番/テスト完全分離、フルスペル命名、前提条件の過剰な実行時検査排除、自動フォールバック禁止）を厳守する。

---

## 1. 自律実行フェーズ（すべて証跡付きで通過する）

### Phase 1: Red（独立サブエージェント）
1. `invoke_subagent`（`TypeName: "self"`, `Model: "inherit"`, `Role: "<step> Red Test Author"`）を起動し、合意済みの外部仕様カードと `docs/spec/*.md` に基づいて先行テスト／形式検証（L0/L1/L2/L3）を作成する。
   - 重要な不変条件には `spec: <file>.md §X.Y` 参照タグを必須で残す。
   - 正常系だけでなく**否定条件（不正入力拒否）**を必ず網羅する。
   - テスト専用コード・Fake・定数は `tests/` または `#[cfg(test)]`（共有時は dev-only `publish = false` クレート）へ完全隔離し、本番クレートへ混ぜない。
2. テスト／形式検証を実行し、期待どおり **Red**（コンパイル未実装またはアサーション失敗）になる証跡ログを取得する。
3. Red 確定直後に、作成・変更した全テスト／形式検証ファイルの `sha256sum` を計算して記録する（テスト無改変チェックの基準値）。

### Phase 2: Green（別サブエージェント・テスト編集禁止）
1. Red とは **別の** `invoke_subagent`（`TypeName: "self"`, `Model: "inherit"`, `Role: "<step> Green Implementer"`）を起動し、合意済み外部仕様に沿って最小実装を行わせる。
   - プロンプトに **「テストファイルおよび形式検証ファイルの編集を厳禁とする。テストに仕様不備を見つけた場合は編集せず親へ報告せよ」** と明記する。
2. テスト不備の報告を受けた場合は、仕様とゲート A 契約に照らして妥当性を判定し、契約内であれば **Red 担当サブエージェントのみ** に修正させ、`sha256sum` 基準値を再記録してから Green を再開する。契約や仕様の曖昧さに踏み込む場合は `BLOCKED` 停止する。

### Phase 3: テスト無改変検証 & 全検証ゲート（Refactor 含む）
1. **テスト無改変証明**: Phase 1（または正当な Red 再記録）のテストファイル `sha256sum` と現在値を照合し、**全ファイル完全一致**を確認する。不一致があれば Green による不正改変とみなし差し戻す。
2. **ローカル検証コマンドを全件実行し、すべて終了コード 0 を確認する**:
   - `cargo fmt --all -- --check`
   - `bash .agents/skills/mado-verify/scripts/check-boundaries.sh`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
   - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`
   - 対象テスト（`cargo nextest run` または `cargo test --workspace --locked`、`--all-features`、`--doc`、および契約に含まれる L0/L2 検証コマンド）
   - ※ `ebpf/` を変更した場合は `cargo fmt --manifest-path ebpf/Cargo.toml -- --check` 等、契約記載の追加チェックも実行する。
3. 失敗した場合は原因を解析して修正し、再度 Phase 3 全体を通す。

### Phase 4: ゲート B（3 観点独立並列レビュー）
1. `mado-orchestrate-review` スキルに従い、3 体の read-only `research` サブエージェント（`Spec Compliance Reviewer` / `External API & Types Reviewer` / `Technical Soundness Reviewer`、`Model: "inherit"`）を並列起動する。
2. `External API & Types Reviewer` には **ゲート A の「許可された `pub` 契約一覧」** を明示的に渡し、契約外の `pub` 露出・標準 Trait の見落とし・テストコードの本番混入がないか突合させる。
3. 結果を集約し：
   - `[blocker]` が 1 件でもあれば修正（仕様・契約変更が必要な場合は停止）→ Phase 3 全検証 → 必要観点の再レビューを、`[blocker]` 0 件かつ 3 観点すべて `PASS`（または明確な根拠付き `PASS_WITH_WARNINGS`）になるまで反復する。
   - `[should-fix]` は妥当なものを修正し、見送る場合は技術的根拠をレポートへ明記する。

### Phase 5: 完了証跡レポート出力 & 停止
全条件を満たしたら、以下の **Goal 完了証跡レポート** を出力してゴール達成とする（`git commit` / `git push` は行わない）：

```text
## Goal Result: ACHIEVED

### Target & Worktree
- Step: <milestone step>
- Worktree / Branch: <path> / <branch>
- Spec References: <spec: file.md §X.Y, ...>

### Changed Files
- <file list from git status --short>

### Public API Diff vs Gate A Contract
- <all added/modified pub items; confirm zero drift from Gate A contract>

### Red -> Green & Test Integrity Evidence
- Red failure summary: <command + expected failure snippet>
- Test file sha256sum check: MATCH (<file count> files verified unchanged after Red)

### Verification Matrix
| Check | Command | Result |
|---|---|---|
| Format | ... | PASS |
| Boundaries | ... | PASS |
| Clippy | ... | PASS |
| Rustdoc | ... | PASS |
| Tests / L0 / L2 | ... | PASS (<summary>) |

### Gate B (3-Perspective Independent Review)
- Spec Compliance Reviewer: <Verdict>
- External API & Types Reviewer: <Verdict>
- Technical Soundness Reviewer: <Verdict>
- Resolved findings / rationale for any deferred [should-fix]: <summary>

### Suggested Commit Split (for human approval)
1. `<type>(<scope>): <summary>` — <files>

### Unverified Items & Remaining Risks
- <e.g., privileged L2A tests running in CI only>
```

---

## 2. 強制停止（`BLOCKED` エスカレーション）条件

以下のいずれかに該当した場合、無理に回避・テスト緩和・独自解釈をしてゴール達成扱いにしてはならない。即座に作業を止め、下記の `BLOCKED` レポートを出力して人間へ引き継ぐ：

1. **ゲート A 契約からの逸脱**（公開型・Trait・関数シグネチャ・エラー enum・許可 `pub` 範囲の変更）が必要になったとき。
2. **`docs/spec/` に未記載・曖昧・矛盾**が見つかったとき。
3. **新規外部クレート追加**、**新規 `unsafe` 追加**、または **権限境界（Cargo 禁止依存・capabilities・RBAC・seccomp）変更**が必要になったとき。
4. **同一エラー** または **ゲート B の同一 `[blocker]`** が **2 回連続** したとき。
5. **v0.1.0 スコープ外**（SPIFFE 実体実装・Geneve Opt-Out 実装・実機 NIC 前提）の判断が必要になったとき。

```text
## Goal Result: BLOCKED

### Trigger Condition
- <which stop condition fired>

### Evidence & Context
- <exact error / spec conflict / Gate B finding>

### Options & Trade-offs
1. <Option 1 + pros/cons>
2. <Option 2 + pros/cons>

### Worktree State
- <modified files so far; no commits created>
```
