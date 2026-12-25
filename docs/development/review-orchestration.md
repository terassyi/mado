# Mado（窓）— サブエージェント独立レビュー & オーケストレーション規約

> 関連: [agent-workflow.md](agent-workflow.md) ｜ [design-principles.md](design-principles.md) ｜ [git-workflow.md](git-workflow.md)

Mado では、実装者（親エージェント）の自己正当化・見落としを防ぐため、**3 体の独立した read-only サブエージェント**を並列起動してレビューをオーケストレーションする。

---

## 1. レビュー領域（3 観点に限定）

レビューのノイズを減らし本質に集中するため、サブエージェントの責務は次の **3 観点のみ** に絞る。

| # | ロール | 検証対象 | 主な参照正本 |
|---|---|---|---|
| 1 | **Spec Compliance Reviewer**（仕様検証） | `docs/spec/*.md` の必須不変条件、5 バイナリ依存境界／権限分離、v0.1.0 スコープ外混入、Fail-Close 原則、仕様外の独断変更の有無 | `docs/spec/*.md`, `AGENTS.md` §3–4 |
| 2 | **External API & Types Reviewer**（外部仕様・型設計） | 型体（newtype / enum / typestate 徹底）、関数の外部仕様（引数・戻り値・純粋/副作用分離）、Mockable Trait 境界（静的ディスパッチ既定 / 必要時のみ `Arc<dyn Trait>`）、コンパイル時ガードレール（Two-Trait マーカー・私的コンストラクタ）、1:1 の細かい `thiserror` enum、最小可視性（`pub(crate)` 基本） | `docs/development/design-principles.md`, `docs/development/code-style.md` |
| 3 | **Technical Soundness Reviewer**（技術的妥当性） | Linux >= 6.7 / `netkit L3` / `TCX` / `aya-ebpf` ベリファイア制約・32B アライメント・5-tuple 戻り表（`BPF_NOEXIST`/FIN・RST 削除）・メモリ予算、`unsafe` と `// SAFETY:` の妥当性、`tokio` 構造化並行性・キャンセル安全性・デッドロック、セキュリティ／暗号上の欠陥、パニック経路、否定条件テストの抜け | `docs/spec/datapath.md`, `docs/spec/security-auth.md`, `docs/development/testing.md` |

フォーマット・細かな命名の好みなど、上記 3 観点に属さない指摘は原則扱わない（`rustfmt` / `clippy` に任せる）。

---

## 2. 独立性・技術的公平さの原則

1. **実装者・ユーザー双方に対して中立（非迎合）**
   - サブエージェントにも親エージェントにも「ユーザーの意見や実装者の意図に靡かず、技術的公平さを保つ」ことを義務づける。
   - 「ここは問題ないはず」「この方針で進めることにしたので OK にしてほしい」といった誘導文を含めない。
   - 欠陥や仕様矛盾がユーザー提案由来であっても、根拠を示して率直に `[blocker]` / `[should-fix]` として報告する。
2. **実装者から情報を絞って渡す**
   - サブエージェントには「変更差分（または提案する型・Trait・シグネチャ）」「対象マイルストーン／ステップ」「参照すべき仕様ファイルパス」のみを渡す。
3. **並列・独立実行（モデル品質維持）**
   - 3 体は互いに他方のレビュー結果を見せずに並列実行する。
   - モデルは既定 **`inherit`（親同等以上）** を維持し、3 観点レビューに軽量モデルは使わない（詳細: [agent-workflow.md §1](agent-workflow.md)）。
4. **Read-Only 徹底**
   - レビュー用サブエージェントはファイルを編集しない。修正は必ず親エージェントが集約・判断した後に行う。

---

## 3. 発動タイミング

- **ゲート A（事前レビュー）**: TDD の Red の前に、提案する **型定義・Trait・関数シグネチャ** に対して **#1 仕様検証・#2 外部仕様** の 2 観点を実行し、その結果を **外部仕様カード** に添えて人間へ提示する（詳細は [agent-workflow.md §2](agent-workflow.md)）。
- **ゲート B（PR / 完了前レビュー）**: Green & Refactor 後、`cargo fmt` / `clippy` / `doc` / テスト / `check-boundaries.sh` を通したうえで **3 体すべて** を並列実行する。

---

## 4. オーケストレーション手順（親エージェント）

1. **コンテキスト収集**: `git diff`（または提案シグネチャ一覧）、対象ステップ、関係する `docs/spec/*.md` パスを確定する。
2. **並列起動**: 3 体の `research` サブエージェントを同時に起動する（手順・プロンプト雛形は `.agents/skills/mado-orchestrate-review/SKILL.md`）。
3. **集約・重複排除**:
   - 各サブエージェントから同じ形式（`[blocker]` / `[should-fix]` / `[nit]`、対象箇所、根拠、改善案）で受け取る。
   - 重複指摘をまとめ、**観点間のトレードオフ・矛盾**（例: 仕様制約と型設計の衝突）があれば隠さず明示する。
4. **対応判定**:
   - `[blocker]` が 1 件でもあれば原則修正して再レビューする。**同一エラー / `BLOCK` が 2 回連続** した場合は停止して人間にエスカレーションする。
   - **仕様に未記載・曖昧な箇所** は推測で埋めず `BLOCK`（要確認）とし、**仕様自体の矛盾・欠陥** を見つけた場合はコードで辻褄を合わせず即停止して、根拠・影響範囲・仕様変更案（トレードオフ付き）を人間に提示する。
   - 重要な不変条件に `spec: <file>.md §X.Y` の参照タグが残っているかを `Spec Compliance Reviewer` が照合する。
   - `[should-fix]` は修正するか、見送る明確な理由（必要なら ADR 化）を記録する。
5. **報告**: 3 観点それぞれの結論・未解決事項・修正後の検証結果を簡潔にユーザーへ報告する（PR コメントへ転記する場合は英語）。

---

## 5. 共通出力フォーマット（サブエージェント向け）

各サブエージェントは以下のみを返す（余計な前置きや賛辞は不要）：

```text
## Verdict: PASS | PASS_WITH_WARNINGS | BLOCK

### Findings
- [blocker|should-fix|nit] <file:line or Type/fn name>
  - Why: <invariant / contract / technical risk violated>
  - Suggestion: <concrete fix (type/signature/design)>

### Checked Scope
- <files/specs/invariants actually verified>
- <anything not verifiable due to missing context>
```
