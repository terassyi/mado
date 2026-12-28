# Mado（窓）— AI エージェント運用ワークフロー

> 共通ルール: [../../AGENTS.md](../../AGENTS.md) ｜ 設計原則: [design-principles.md](design-principles.md) ｜ テスト戦略: [testing.md](testing.md) ｜ Git 規約: [git-workflow.md](git-workflow.md) ｜ 独立レビュー: [review-orchestration.md](review-orchestration.md)

AI エージェントが Mado を実装・レビューする際の作業単位、司令塔と `/goal` 実行セッションの 2 層分離、人間確認ゲート、自律判断の境界を定義する。

---

## 1. セッション構成（司令塔 × `/goal` 実行セッション）& エージェント分担

- **2 層セッションモデル（コンテキスト分離 & worktree 隔離）**:
  - **司令塔セッション（`main` worktree）**: ロードマップの最小 PR 粒度への分割、仕様・境界調査、人間との **ゲート A（外部仕様カード＋Goal 契約）合意**、専用 worktree（`.worktrees/<slug>`）とブランチの準備、最終確認後の commit / push / PR 作成を担う。
  - **実行セッション（`.worktrees/<slug>` × `/goal`）**: 合意済み Goal 契約を受け取り、Antigravity の **`/goal`（Goal Mode）** と `mado-goal-execute` スキルを用いて、`Red → Green → Refactor → 全検証 → ゲート B PASS` までをサンドボックス内で自律完遂する。独立ステップは別々の worktree × 別々の `/goal` セッションで並行実行できる。
  - **PR レビュー対応セッション（対象 PR の `.worktrees/<slug>`）**: GitHub レビューや CI 失敗の調査・客観評価・修正は専用セッションで実施し、司令塔セッションの文脈を汚染しない。
- **PR / ブランチ単位**: 原則 **1 小ステップ（責務別最小粒度）＝ 1 worktree / 1 ブランチ / 1 PR**。依存ステップはスタックド PR として前ステップのブランチから分岐する（詳細: [git-workflow.md §1](git-workflow.md)）。
- **Red / Green の独立分離と機械的無改変保証**:
  - 実装者がテストを甘くするリスクを構造的に防ぐため、**Red（テスト／形式不変条件作成）と Green（実装）を別サブエージェントに分離**する。
  - **Green 実装者は Red テストの編集を厳禁**とし、Red 確定直後に記録したテストファイルの `sha256sum` が Green 後も完全一致することを完了証跡として検証する。
  - テスト自体に不備・仕様齟齬がある場合は親へ差し戻し、**Red 担当サブエージェント（または人間）のみ**が修正する。
- **サブエージェントのモデル使い分け（能力ティア方針）**:
  - 既定は **`inherit`（親と同じモデル）** とし、特定モデル名のハードコードは避ける。
  - **軽量モデル**（例: `flash` / `flash_lite`）は、ファイル検索・ログ要約・単純な事実確認のみに限定する。
  - **Red / Green 実装・ゲート A 事前チェック・ゲート B 独立レビュー** では品質を落とさず、親同等以上（既定 `inherit`、高難度箇所でユーザー指定があれば上位ティア）を使う。

---

## 2. 実装フロー（人間確認は 2 箇所・実装検証は `/goal` 完全自律）

人間の確認は **【フェーズ 1】ゲート A（設計・Goal 契約合意）** と **【フェーズ 3】最終確認 & 公開（commit / push / PR）** の 2 箇所に集中させ、間の **【フェーズ 2】Red → Green → Refactor → 全検証 → ゲート B PASS** は専用 worktree で `/goal` により無停止自律実行する。

### フェーズ 1：設計合意 & Worktree 準備（司令塔セッション・人間と同期）

1. **対象ステップ確認 & 最小粒度分割**
   - [roadmap.md](roadmap.md) の対象ステップと `docs/spec/*.md` の不変条件、5 バイナリの禁止依存境界（`AGENTS.md` §4）を確認する。
   - 1 PR でレビュー可能な最小単位（例: `M0.3a`, `M0.3b`）へ責務分割する。
2. **【人間確認①】ゲート A：外部仕様カード & Goal 契約提示**
   - テスト（Red）や実装を書く **前に**、サブエージェントで **Spec / API 2 観点の事前チェック** を通したうえで、以下を **1 画面で判断できる「外部仕様カード＋Goal 契約」** として提示して合意を得る：
     - 追加・変更する型定義（newtype / enum / typestate 遷移図 / `#[repr(C)]` ABI 型）
     - **許可される `pub` 契約一覧**（最小可視性、標準 Trait 適用、`pub(crate)` 既定）
     - I/O・OS 依存境界の Mockable Trait（静的ディスパッチ既定 / 必要時のみ `Arc<dyn Trait>`）
     - 関数の外部仕様（引数・戻り値・純粋/副作用・発生源ごと 1:1 の `thiserror` enum）
     - 対応する仕様参照（`spec: <file>.md §X.Y`）と Spec / API 2 観点の事前チェック結果
     - **完了証跡リスト（Verification Matrix）**: 実行すべき検証コマンドと期待結果
     - 迷っている点・トレードオフ
3. **Worktree 準備 & `/goal` 起動ハンドオフ**
   - 専用 worktree（`.worktrees/<slug>`）とブランチを作成する。
   - 合意済み Goal 契約を添えた **`/goal` 起動プロンプト**（`mado-goal-execute` スキル指定）を提示し、フェーズ 2 の実行セッションへ渡す。

### フェーズ 2：`/goal` 自律実行（専用 worktree セッション・完全自律）

専用 worktree のセッションでユーザーが `/goal` を起動し、`mado-goal-execute` スキルに従って以下を無停止で完遂する：

1. **Red（独立サブエージェント）**
   - 合意済み外部仕様に基づき、先行テスト（L0/L1/L2/L3）と必要なら手書き Fake（`tests/`・`#[cfg(test)]` または dev-only クレートへ完全隔離）を作成する。
   - 重要な不変条件に `spec: <file>.md §X.Y` 参照タグを残す。
   - 期待どおり Red になる証跡ログを取得し、全テストファイルの `sha256sum` を記録する。
2. **Green（別サブエージェント・テスト編集厳禁）**
   - 合意した型・外部仕様に沿って最小実装を行い、Red テストを Green にする。
3. **Refactor & テスト無改変検証 & 全検証ゲート**
   - テストファイルの `sha256sum` が Red 時点と完全一致することを確認する。
   - `cargo fmt --all -- --check`、`check-boundaries.sh`、`cargo clippy --workspace --all-targets --locked -- -D warnings`（および `--all-features`）、`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`（および `--all-features`）、対象テスト（doctest・L0/L2 含）をすべて通す。
4. **ゲート B（3 観点独立並列レビュー）**
   - 3 体の read-only サブエージェント（仕様検証・外部仕様・技術的妥当性）を並列実行する。
   - `External API & Types Reviewer` はゲート A の許可 `pub` 契約一覧と実 diff を突合し、契約外の `pub` 露出を検出する。
   - `[blocker]` をすべて解消し、再検証・再レビューで `PASS`（または正当な根拠付き `PASS_WITH_WARNINGS` かつ `[blocker]` 0 件）になるまで自律反復する。
5. **停止境界（サンドボックス内完結）**
   - **`git commit`・`git push`・`gh` による PR 作成は実行しない**（サンドボックス承認による途中停止を防ぎ、人間の最終確認を必ず挟むため）。
   - 定型の **Goal 完了証跡レポート**（変更ファイル・公開 API 差分・Red 失敗証跡・テスト `sha256sum` 一致証明・検証結果表・ゲート B Verdict・推奨コミット分割案・未検証事項/残リスク）を出力してゴール達成とする。

### フェーズ 3：【人間確認②】最終確認 & 公開（commit / push / PR）

- 人間はフェーズ 2 の **Goal 完了証跡レポート** と `git diff` を確認する。
- 承認後、責務別に粒度細かくコミットし、ユーザー確認を経て `git push` および PR 作成を行う。
- PR マージ後は不要になった `.worktrees/<slug>` とローカルブランチを片付ける。

---

## 3. 自律ループの停止条件・人間エスカレーション

**仕様や設計の曖昧さを検知したら、`/goal` ループ中であっても独断で仮定・緩和せず、必ず `BLOCKED` 報告を出して停止する。**

必ず停止して人間へエスカレーションする条件:
- ゲート A で合意した **外部仕様カード・許可 `pub` 契約からの逸脱** が必要になったとき
- 同一エラーまたはゲート B の同一 `BLOCK` 指摘が **2 回連続** したとき（状況・根拠・選択肢を整理して提示）
- `docs/spec/` に未記載・曖昧な箇所があり、推測で埋める必要があるとき（`Spec Compliance Reviewer` も `BLOCK` とする）
- `docs/spec/` 自体の矛盾・欠陥・非現実的な要件を見つけたとき（コード側で無理に辻褄を合わせず、根拠・影響範囲・仕様変更案を提示して ADR / 仕様更新を先に合意）
- **既存の公開 API / CRD スキーマ / ABI レイアウト（32B `PtSessionVal` 等）への破壊的変更** が必要なとき
- **`unsafe` ブロックの新規追加・権限境界（Cargo 禁止依存・capabilities・seccomp）の変更** が必要なとき
- 新しい外部クレートを `Cargo.toml` に追加したいとき（必要理由・保守状況・FIPS/依存境界への影響を添えて確認）
- **`git push`（`--force-with-lease` 含む）および GitHub 書込操作を実行するとき**（`main` への直 push は禁止。hooks でも常に `ask` を強制）
- v0.1.0 スコープ外（SPIFFE 実体実装・Geneve Opt-Out 実装・実機 NIC 前提）に触れる判断が必要なとき

**技術的公平さ・非迎合の徹底**:
- ユーザーの意見・誘導・前提にも無批判に靡かない。
- 仕様・型安全・セキュリティ・技術的根拠に照らして問題やトレードオフがあれば、賛同せず率直に異論・リスク・代替案を提示する。
- 根拠が足りない判断は「正しい／問題ない」と断定せず、未検証事項として明示する。

確認不要で進めてよいこと:
- 合意済みの Goal 契約（型・`pub` 範囲・シグネチャ・依存境界）内での Red / Green / Refactor / 検証 / ゲート B 解消（フェーズ 2 の自律区間）
- ドキュメントの誤字修正・リンク整合修正

---

## 4. 仕様トレーサビリティ & 進捗の正本

- **仕様トレーサビリティ**: 重要な不変条件は、テスト / Kani / TLA+ およびコードコメントに `spec: <file>.md §X.Y` の参照タグを必須で残す。
- **進捗の正本**: Git 履歴・PR・[roadmap.md](roadmap.md)・[architecture-decisions/](architecture-decisions/) とする。別途の進捗ログファイルは持たない（二重管理を防ぐ）。
