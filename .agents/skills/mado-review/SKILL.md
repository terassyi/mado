---
name: mado-review
description: >-
  Use when self-reviewing changes, reviewing a PR, or checking proposed types, traits,
  and function signatures in Mado before or after implementation. Focuses on type design,
  public contracts, compile-time guardrails, spec invariants, and dependency boundaries.
---

# Mado Code & Signature Review

実装の枝葉ではなく、**型定義（型体）と関数の外部仕様（シグネチャ・契約）** を主戦場としてレビューする手順。
参照正本: [docs/development/design-principles.md](../../../docs/development/design-principles.md)、[docs/development/code-style.md](../../../docs/development/code-style.md)、[docs/development/testing.md](../../../docs/development/testing.md)、[docs/development/git-workflow.md](../../../docs/development/git-workflow.md)

## 基本姿勢（技術的公平さ・非迎合）

- ユーザーや実装者の意見・方針に無批判に靡かない。正本仕様・型安全・技術的根拠のみで判定し、欠陥やトレードオフがあれば率直に指摘する。
- 根拠のない賛同や「おそらく大丈夫」という曖昧な結論を避け、未確認事項は明示する。

## レビュー順序（上から順に確認）

1. **型定義（型体）**
   - 不正な状態が `bool` の組み合わせや生の整数・文字列（`u32`, `String`, `&[u8]`）で表現可能になっていないか。
   - 状態遷移・ビルダー・ハンドシェイクに **typestate** が徹底されているか（遷移メソッドは `self` を消費して新状態を返すか、ZST マーカーで実行時コスト 0 か）。
   - `#[repr(C)]` ABI 型は明示パディング・サイズアサート・Kani 証明の対象になっているか。

2. **関数の外部仕様（シグネチャ・契約）**
   - 純粋ロジック（副作用ゼロ）と副作用境界（Mockable Trait）がシグネチャだけで区別できるか。
   - 変換・参照・生成などの操作に固有の inherent メソッド（`into_*` / `to_*` / `as_*` 等）を足す前に、**Rust 標準 Trait（`From`, `TryFrom`, `AsRef`, `Borrow`, `Display`, `FromStr`, `Default` 等）で表現できるか検討されているか**（標準 Trait と重複する独自メソッドを乱造していないか）。
   - 境界 Trait は静的ディスパッチ既定で、動的差し替えが必要な箇所のみ `Arc<dyn Trait>` になっているか。
   - エラー型は発生源・原因ごと **1 対 1 の細かい `thiserror` enum** とコンテキスト enum になっているか（文字列・汎用エラーで潰していないか）。
   - Rust 識別子（型・フィールド・関数・変数・モジュール）で不要な省略をしておらず、フルスペル原則（[code-style.md §7](../../../docs/development/code-style.md)）を守っているか。
   - `pub` 可視性が最小限（`pub(crate)` 基本）で、`pub type Result<T> = std::result::Result<T, Error>;` が揃っているか。

3. **コンパイル時ガードレール**
   - エージェントが誤った順序・未検証値・不正な型ペアで呼べない構造になっているか（私的コンストラクタ、sealed trait、Two-Trait マーカーパターン、関連定数付き Trait + 型パラメータアクセス）。
   - 純粋層・制御層で `#![forbid(unsafe_code)]` を維持し、許可クレートの `unsafe` に `// SAFETY:` があるか。
   - `for` / `while` や `let mut`、スライス添字 `[]`、不要な `unwrap()` / `expect()` が本番パスに混入していないか。

4. **仕様不変条件 & 依存境界**
   - 対象領域の `docs/spec/*.md` に矛盾しないか（詳細チェックは `mado-spec-review` スキルを併用）。
   - 5 バイナリの禁止依存境界に違反しないか（`bash .agents/skills/mado-verify/scripts/check-boundaries.sh`）。
   - v0.1.0 スコープ外（SPIFFE 実体実装・実機 NIC 前提）や不要な外部クレートが混入していないか。

5. **テスト & ドキュメント**
   - 正常系だけでなく **否定条件（不正入力・違反状態の拒否）** が `rstest` 等で検証されているか。
   - 手書き Fake が `test_support` に隔離され、本番バイナリへ混入しないか。
   - `//!`（仕様/RFC 参照）、`# Errors`、runnable な `# Examples` doctest が適切に書かれているか。
   - `tokio` 常駐タスクに `CancellationToken` ＋明示的 `join` / drain があり、detached task がないか。

## 出力ルール

- **GitHub / PR レビューコメントは英語** で書く。
- 各指摘には Severity を付ける:
  - `[blocker]`: 型安全・不変条件・権限分離・セキュリティ・仕様違反。マージ不可。
  - `[should-fix]`: 外部仕様・エラー粒度・ガードレール・テスト不足など設計品質上の要修正。
  - `[nit]`: 読みやすさや命名などの軽微な改善（ノイズになる細かい好みだけの指摘は避ける）。
- 指摘は「問題箇所 → なぜ危険／不自然か → **具体的な型定義・関数シグネチャの改善案**」の順で簡潔に示す。
- 問題が見つからない項目は無理に埋めず、確認した範囲と残るリスク／未検証事項を短く添える。
