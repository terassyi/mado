# Mado（窓）— デザインドキュメント（`docs/design/`）

`docs/spec/` が **何を満たすべきか（仕様・不変条件）**、`docs/development/` が **どう開発・検証するか（規約・ワークフロー）** であるのに対し、`docs/design/` は **どの型・typestate・Trait・モジュール・エラー構造で実装するか（現行の設計図）** をまとめる生きたドキュメントです。

- 個別のトレードオフや意思決定の履歴（なぜそう選んだか）は [../development/architecture-decisions/](../development/architecture-decisions/)（ADR）に残す。
- 仕様本文は複製せず、必ず `docs/spec/*.md §X.Y` への参照でつなぐ。

## 一覧

| ドキュメント | 対象領域 | 状態 |
|---|---|---|
| [overview.md](overview.md) | 全体デザイン（クレート層構造・依存グラフ・共通型/Trait/エラー設計・バイナリ配線） | Draft |
