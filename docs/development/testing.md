# Mado（窓）— テスト戦略 & 形式検証方針

> 正本仕様: [../spec/README.md](../spec/README.md) ｜ ロードマップ: [roadmap.md](roadmap.md) ｜ 設計原則: [design-principles.md](design-principles.md)

Mado の全ステップは **Red → Green → Refactor** の厳格 TDD で進める。
ただし Red の前に必ず **型定義・Trait・関数シグネチャの外部仕様レビュー** を挟む（[agent-workflow.md](agent-workflow.md) 参照）。

---

## 1. テストピラミッド（L0〜L3）

| 層 | 対象 | ツール / 方式 | 実行タイミング |
|---|---|---|---|
| **L0 形式証明** | 分散プロトコル / ABI・認可不変条件 | **TLA+（or Quint）** ＋ **Kani** | モデル／契約変更時・PR 毎 |
| **L1 単体** | `proto`・純粋ロジック・状態遷移・typestate | **`rstest`（テーブルドリブン）** ＋ `proptest` | 常時（1〜2 秒） |
| **L2A eBPF 単体** | `aya-ebpf` 各プログラム | **`rstest` × `BPF_PROG_TEST_RUN`**（Linux >= 6.7） | PR 毎（数秒） |
| **L2B K8s API 単体** | Controller / CEL・AdmissionPolicy / CSR / Watch | **`setup-envtest`**（実 `kube-apiserver`+`etcd`）× `kube-rs` | PR 毎（十数秒） |
| **L3A データパス結合** | Agent + Router + GW + 実カーネル経路 | **Linux 6.7+ 5-`netns` トポロジ** | PR 毎（数十秒） |
| **L3B E2E** | シングル / マルチクラスタ + MCS + FRR | **最新 K8s `kind`**（1 クラスタ / 2 クラスタ） | PR 毎 / Merge・Nightly |

---

## 2. 手書き Fake & `test_support` 規約

- I/O・OS 依存境界には最初から **Mockable Trait** を切る（[design-principles.md §3](design-principles.md)）。
- テスト用実装は **手書き Fake** を基本とし、マクロベース mock クレート等の外部依存は最小限にする。
- Fake の配置場所:
  - 各クレートの `test_support` モジュール（`#[cfg(test)]`、または他クレートの統合テストから使う場合のみ dev-only feature）に置く。
  - **本番バイナリへテスト専用コードや Fake を絶対に混入させない。**

---

## 3. テスト作成の必須ルール

1. **否定条件のテストを必ず書く**
   - 認証・認可・PodCIDR 検証・Admission Policy（CEL）・戻り経路検証では、「正常に通る」と同等以上に **「不正入力が確実に拒否され、期待するエラー variant / ドロップ理由になること」** を検証する。
2. **テーブルドリブン（`rstest`）**
   - 境界値・Single-Stack（v4 only / v6 only）・Dual-Stack・異常系の組み合わせは `#[case(...)]` で網羅し、テスト名・ケース名は **英語** で意図が読めるようにする。
3. **コンパイル失敗によるガードレール検証（必要に応じて）**
   - 重要な typestate や sealed trait が不正な順序・未検証値での呼び出しを確実に防ぐことを確認する。
4. **決定性・スリープ排除**
   - 統合テストで固定 `sleep` を極力使わず、同期バリア・通知チャネル・タイムアウト付きポーリングを用いる。
   - 時刻・乱数に依存するロジックは境界 Trait 経由で Fake を注入し、決定的にテストする。
5. **形式検証（L0）**
   - `ebpf-common` の `#[repr(C)]` ABI 型はサイズ・アライメント・パディング不変条件（32B `PtSessionVal` 等）を Kani で証明する。
   - 壊れた不変条件が確実に Red になることを確認してから証明を確定する。

---

## 4. ステップ完了の最低基準（Definition of Done）

- 型体・外部仕様の事前レビューを通過している。
- 対象ステップの先行テスト（Red）が作成され、実装後に Green になっている。
- `cargo fmt -- --check`、`cargo clippy --workspace --all-targets --all-features -- -D warnings`、対象層のテストが通る。
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` と `cargo test --all-features --doc`（doctest）が通る。
- `.agents/skills/mado-verify/scripts/check-boundaries.sh` で依存境界違反が 0 である。
- 新規／変更した `pub` API やエラー variant が [design-principles.md](design-principles.md) と `docs/spec/` に矛盾しない。
