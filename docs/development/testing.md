# Mado（窓）— テスト戦略 & 形式検証方針

> 正本仕様: [../spec/README.md](../spec/README.md) ｜ ロードマップ: [roadmap.md](roadmap.md) ｜ 設計原則: [design-principles.md](design-principles.md)

Mado の全ステップは **Red → Green → Refactor** の厳格 TDD で進める。
ただし Red の前に必ず **型定義・Trait・関数シグネチャの外部仕様レビュー** を挟む（[agent-workflow.md](agent-workflow.md) 参照）。

---

## 1. テストピラミッド（L0〜L3）

| 層 | 対象 | ツール / 方式 | 実行タイミング |
|---|---|---|---|
| **L0 形式証明** | 分散プロトコル / ABI・認可不変条件 | **TLA+**（v1.7.4 固定コンテナ）＋ **Kani** | モデル／契約変更時・PR 毎 |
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
  - 単一クレート完結のものは対象クレートの `#[cfg(test)]`（`test_support` モジュール）または `tests/` に置く。
  - 複数クレート間で共有するテスト補助・ハーネス（例: `tests/envtest/` の `mado-envtest`）は、本番クレートにテスト用 feature フラグを生やさず、`[dev-dependencies]` 専用の `publish = false` クレートとして切り出す（[engineering-principles.md](../../.agents/rules/engineering-principles.md) §1 準拠）。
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
   - `ebpf-common` の `#[repr(C)]` ABI 型はサイズ・アライメント・パディング不変条件（`RouterFlowEntry` 等；`PtSessionVal` は ADR 0008 により v0.2+ 延期）を Kani で証明する。
   - **TLA+ 実行・判定契約（`v1.7.4` 固定コンテナ）**:
     - モデル検査は **TLA+**（`tlaplus/tlaplus` `v1.7.4` `tla2tools.jar`）に確定し、SHA-256 を `formal/tla2tools.sha256` に固定したうえで `formal/Dockerfile.tla`（digest 固定ベースイメージ、`USER 65532:65532`）のみで実行する。ホストおよび CI へ JVM を直接インストールしてはならない。
     - コンテナ実行時は `--rm`・`--read-only`・`--tmpfs /tmp:rw,noexec,nosuid,size=64m`・`-v <abs_formal_dir>:/formal:ro`・`-workers 1 -cleanup -checkpoint 0 -metadir /tmp/tlc-{pass,fail}` を必須とする（終端状態で明示的に stutter させ、`-deadlock` を付けない）。`workspace_root` は `:` を含まない絶対パスのみ許可し、モジュール／設定ファイル名は `/`・`\`・`..`・`.` 単体・先頭 `-`・空白・制御文字を拒否する（Fail-Close）。
     - **Fail-Close 判定**: 正常系は終了コード `0` のみ合格とする。意図的な safety invariant 違反確認は、終了コード `12` **かつ** 単一出力ストリーム（`stdout` または `stderr`）内の単独行完全一致 `Error: Invariant <name> is violated.` を必須とし、終了コード `0`（vacuous pass）・その他の終了コード／シグナル・部分一致／ストリーム跨ぎ一致はすべて失敗とする。
   - 壊れた不変条件が確実に Red になることを確認してから証明を確定する。

---

## 4. ステップ完了の最低基準（Definition of Done）

- 型体・外部仕様の事前レビューを通過している。
- 対象ステップの先行テスト（Red）が作成され、実装後に Green になっている。
- `cargo fmt -- --check`、`cargo clippy --workspace --all-targets --all-features -- -D warnings`、対象層のテストが通る。
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` と `cargo test --all-features --doc`（doctest）が通る。
- `.agents/skills/mado-verify/scripts/check-boundaries.sh` で依存境界違反が 0 である。
- 新規／変更した `pub` API やエラー variant が [design-principles.md](design-principles.md) と `docs/spec/` に矛盾しない。
