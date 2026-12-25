# Mado（窓）— Git / PR / レビュー運用規約

> 言語方針: **GitHub / VCS 上のテキスト（ブランチ名・コミットメッセージ・PR・Issue・レビューコメント・リリースノート）はすべて英語** で書く。

---

## 1. ブランチ & スタックド PR 戦略

- **スタックド PR**（短命 feature branch + PR、下位から順に **Squash merge**）を基本とする。
- 原則 **1 ロードマップステップ（例: `M0.4`, `M2.1`）＝ 1 PR** とし、依存する次ステップは前ステップのブランチから分岐して積み上げる。
- **運用ツール**: 標準 `git`（`git rebase --update-refs` / `git rebase --onto`）＋ `gh` CLI を基本とし、外部スタック管理ツールは必須にしない。
- **スタック更新手順**:
  1. 下位 PR にレビュー修正が入ったら、上位ブランチを `git rebase --update-refs` 等で更新する。
  2. 下位 PR を `main` へ **Squash merge** したら、直上ブランチを `git rebase --onto origin/main <old-base> <branch>` で `main` へ付け替え、`gh pr edit --base main` で PR の base を更新する。
  3. 依存するステップは本数上限なく積んでよい。ただし下位の型定義／外部仕様を変更すると上位スタック全体へリベース負荷が波及するため、ゲート A で型体を固めてから次を積む。
- **ブランチ名**: 英語・ケバブケースで種別を示す（例: `feat/m0-4-ebpf-common-abi`, `docs/development-guides`, `fix/pt-session-v6-flag`）。

---

## 2. コミットメッセージ（Conventional Commits / 英語）

```text
<type>(<scope>): <imperative summary>

<why / notable invariants (optional)>
```

- **主な `type`**: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `build`, `ci`
- **`scope`**: 対象クレートまたは領域（例: `ebpf-common`, `proto`, `crd`, `node-agent`, `router`, `gateway`, `controller`, `ctl`, `docs`）
- 要約は英語・命令形・末尾ピリオドなし。

---

## 3. PR 本文に含める内容（英語）

1. **What & Why**: 何を変更したか、どのロードマップステップ／仕様（例: `docs/spec/datapath.md §4.1`）に対応するか。
2. **Public Types & Signatures**: 追加・変更した主要型、typestate、Trait、エラー enum、関数シグネチャの要点。
3. **Stack**: スタックド PR の場合、ベースブランチと依存順（例: `main <- #12 <- **#13** <- #14`）。
4. **Verification**: 実行したテスト・形式検証・`clippy`・依存境界チェックの結果。
5. **Scope / Non-Goals**: 意図的に今回見送った項目（ある場合）。

---

## 4. コードレビューの重点観点

細部の書きぶりではなく、以下を最優先でレビューする（[design-principles.md §5](design-principles.md)）。

1. **型定義（型体）**: 不正状態が表現不能か、typestate が徹底されているか、newtype で意味の混同を防いでいるか。
2. **関数の外部仕様（シグネチャ・契約）**: 純粋コアと I/O Trait 境界が明確か、1:1 の細かい `thiserror` enum になっているか。
3. **コンパイル時ガードレール**: エージェントが誤った順序や未検証値で呼べない構造になっているか。
4. **仕様・権限分離**: `docs/spec/` の必須不変条件と 5 バイナリの禁止依存境界を守っているか。
5. **テスト**: 正常系だけでなく否定条件（不正入力拒否）がテストされているか。
