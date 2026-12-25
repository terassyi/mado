# Mado（窓）— Agent Instructions

Mado は、オンプレミス自社大規模ベアメタル Kubernetes マルチクラスタ基盤向けの **CNI / IPAM / MCS 独立・TUN ゼロ・L4 透過マルチクラスタ Egress Gateway**（API Group: `mado.terassyi.net/v1alpha1`、仕様 v3.0）です。

## 1. 正本ドキュメント

実装・設計判断の前に、必ず該当領域の仕様ファイルを確認すること。仕様と矛盾するコードを書いてはならない。

- 全体インデックス・核心原則: [docs/spec/README.md](docs/spec/README.md)
- 全体構成・権限分離・End-to-End 経路: [docs/spec/architecture.md](docs/spec/architecture.md)
- データパス・eBPF・32B `pt_sessions`・5-tuple 戻り表・3 層タイムアウト: [docs/spec/datapath.md](docs/spec/datapath.md)
- 認証・ゼロトラスト・クラスタ単位 PodCIDR・監査・`mado_nat`: [docs/spec/security-auth.md](docs/spec/security-auth.md)
- 5 CRD（`EgressRouterConfig` 含）・`ClusterProfile`・CRD CEL / Admission Policy 不変条件: [docs/spec/crds.md](docs/spec/crds.md)
- Pod 動的配線・HRW・3 層 Zero-Drop・3 ステップ HTTP/3 `REKEY`・BGP/BFD: [docs/spec/operations.md](docs/spec/operations.md)
- 全体デザイン: [docs/design/overview.md](docs/design/overview.md)
- クリーンルーム実装ロードマップ（M0〜M7・31 ステップ）: [docs/development/roadmap.md](docs/development/roadmap.md)
- コードスタイル & 実装規約: [docs/development/code-style.md](docs/development/code-style.md)
- 設計原則・抽象化・typestate・Trait ガードレール: [docs/development/design-principles.md](docs/development/design-principles.md)
- テスト戦略・Fake/形式検証: [docs/development/testing.md](docs/development/testing.md)
- Git / PR / 英語レビュー規約: [docs/development/git-workflow.md](docs/development/git-workflow.md)
- エージェント運用・確認ゲート: [docs/development/agent-workflow.md](docs/development/agent-workflow.md)
- サブエージェント独立レビュー & オーケストレーション: [docs/development/review-orchestration.md](docs/development/review-orchestration.md)
- ADR（設計判断ログ）: [docs/development/architecture-decisions/README.md](docs/development/architecture-decisions/README.md)

## 2. 技術前提 & クリーンルーム方針

- **対象カーネル**: Linux >= 6.7 単一ターゲット（`netkit L3` + `BPF_NETKIT_PEER` + `TCX` のみ）
- **対象 Kubernetes**: 最新安定版単一バージョン
- **実装スタック**: Pure Rust（`aya` / `aya-ebpf`、`kube-rs`、`quinn` / `h3` / `rustls` with `aws-lc-rs` / `aws-lc-fips`）
- **ビルド高速化**: `mold` リンカ、`sccache`、`cargo-nextest`、`cargo-chef`（Docker）
- **クリーンルーム**: PoC コードは参照しない。`docs/spec/` のみを正本とする。
- **言語方針**: コード中（識別子・コメント・doc comment・ログ/エラーメッセージ・テスト名）および GitHub 上のテキスト（コミットメッセージ・PR・Issue・レビュー）は **英語** で書く。Rust コードの識別子は省略せずフルスペルを使う（[docs/development/code-style.md](docs/development/code-style.md) §7）。
- **v0.1.0 スコープ外**: 実機 NIC / 実 ToR ハードウェアテスト、`SpiffeWorkloadAPI` 実体実装 & SPIRE E2E（v0.1.0 では CRD スキーマ・`IdentityProvider` Trait・独立 `RootCertStore` ピニングの互換境界のみ用意し、実装は v0.2+）。

## 3. 設計の核心原則（5 箇条）

1. **真の CNI / IPAM / MCS 独立 & TUN 完全ゼロ**: `eth0` 無改変・CNI プラグイン不要・`/dev/net/tun` 不使用・MCS 実装不要。Cilium Multi-Pool IPAM 等のエフェメラル PodCIDR に無改造対応し、クラスタ間ディスカバリは `ClusterProfile`（`multicluster.x-k8s.io/v1alpha1`）による直接 K8s API 取得（Pod IP / LoadBalancer VIP 両対応）を用いる。
2. **特権配線とパケット終端の物理分離 & K8s 最小 RBAC**: `mado-node-agent`（ホスト特権・ネットワーク非露出・秘密鍵なし）と `mado-router`（非特権・`CAP_SYS_ADMIN` なし）を分離。設定配信は K8s ネイティブ Watch に統一し、`mado-router`（`EgressRouterConfig` + 自ノード CSR のみ）と `mado-gateway`（`EgressGateway` + CA `ConfigMap` 読取専用のみ）は `Secret`・`ClusterProfile`・書込権限ゼロとする。
3. **認証レイヤー分離 & SPIFFE Opt-In 柔軟性**: 認証はセッション確立時 1 回のみ。既定 `KubernetesPKI`（ノード毎エフェメラル鍵・メモリ/`tmpfs` のみ）、`SpiffeWorkloadAPI` は v0.2+ Opt-In。
4. **全経路 PodCIDR 検証 & 防御的 5-tuple 戻り経路**: Pod 侵害は uRPF で 100% 遮断、Gateway は 32B `pt_sessions` + クラスタ CIDR LPM（および Encrypted/GSO ユーザー空間）で `allowedClusterCIDRs` を強制検証。戻り経路は Gateway 5-tuple 戻り表（`conntrack` の 1.5〜2 倍・`BPF_NOEXIST`・FIN/RST 能動削除）と Router `rt_flow_table` + `pod_epoch` + `policy_gen` で防御する。
5. **3 層すべて Zero-Drop 運用**: Agent（bpffs ピン留め）・Router（2-Slot + 動的ピンマップ）・Gateway（Post-Drain BGP `/32` Withdraw + BFD）の全層で無停止更新・縮退可能にする。

## 4. 5 バイナリの依存境界（コンパイル時強制）

権限分離を Cargo 依存グラフで保証する。以下の禁止依存を絶対に追加してはならない。

| バイナリ | ディレクトリ | 禁止依存 |
|---|---|---|
| `mado-node-agent` | `node-agent/` | `mado-tls`, `mado-tunnel`, `quinn`, `h3`, `rustls` |
| `mado-router` | `router/` | `rtnetlink`（ホスト特権配線禁止。K8s RBAC は `EgressRouterConfig` + 自ノード CSR のみ） |
| `mado-gateway` | `gateway/` | `rtnetlink`（ホスト特権配線禁止。K8s RBAC は `EgressGateway` + CA `ConfigMap` 読取専用のみ、`Secret`/`ClusterProfile` ゼロ） |
| `mado-controller` | `controller/` | `aya`, `aya-ebpf`, `mado-bpf-loader`, `rtnetlink` |
| `madoctl` | `ctl/` | `aya`, `aya-ebpf`, `mado-bpf-loader`, `mado-tunnel` |

依存境界チェックは `.agents/skills/mado-verify/scripts/check-boundaries.sh` で検証できる。

## 5. 開発ワークフロー（厳格 TDD）

- [docs/development/roadmap.md](docs/development/roadmap.md) のマイルストーン（M0〜M7）とステップ単位で進める。
- 各ステップは **ゲート A（外部仕様カード事前レビュー）→ Red（別サブエージェント）→ Green（別サブエージェント・テスト編集禁止）→ Refactor → ゲート B（3 観点独立レビュー）→ 最終確認** で進める（詳細: [docs/development/agent-workflow.md](docs/development/agent-workflow.md)）。
- **セッション単位 & エスカレーション**: 原則 1 ステップ＝1 セッション / 1 PR（スタックド PR）。同一エラー / `BLOCK` 2 回連続・仕様曖昧/矛盾・破壊的変更・新規 `unsafe`/権限境界変更・新規外部クレート追加は必ず停止して人間に確認する。
- **仕様トレーサビリティ**: 重要な不変条件には `spec: <file>.md §X.Y` 参照タグを残す。
- **関数型プログラミング・型安全・typestate 徹底**: 可能な限りすべての状態遷移・ビルダー・ハンドシェイクに typestate を使い、I/O・OS 境界には最初から Mockable Trait（静的ディスパッチ既定、動的差し替え時のみ `Arc<dyn Trait>`）を切る。
- **仕様・設計の曖昧さは独断で仮定しない**: 不明点や新規外部クレート追加があれば必ず立ち止まって確認すること。
- **技術的公平さ・非迎合**: ユーザーの意見・提案・仮説にも無批判に靡かず、正本仕様・型安全・技術的根拠に基づいて中立に評価する。欠点・リスク・矛盾があれば率直に指摘し、代替案とトレードオフを示す。
- テストピラミッド:
  - **L0**: TLA+（または Quint）＋ Kani
  - **L1**: `rstest`（テーブルドリブン）＋ `proptest`
  - **L2A**: `aya-ebpf` × `rstest` × `BPF_PROG_TEST_RUN`
  - **L2B**: `setup-envtest` × `kube-rs`
  - **L3A**: Linux 6.7+ 5-`netns` データパス結合
  - **L3B**: `kind` シングル / マルチクラスタ（+ `ClusterProfile` + FRR）
- 仕様変更や設計上の判断が必要な場合は、独断で仕様を緩めずに確認すること。

## 6. スキル

必要に応じて以下の `.agents/skills/` を活用する。

- `mado-tdd-step`: ロードマップの 1 ステップをゲート A → Red → Green → Refactor → ゲート B で進める手順
- `mado-spec-review`: 変更対象領域の `docs/spec/*.md` 必須不変条件チェックリスト
- `mado-review`: 型定義・関数外部仕様・ガードレール重視のセルフレビュー / PR レビュー手順
- `mado-orchestrate-review`: 仕様検証・外部仕様・技術的妥当性の 3 観点で独立サブエージェント並列レビューを行う手順
- `mado-verify`: 依存境界チェック・Cargo/検証コマンドの実行手順
