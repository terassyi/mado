# Mado（窓）— クリーンルーム実装ロードマップ & マイルストーン（v0.1.0）

> **正本仕様**: [../spec/README.md](../spec/README.md)（v3.0 / `mado.terassyi.net/v1alpha1` / ADR 0001〜0009）  
> **基本方針**: PoC コードは一切参照せず、設計仕様のみを正として **Pure Rust（`aya` + `kube-rs`）**・**形式証明（TLA+/Kani）**・**厳格 TDD（`rstest` + `BPF_PROG_TEST_RUN` + `setup-envtest`）** でクリーンルーム実装する。

---

## 1. 実装スコープ & 技術前提（確定）

| 項目 | 確定方針 |
|---|---|
| **対象カーネル** | **Linux &ge; 6.7 単一ターゲット**（`netkit L3` + `BPF_NETKIT_PEER` + `TCX` のみ） |
| **対象 Kubernetes** | **最新安定版 K8s 単一バージョン（v1.37+ GA: `PodCertificateRequest`・`ClusterTrustBundle`・`MutatingAdmissionPolicy`）**のみを CI / E2E 対象とする |
| **実装スタック** | Pure Rust：**`aya` / `aya-ebpf`**（eBPF）＋ **`kube-rs`**（K8s CRD / Controller / Watch / `ClusterProfile`）＋ **`quinn` / `h3` / `rustls`**（`aws-lc-rs` / `aws-lc-fips`） |
| **ビルド & CI 高速化（最優先）** | **`mold`** リンカ ＋ **`sccache` / `Swatinem/rust-cache`** ＋ **`cargo-nextest`** ＋ **`cargo-chef`**（Docker）＋ 変更パス別 CI |
| **テスト戦略（TDD）** | 形式検証 **TLA+**・**Kani** ／ 単体 **`rstest`**（テーブルドリブン）・`proptest` ／ eBPF **`rstest` × `BPF_PROG_TEST_RUN`** ／ K8s **`setup-envtest`（実 `kube-apiserver`+`etcd`）× `kube-rs`** |
| **結合テスト / E2E** | **L3A**: Linux 6.7+ `netns` データパス結合 ／ **L3B-1**: 最新 K8s `kind` **シングルクラスタ**（+ FRR） ／ **L3B-2**: 最新 K8s `kind` **マルチクラスタ**（+ `ClusterProfile` + FRR） |
| **初期実装（v0.1.0）から省くもの** | ① **実機 NIC / 実 ToR ハードウェアテスト**（仮想 `netns` / `kind` / FRR で完結）<br>② **SPIFFE 実体実装 & SPIRE E2E**（後載せ可能な CRD スキーマ・`IdentityProvider` Trait・独立 `RootCertStore` ピニングは v0.1.0 で確立し、`SpiffeWorkloadAPI` 実装は **v0.2+** へ分離）<br>③ **`PlaintextOptOut` 高速パス**（ADR 0007: 標準 Geneve RFC 8926 + 3 ステップ HTTP/3 `REKEY` — v0.1.0 は純粋 RFC 9484 QUIC 一本化＋Router BPF 基盤・Gateway Trait 境界を確立し、高速パス実装は **v0.2+** へ分離、ADR 0008） |

---

## 2. バイナリ構成（5 本） & フラット Cargo Workspace 構成

### 実行バイナリ一覧と依存境界（権限分離のコンパイル時強制）

| # | バイナリ名 | ディレクトリ | 配備形態 | 主な依存 | 禁止依存（境界保証） |
|---|---|---|---|---|---|
| 1 | **`mado-node-agent`** | `node-agent/` | Workload DS (`hostNetwork`) | `aya`, `kube-rs`, `rtnetlink` | `mado-tls`, `mado-tunnel`, `quinn`, `h3`, `rustls`（ネットワーク非露出・秘密鍵なし） |
| 2 | **`mado-router`** | `router/` | Workload DS (非特権) | `aya`, `quinn`, `h3`, `rustls`, `kube-rs` | `rtnetlink`（ホスト特権配線禁止。RBAC は `EgressRouterConfig` RO のみ・書込権限ゼロ、ADR 0009） |
| 3 | **`mado-gateway`** | `gateway/` | Gateway Deployment | `quinn`, `h3`, `rustls`, `nftnl`, `kube-rs` | `aya`, `aya-ebpf`, `mado-bpf-loader`, `rtnetlink`（v0.1.0 eBPF ゼロ・ホスト特権配線禁止。RBAC は `EgressGateway` + `ClusterTrustBundle` RO のみ、`ConfigMap`/`Secret`/`ClusterProfile`/書込権限ゼロ、ADR 0008 / 0009） |
| 4 | **`mado-controller`** | `controller/` | Workload/GW Deployment | `kube-rs`, `rustls` | `aya`, `aya-ebpf`, `mado-bpf-loader`, `rtnetlink`（`--mode=workload\|gateway` 共用） |
| 5 | **`madoctl`** | `ctl/` | 運用者 CLI | `kube-rs`, `clap` | `aya`, `aya-ebpf`, `mado-bpf-loader`, `mado-tunnel` |

### フラット Cargo Workspace 構成

```text
mado/
├── Cargo.toml                  # Workspace ([workspace.dependencies] で一元管理, exclude = ["ebpf"])
├── .cargo/config.toml          # mold / sccache
├── docs/
│   ├── spec/                   # 領域別仕様 v3.0 (README / architecture / datapath / security-auth / crds / operations)
│   ├── design/                 # 実装デザインドキュメント
│   └── development/            # roadmap / code-style / design-principles / testing / git-workflow / agent-workflow / review-orchestration / ADR
├── formal/                     # M1: TLA+ 3大プロトコル形式仕様 (v0.1.0)
├── ebpf-common/                # package = "mado-ebpf-common" (no_std / 依存0 / Kani対象)
├── ebpf/                       # package = "mado-ebpf" (aya-ebpf / Linux >= 6.7専用)
├── proto/                      # package = "mado-proto" (純粋ロジック / 非同期0 / rstest+Kani最速)
├── crd/                        # package = "mado-crd" (kube-rs 5 CRD + ClusterProfile 型 + 純粋検証)
├── tls/                        # package = "mado-tls" (rustls Verifier / PKI / SPIFFE拡張点)
├── tunnel/                     # package = "mado-tunnel" (quinn / h3 / CONNECT-IP / AF_PACKET)
├── bpf-loader/                 # package = "mado-bpf-loader" (aya / netkit / TCX / PROG_TEST_RUN)
├── node-agent/                 # lib + bin: mado-node-agent
├── router/                     # lib + bin: mado-router
├── gateway/                    # lib + bin: mado-gateway
├── controller/                 # lib + bin: mado-controller
├── ctl/                        # bin: madoctl
├── xtask/                      # build-ebpf / gen-crds / kani / tla / test-netns
└── tests/
    ├── envtest/                # package = "mado-envtest" (publish = false, dev-only L2B envtest ハーネス + envtest.sha512)
    ├── netns-e2e/              # L3A: Linux 6.7+ 5-netns データパス結合
    └── k8s-e2e/                # L3B: 最新 K8s kind (シングル & マルチクラスタ + ClusterProfile + FRR)
```

---

## 3. テストピラミッド（全層 TDD）

| 層 | 対象 | ツール / 方式 | 実行タイミング |
|---|---|---|---|
| **L0 形式証明** | 分散プロトコル / ABI・認可 | **TLA+** ＋ **Kani** | PR 毎（モデル/契約変更時） |
| **L1 単体** | `proto`・状態機械・純粋検証 | **`rstest`（テーブルドリブン）** ＋ `proptest` | 常時（1〜2 秒） |
| **L2A eBPF 単体** | `aya-ebpf` 各プログラム | **`rstest` × `BPF_PROG_TEST_RUN`**（Linux 6.7+） | PR 毎（数秒） |
| **L2B K8s API 単体** | Controller / CEL・AdmissionPolicy / CSR / Watch | **`setup-envtest`（実 `kube-apiserver`+`etcd`）× `kube-rs`** | PR 毎（十数秒） |
| **L3A データパス結合** | Agent + Router + GW + 実カーネル経路 | **Linux 6.7+ 5-`netns` トポロジ**（K8s なし） | PR 毎（数十秒） |
| **L3B-1 シングル K8s E2E** | 1 クラスタ内完結 + FRR BGP/BFD | **最新 K8s `kind` 1 クラスタ** | PR 毎（数分） |
| **L3B-2 マルチ K8s E2E** | 実 `ClusterProfile` 直接取得 + FRR BGP/BFD | **最新 K8s `kind` 2 クラスタ** | Merge / Nightly |

---

## 4. マイルストーン & 極小ステップ（M0〜M7・30 ステップ）

全ステップで **ゲート A（外部仕様カード）→ Red → Green → Refactor → ゲート B（3 観点独立レビュー）** を厳守する。

### M0：Rust ビルド・CI 最速化 & クリーンルーム骨格（4 ステップ）
- **M0.1 Workspace & ビルド/CI 最速化**: フラット Cargo Workspace 作成、`mold`・`sccache`（`Swatinem/rust-cache`）・`cargo-nextest`・`cargo-chef`（Docker）・`justfile`・変更パス別 CI ワークフロー構築。
  - *先行テスト (Red)*: 全メンバービルド・`clippy -D warnings`・`aws-lc-fips` feature ビルド・キャッシュヒット検証。
- **M0.2 Linux 6.7+ `aya` テストハーネス**: `netkit` + `TCX` + `rstest` × `BPF_PROG_TEST_RUN` の最小実行環境。
  - *先行テスト (Red)*: ダミー `aya` `TCX` プログラムが `BPF_PROG_TEST_RUN` で `TCX_PASS` を返す `rstest`。
- **M0.3 形式検証 & `setup-envtest` ハーネス**: TLA+・`kani`・`proptest` CI ゲート ＋ 最新 K8s 版 `setup-envtest` × `kube-rs` フィクスチャ。
  - *先行テスト (Red)*: 意図的に壊した TLA+/Kani 不変条件が確実に Red になるスモーク ＋ `setup-envtest` API 接続確認。
- **M0.4 `ebpf-common` ABI 契約**: Host / Router 共有の `no_std` 型定義（`FlowTupleIpv4/Ipv6`・`RoutePolicyDataIpv4/Ipv6`・`PodEndpointIdentity`・`PodEndpointInfo`・`RoutePolicyEntry`・`RouterFlowEntry`・`RouterSlotState`・`MetricsKey/Value`）。
  - *先行証明 (Kani)*: 全構造体のサイズ・アライメント・明示パディング・不正フラグ境界の無パニック検証。

### M1：形式証明 — v0.1.0 3 大プロトコルのモデル検査（実装前完了・3 ステップ）
- **M1.1 TLA+①（Pod 配線 & ABA 防止）**: UDS 同期バリア → uRPF → `mado0` ＋ `ifindex` CAS ＋ `pod_epoch`。
  - *証明する不変条件*: Pod IP 再利用時に旧 Pod 向け戻りパケットが新 Pod へ誤配送されない。
- **M1.2 TLA+②（2-Slot Router 無停止更新）**: `router_state_map[0..1]` × 動的ピンマップ × `DRAINING_NO_NEW_FLOWS` × Gateway 5-tuple 戻り表（`insert_if_absent`）。
  - *証明する不変条件*: 既存アイドル/サーバプッシュ TCP の誤配送 0、旧 Router 経由の非 SYN ポリシー迂回 0、既存フロー所有者上書きハイジャック 0。
- **M1.3 TLA+③（Gateway ドレイン & Post-Drain BGP `/32` Withdraw）**: `SIGTERM` → `GOAWAY` → `active_flows == 0` → FRR/BIRD BGP 撤回 + 10s クールダウン & `StaticPartner` 排他。
  - *証明する不変条件*: `active_flows > 0` 中の BGP `/32` 撤回 0、同一 `/32` の同時二重広報 0。
  - ※ 3 ステップ HTTP/3 `REKEY` の形式検証は v0.2+ の Geneve Opt-Out 導入時（ADR 0007 / 0008）に実施する。

### M2：純粋プロトコル層 & CRD（`rstest` TDD + Kani・4 ステップ）
- **M2.1 L3 パーサ・ICMP Error 抽出・MSS / TCP RST（`proto`）**: IPv4/IPv6 5-tuple 正規化、ICMP/ICMPv6 Error 埋め込み元 5-tuple 抽出、TCP SYN MSS Clamping、RFC 9293 TCP RST 合成。
  - *先行検証*: `rstest` + `proptest` + **Kani**（往路/復路 5-tuple 対称性・任意バイト入力パニック 0・チェックサム整合）。
- **M2.2 ポリシーコンパイラ & クラスタ CIDR 検証（`proto`）**: `EgressBackend` 上限 vs `EgressRoute` 合成・`POOL_BLACKHOLE` 判定・`allowedClusterCIDRs` 純粋検証（空配列・`/0` 拒否、Multi-Pool 複数 CIDR 許容）。
  - *先行検証*: `rstest` + **Kani**（上限逸脱・空 CIDR・`/0` が絶対に `Ok` にならない）。
- **M2.3 制御メッセージ・HRW・拡張 Trait 境界（`proto`）**: UDS RPC・HRW（FNV-1a+SplitMix64）・`CONNECT-IP` 1 接続 1 ストリーム状態機械・**プラガブル `IdentityProvider` / `GatewayEndpointResolver` / `TrustBundleSource` Trait**。
  - *先行検証*: `rstest`（`S=4→5` 移動率 ~20%・2 本目 `CONNECT-IP` `409 Conflict`・UDS 不正入力拒否）。
- **M2.4 CRD 5 種 & `ClusterProfile` 型 & CEL / `ValidatingAdmissionPolicy`（`crd` / `kube-rs`）**: `mado.terassyi.net/v1alpha1` 5 CRD（`EgressGateway`, `EgressNodeConfig`, `EgressBackend`, `EgressRoute`, `EgressRouterConfig`）＋ `ClusterProfile` 型定義 ＋ CRD CEL / `ValidatingAdmissionPolicy` 全拒否ルール。
  - *先行検証*: `setup-envtest` + `rstest`（`kube-system`/`mado-system`/`hostNetwork`・`CtNetlinkDestroy+FailClosed`・空/`/0` `allowedClusterCIDRs`・`returnFlowTable < conntrack`・SSRF URI 拒否）。

### M3：`mado-node-agent`（Linux 6.7+ `netkit` 専用・4 ステップ）
- **M3.1 `netkit L3` 配線**: `rtnetlink` で `netkit L3` 生成 → `setns` 移動 → `mado0` ルート設定。
  - *先行テスト*: 仮想 netns 上で `mado0` 作成・削除の冪等性を検証する統合テスト。
- **M3.2 `aya-ebpf` 静的 uRPF**: 単一共有 `BPF_NETKIT_PEER` Source IP Lock ＋ `ifindex` CAS 削除。
  - *先行テスト*: `rstest` × `BPF_PROG_TEST_RUN`（正規 IP 通過・偽装 Src IP 即ドロップ・ABA 防止）。
- **M3.3 UDS サーバ**: `/run/mado/agent.sock`（`0750`・`SO_PEERCRED`・同期バリア・起動時フルスナップショット）。
  - *先行テスト*: `rstest`（異 UID 接続拒否・UDS 失敗時 `mado0` 未設定・再接続フル同期）。
- **M3.4 `kube-rs` Watch & 封じ込め**: `spec.nodeName` + `PartialObjectMetadata` Watch、Pod-IP リース監査出力、Linux 6.7 単一 `seccompProfile`。
  - *先行テスト*: `setup-envtest` Pod 追加/削除イベント検証 ＋ `seccomp` 下 `SIGSYS` 0 確認。

### M4：データパス疎通 & L3A `netns` 結合（5 ステップ）
- **M4.1 `mado-router` Encrypted パス**: 起動時 UDS フル同期 `/readyz`、`quinn`+`h3` `CONNECT-IP`、遅延 `AF_PACKET`、Dual-Stack。
  - *先行テスト*: 2 netns 間 TCP/UDP/ICMP Dual-Stack Encrypted 疎通テスト。
- **M4.2 `mado-gateway` Encrypted + `mado_nat`**: Quinn/GSO ユーザー空間クラスタ PodCIDR 検証、`table inet mado_nat`（`policy drop`・`notrack`・`fully-random`・IPv6/BGP 自動拒否）。
  - *先行テスト*: Encrypted 経由クラスタ外 Pod IP 偽装ドロップ・`::ffff:0:0/96` / `eth0` / BGP ピア宛 SSRF 遮断テスト。
- **M4.3 `mado-router` `aya-ebpf` パケット無改変 TCX ガード**: Flow-First `rt_flow_table`（`policy_gen++` 0ms 遮断）、ロックフリー `newFlowsPerSecPerPod`＋5s 占有監視、`pod_policy_map`、`route_policy_lpm`、`BLACKHOLE_POOL_ID` 即時 `TCX_DROP`（v0.2 Geneve 拡張に向けた BPF 基盤確立）。
  - *先行テスト*: `rstest` × `BPF_PROG_TEST_RUN`（0ms `policy_gen++` 遮断・レート超過ドロップ・`DRAINING_NO_NEW_FLOWS` 遮断・`BLACKHOLE` 遮断）。
- **M4.4 `mado-router` 戻り厳格検証 & MSS / RST 合成**: ユーザー空間 Rust での逆 5-tuple（ICMP Error 含）＋ `pod_epoch` ＋ `policy_gen` 検証、TCP SYN MSS Clamping、死亡 GW 非 SYN TCP RST 合成。
  - *先行テスト*: `rstest` ＋ `netns`（未要求注入ドロップ・IP 再利用ドロップ・死亡 GW 時 TCP RST 受信）。
- **M4.5 `mado-gateway` Rust 5-tuple 戻り表（eBPF ゼロ）& L3A `netns` 結合**: `ReturnFlowTablePort` シャード化 Rust 戻り表（`insert_if_absent`・FIN/RST 能動削除・`evictions` 検知）＋ **L3A 5-`netns` データパス結合 E2E**。
  - *先行テスト*: `rstest` ＋ 5-`netns` E2E（Dual-Stack TCP/UDP/ICMP 往路復路・Multi-Pool 複数 CIDR 通過・クラスタ外 IP 偽装遮断・`insert_if_absent` 上書き拒否・FIN/RST 回収）。

### M5：認証（K8s 1.37 `PodCertificateRequest` / `ClusterTrustBundle`）& `mado-controller`（3 ステップ）
- **M5.1 双方向カスタム `rustls` Verifier（`tls`）**: 独立 `RootCertStore` ピニング・`root_hint_subjects: &[]`・`allowedClients[i]` 1:1 拘束。
  - *先行検証*: **Kani** + `rstest`（モック SPIFFE Verifier 含む：クラスタ A の CA で署名したクラスタ B の証明書を 100% 拒否）。
- **M5.2 `KubernetesPKI` 本実装（K8s 1.37 GA `PodCertificateRequest`）**: `podCertificate` Projected Volume / `CertManagerCSI` 統一ファイル監視ホットリロード ＋ `mado-controller` の `PodCertificateRequest` Signer（`NodeRestriction` 保証済み `spec.nodeName`・単一 DNS SAN・`CA:FALSE`・`EKU: clientAuth`）。
  - *先行テスト*: `setup-envtest` + `rstest`（対象外 SA/NS 拒否・CN フォールバック拒否・単一ラベル外ワイルドカード拒否・Fetch-Before-Activate）。
- **M5.3 `mado-controller`（`kube-rs`）**: `ClusterProfile` クライアント構築（Pod IP `EndpointSlice` / `LoadBalancerVIP` 解決・空更新キャッシュ維持）、`EgressRouterConfig` コンパイル生成（`caBundlePEM` 同梱）、Gateway 側クラスタ別 `ClusterTrustBundle` 同期（片方向・双方向両対応）。
  - *先行テスト*: `setup-envtest` + `rstest`（`ClusterProfile` 解決・Pod IP/VIP 切替・リモート断時の直近キャッシュ維持・空 CA 拒否）。

### M6：HA・無停止更新・BGP/BFD（FRR/BIRD 委譲）・最新 K8s E2E（4 ステップ）
- **M6.1 HRW シャーディング & On-Demand / DR**: `kube-rs` によるシャード別 Deployment/Service/PDB 自動管理、`OnDemand`、1s/4s Keepalive、Backup 退避、`ControllerCanaryCold`。
  - *先行テスト*: `setup-envtest` + `netns`（シャード全滅自動退避・ライブ増設 ~20% 移動・無言断 4s 検知）。
- **M6.2 無停止更新 & Make-Before-Break（L3A `netns` 結合）**: 2-Slot Router 更新（動的ピンマップ・`DRAINING_NO_NEW_FLOWS`・Gateway 5-tuple 戻り表）＋ RFC 9001 §4.4 Make-Before-Break 証明書ローテーション。
  - *先行テスト*: M1.2 不変条件を実 `netns` 上のアイドル/サーバプッシュ TCP（**0 切断**）＋偽造非 SYN 遮断＋証明書ローテーション 0 切断で検証。
- **M6.3 L3B-1 シングルクラスタ E2E（最新 K8s `kind` 1 クラスタ + FRR）**: 同一クラスタ内 Workload/Gateway ノード構成での全経路疎通・Post-Drain BGP `/32` Withdraw（FRR 委譲）・BFD `300ms×3`・3 層 Zero-Drop 更新・`mado-controller` 停止耐性。
  - *先行テスト*: 長寿命 TCP 維持下での 3 層更新・FRR BGP Withdraw 順序・Controller 停止中新規 Pod 疎通の自動 E2E。
- **M6.4 L3B-2 マルチクラスタ E2E（最新 K8s `kind` 2 クラスタ + `ClusterProfile` + FRR）**: Workload ↔ Gateway クラスタ間の実 `ClusterProfile` 直接取得（Pod IP 直接＋LoadBalancer VIP 双方）・片方向/双方向 `ClusterTrustBundle` 同期・HRW シャード障害退避。
  - *先行テスト*: 2 クラスタ間 Dual-Stack 疎通・CA ローテ・シャード障害退避の自動 E2E。

### M7：監査・例外 `MutatingAdmissionPolicy`・`madoctl`・v0.1.0 リリース（3 ステップ）
- **M7.1 高 CPS / 規制監査ログ**: `CtNetlinkDestroy`（OTLP/Syslog バッチ）＆ `UserspaceFlowEvents`（`NEW`+`DESTROY`＋`FailClosed`）＋ Pod-IP リース SIEM 相関。
  - *先行テスト*: `rstest` + `netns`（短命 Pod 決定的相関・バッファ満杯時 `FailClosed` 遮断・欠損メトリクス発火）。
- **M7.2 例外 `MutatingAdmissionPolicy`（1st-Packet Fail-Close 補完）**: 直接抜去経路が残る例外環境向け `MutatingAdmissionPolicy`（K8s 1.36 GA）による超軽量 `initContainer` 注入。
  - *先行テスト*: `rstest` + `setup-envtest`（対象 NS 注入・`kube-system` / `mado-system` 除外 NS 保護・`failurePolicy: Fail` 検証）。
- **M7.3 `madoctl trace` & 可観測性 → `v0.1.0`**: 1 コマンド経路診断 CLI、全 `mado_*` Prometheus メトリクス・アラート・運用ドキュメント整備。
  - *先行テスト*: `rstest` + `kind` E2E（全ドロップ理由の 1 コマンド特定・必須アラートメトリクス出力確認）。

---

## 5. v0.2+ 以降の拡張予定（設計互換済み・初期実装対象外）
- **`SpiffeWorkloadAPI` 本実装 & SPIRE E2E**: `spiffe-csi-driver` UDS クライアント（障害契約・`svidHint`・Federation・`spiffeBundleEndpoint`）および PKI → SPIFFE 4 フェーズ無停止ライブ移行 E2E（v0.1.0 で確定済みの `IdentityProvider` Trait・CRD・独立 `RootCertStore` ピニングへ無破壊で追加）。
- **任意 MCS `ServiceImport` Resolver**: `GatewayEndpointResolver` Trait 実装として後載せ可能。
