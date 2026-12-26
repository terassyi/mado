# Mado（窓）— 全体デザイン（Workspace・クレート層・共通設計パターン）

> 仕様正本: [../spec/README.md](../spec/README.md)（v3.0） ｜ ロードマップ: [../development/roadmap.md](../development/roadmap.md) ｜ 設計原則: [../development/design-principles.md](../development/design-principles.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md), [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md), [0009](../development/architecture-decisions/0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md)

本ドキュメントは、5 バイナリ・共有ライブラリ群・eBPF・形式検証を含む Mado 全体の **実装設計図（How）** を定義する。

---

## 1. クレート層構造 & 依存方向

依存は常に **下位層（純粋・依存最小）→ 上位層（I/O・実行バイナリ）** の一方向とし、循環依存・権限境界越境を構造的に禁止する（`spec: architecture.md §2` / `roadmap.md §2`）。

```mermaid
flowchart TD
  subgraph L0["Layer 0: 共有ABI / 純粋コア (I/O・非同期ゼロ)"]
    ebpf_common["mado-ebpf-common (no_std, deps=0)"]
    proto["mado-proto (pure logic, forbid unsafe)"]
  end

  subgraph L1["Layer 1: ドメイン・境界クレート"]
    ebpf["mado-ebpf (aya-ebpf, Linux >= 6.7)"]
    crd["mado-crd (5 CRDs + ClusterProfile, forbid unsafe)"]
    tls["mado-tls (rustls Verifier / PKI / SPIFFE boundary)"]
    tunnel["mado-tunnel (quinn / h3 / CONNECT-IP / AF_PACKET)"]
    bpf_loader["mado-bpf-loader (aya / netkit / TCX)"]
  end

  subgraph L2["Layer 2: 5 実行バイナリ (権限分離)"]
    agent["mado-node-agent (hostNetwork, no tls/tunnel)"]
    router["mado-router (no rtnetlink, EgressRouterConfig RO)"]
    gateway["mado-gateway (no aya/ebpf/rtnetlink, read-only Watch)"]
    controller["mado-controller (no aya/netlink)"]
    ctl["madoctl (no aya/tunnel)"]
  end

  ebpf_common --> ebpf
  ebpf_common --> proto
  ebpf_common --> bpf_loader

  proto --> crd
  proto --> tls
  proto --> tunnel

  bpf_loader --> agent
  crd --> agent

  bpf_loader --> router
  crd --> router
  tls --> router
  tunnel --> router

  crd --> gateway
  tls --> gateway
  tunnel --> gateway

  crd --> controller
  tls --> controller

  crd --> ctl
  proto --> ctl
```

### 5 バイナリの禁止依存（`cargo tree` で常時検証）

| バイナリ | 責務境界 | 禁止依存 |
|---|---|---|
| `mado-node-agent` | ホスト特権配線・uRPF・gRPC over UDS サーバ・Pod-IP リース監査 | `mado-tls`, `mado-tunnel`, `quinn`, `h3`, `rustls` |
| `mado-router` | 非特権パケット終端・パケット無改変 TCX ガード・純粋 RFC 9484 QUIC・UDS クライアント・`EgressRouterConfig` 読取専用 Watch（K8s 1.37 `podCertificate` RO マウント） | `rtnetlink`（ホスト特権配線禁止。書込 RBAC ゼロ） |
| `mado-gateway` | 純粋 RFC 9484 QUIC 終端・ユーザー空間 Rust `allowedClusterCIDRs` 検証＆ 5-tuple 戻り表・`mado_nat`・監査・`GOAWAY` ドレイン＋FRR/BIRD 委譲・`EgressGateway`/`ClusterTrustBundle` 読取専用 Watch | `aya`, `aya-ebpf`, `mado-bpf-loader`, `rtnetlink`（eBPF・ホスト特権配線禁止。`ConfigMap`/`Secret`/`ClusterProfile`/書込 RBAC ゼロ、ADR 0008 / 0009） |
| `mado-controller` | 純粋 K8s Reconciler（`EgressRouterConfig` 生成・`ClusterProfile` 取得・`ClusterTrustBundle` 同期）・`PodCertificateRequest` Signer（Webhook サーバゼロ） | `aya`, `aya-ebpf`, `mado-bpf-loader`, `rtnetlink` |
| `madoctl` | 運用者向け診断 CLI | `aya`, `aya-ebpf`, `mado-bpf-loader`, `mado-tunnel` |

---

## 2. クレート共通のモジュール構成 & 設計パターン

### 2.1 `unsafe` と純粋性の配置

- **`#![forbid(unsafe_code)]`**: `mado-proto`, `mado-crd`, `mado-tls`, `mado-controller`, `madoctl`
- **限定 `unsafe`（`// SAFETY:` 必須）**: `mado-ebpf`, `mado-bpf-loader`, `mado-node-agent`（`setns` / `SO_PEERCRED` / `rtnetlink`）, `mado-tunnel` / `mado-router` / `mado-gateway`（`AF_PACKET` 等の低レベル境界のみ）
- **純粋コア（Functional Core）**: `mado-proto` に集約し、I/O・`tokio`・システムコール・時計・乱数を持ち込まない。

### 2.2 全体で統一する型・Trait ガードレール

| パターン | 目的 | Mado での代表適用箇所 |
|---|---|---|
| **Newtype** | 意味の異なる整数・文字列の混同をコンパイル時に防止（フルスペル命名） | `PodEpoch`, `PolicyGeneration`, `RouterSessionId`, `ClusterId`, `InterfaceIndex`, `ClusterName`, `NodeName`, `BackendPoolId` |
| **Typestate（`PhantomData<S>`）** | 状態遷移・検証・ハンドシェイクの順序違反をコンパイル時に排除 | `ClusterCidrSet<Unverified \| Verified>`, `ConnectIpSession<Idle \| Open \| Closed>`, `PodWiringTransaction<Discovered \| RouterSynced \| UrpfLocked \| Wired>`, `DrainLifecycle<Serving \| Draining \| Withdrawn \| Released>` |
| **Two-Trait Marker（tsumiki パターン）** | 許可された型ペアのみ変換・エンコード/デコードを許可 | ワイヤ／UDS／BPF ABI 変換層（`Decoder`/`DecodableFrom`・`Encoder`/`EncodableTo` 相当） |
| **関連定数付き Trait** | 文字列キーではなく型パラメータで安全に取得 | CRD / 診断レコード / 拡張要素の型安全アクセス |
| **Mockable 境界 Trait** | テスト差し替え性＋副作用の明示分離（静的ディスパッチ既定、必要時のみ `Arc<dyn Trait>`） | `Clock`, `RandomGenerator`, `IdentityProvider`, `GatewayEndpointResolver`, `TrustBundleSource`, `NetlinkPort`, `BpfMapPort`, `UdsClient`, `AuditSink`, `KubernetesApiPort` |
| **1:1 `thiserror` enum + コンテキスト enum** | 発生源・原因を潰さず、HTTP ステータス／メトリクスへ正確に変換 | 全ライブラリクレートで `pub type Result<T> = std::result::Result<T, Error>;` と `Error` enum を統一 |

### 2.3 手書き Fake の隔離方針

- 各クレートは `#[cfg(test)] pub(crate) mod test_support`（他クレートの統合テストから共有する場合のみ dev-only feature `test-support`）で手書き Fake を提供する。
- 本番バイナリへのテストコード混入を禁止する。

---

## 3. 主要サブシステム間の境界契約（データ & 制御フロー）

```mermaid
flowchart LR
  Pod["Client Pod (mado0)"] -->|"netkit L3 + uRPF"| Agent["mado-node-agent"]
  Agent <-->|"UDS /run/mado/agent.sock (SO_PEERCRED, 同期バリア)"| Router["mado-router"]
  Router -->|"Pure QUIC / RFC 9484 CONNECT-IP (UDP/4433)"| GW["mado-gateway"]
  CtrlW["mado-controller (workload)"] -->|"EgressRouterConfig CRD (Watch)"| Router
  CtrlW -.->|"ClusterProfile (EndpointSlice / Service / ClusterTrustBundle)"| GApi["Gateway kube-apiserver"]
  CtrlG["mado-controller (gateway)"] -->|"EgressGateway + ClusterTrustBundle (Watch)"| GW
  CtrlG -.->|"ClusterProfile (optional ClusterTrustBundle)"| WApi["Workload kube-apiserver"]
```

- **Agent ↔ Router**: gRPC over UDS（`tonic` TLS 無効）を `mado-node-agent` 側が listen。Router からの応答は非信頼入力として 64 KiB 上限・同時実行制限・厳格タイムアウト・パス/ifindex 指示不可とする（`spec: architecture.md §2` / `operations.md §1` / ADR 0005）。
- **Router ↔ Gateway**: 認証はセッション確立時 1 回のみ（独立 `RootCertStore` ピニング）。ワイヤは 100% 純粋な RFC 9484 `CONNECT-IP`（UDP/4433、1 QUIC 接続 = 1 ストリーム・2 本目は `409 Conflict`、独自プロトコルゼロ）。Gateway はユーザー空間 Rust の単一パスで `allowedClusterCIDRs` 検証と 5-tuple 戻り表を強制する（`spec: datapath.md §3` / ADR 0008）。
- **K8s ネイティブ設定配信**: 自前 HTTPS 配信サーバはゼロ。`mado-router` は `EgressRouterConfig`（ポリシー・Gateway 宛先・`caBundlePEM` 同梱）のみを RO Watch（証明書は K8s 1.37 `podCertificate` RO マウント）、`mado-gateway` は `EgressGateway` + クラスタ別 `ClusterTrustBundle` のみを RO Watch する（`spec: security-auth.md §3` / ADR 0009）。
- **クラスタ間取得**: `mado-controller` が `ClusterProfile` 経由でリモート `mado-system` の `EndpointSlice`/`Service`（および双方向時の `ClusterTrustBundle`）のみ最小 RBAC で直接取得し、リモート断時は直近有効キャッシュを維持する（`spec: crds.md §1, §3`）。
- **v0.2+ 拡張点**: `IdentityProvider` Trait（`SpiffeWorkloadAPI`）および `GatewayEndpointResolver` Trait（任意 MCS `ServiceImport`）を v0.1.0 で確定し、v0.2+ で無破壊追加する。

---

## 4. バイナリのライフサイクル & 並行性共通設計

- 全常駐バイナリ（`node-agent`, `router`, `gateway`, `controller`）は **単一の `CancellationToken`** をトップレベルで持ち、`SIGTERM` / `SIGINT` 受信で子タスクへ伝播し、明示的な `join` / drain 完了後に終了する（detached task 原則禁止）。
- **起動順序（Fail-Close）**:
  - `mado-router`: UDS で全既存 Pod の `(pod_ip, pod_epoch)` フルスナップショット同期を完了するまで `/readyz` を `200` にしない。
  - `mado-gateway`: 初期 `EgressGateway` / `ClusterTrustBundle` 読込・`mado_nat`・ユーザー空間 5-tuple 戻り表初期化完了前にトラフィックを受理しない。
- **機密データの境界**: mTLS 秘密鍵はメモリ/`tmpfs` のみ（ディスク永続化禁止）。秘密鍵・SA トークンは構造化ログへ出力しない（`code-style.md §5`）。

---

## 5. エラー処理・観測性の統一設計

- ライブラリ層（`proto`, `crd`, `tls`, `tunnel`, `bpf-loader`）は **発生源・原因ごと 1:1 の `thiserror` enum** を返す。
- バイナリ層（API / HTTP / UDS / ドロップ境界）で 1 箇所だけ以下にマッピングする：
  - HTTP/3 ステータス（`400` / `403` / `409` / `503`）
  - eBPF / データパスのドロップ理由コード（`madoctl trace` で一意に特定）
  - Prometheus メトリクス（`mado_<component>_<name>_<unit>`、仕様名と完全一致）

---

## 6. 個別デザインドキュメントの分割計画（スタックド PR 順）

`roadmap.md` の依存順序に沿って、必要なタイミングで以下を追加する（先回りで空文書は作らない）。

1. **`abi-and-proto.md`**（M0.4, M2.1–M2.3）: `ebpf-common` の Host/Router 共有 ABI（`FlowTupleIpv4/Ipv6`・`RoutePolicyDataIpv4/Ipv6`・`RouterFlowEntry` 等）と `proto` のポリシーコンパイラ・クラスタ CIDR 検証・HRW・拡張 Trait・typestate 遷移詳細
2. **`crd-and-controller.md`**（M2.4, M5.1–M5.3）: 5 CRD 型・`ClusterProfile` クライアント構築・CRD CEL / Admission Policy・`rustls` Verifier・K8s 1.37 `PodCertificateRequest` / `ClusterTrustBundle`・`EgressRouterConfig` 生成
3. **`node-agent-and-uds.md`**（M3.1–M3.4）: `netkit L3` 配線・単一共有 uRPF・gRPC over UDS 同期バリア・`kube-rs` Watch・`seccomp`
4. **`datapath-and-ebpf.md`**（M4.1–M4.5）: パケット無改変 eBPF 2 本（Host `netkit_peer`・Router `mado-in` TCX）・純粋 RFC 9484 QUIC・Gateway ユーザー空間 Rust 5-tuple 戻り表（`insert_if_absent` + FIN/RST 能動削除）・`mado_nat`
5. **`ha-rekey-and-observability.md`**（M6.1–M7.3）: HRW シャーディング・2-Slot Router 更新・Make-Before-Break 証明書ローテーション・Post-Drain BGP Withdraw（FRR/BIRD 委譲）・監査・`madoctl trace`
