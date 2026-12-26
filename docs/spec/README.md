# Mado（窓）— Multi-Cluster L4 Egress Gateway 仕様インデックス

**Mado（窓）** は、オンプレミス自社大規模ベアメタル Kubernetes マルチクラスタ基盤（1,000〜5,000+ ノード、25GbE/100GbE、ToR BGP / Multus 外部 VLAN、プライベート Pod サブネット、非重複 Pod CIDR 統制、Cilium Multi-Pool IPAM 等エフェメラル PodCIDR 対応）向けの **CNI / MCS 独立・TUN ゼロ・L4 透過マルチクラスタ Egress Gateway** です。

- **API Group**: `mado.terassyi.net/v1alpha1`
- **仕様バージョン**: v3.0（ADR 0001〜0009 反映版：純粋 RFC 9484 QUIC 一本化、Gateway eBPF 廃止、K8s v1.37 GA `PodCertificateRequest` / `ClusterTrustBundle` 採用、`ClusterProfile` 直接取得、K8s ネイティブ Watch 配信統一）
- **対象環境**: Linux &ge; 6.7（`netkit L3` + `BPF_NETKIT_PEER` + `TCX`）、最新安定版 Kubernetes（v1.37+ GA）、Pure Rust（`aya` + `kube-rs` + `quinn`/`h3`）

---

## 仕様ドキュメント一覧（領域別）

| ドキュメント | 対象領域 | 主な内容 |
|---|---|---|
| [**architecture.md**](architecture.md) | 全体構成・権限分離 | プラットフォーム前提・不変条件、2-DaemonSet 権限分離（5 バイナリ）、End-to-End パケット経路、現実的メモリ予算 |
| [**datapath.md**](datapath.md) | データパス・eBPF | 純粋 RFC 9484 `CONNECT-IP` QUIC（UDP/4433 一本化）、Flow-First `rt_flow_table`（パケット無改変 eBPF）、Router 戻り厳格検証、Gateway ユーザー空間 Rust 5-tuple 戻り表（`insert_if_absent` + FIN/RST 能動削除）＋クラスタ CIDR 検証、3 層タイムアウト・サイジング |
| [**security-auth.md**](security-auth.md) | 認証・ゼロトラスト・監査 | プラガブル認証（K8s 1.37 GA `PodCertificateRequest` 既定 / `SpiffeWorkloadAPI` Opt-In）、`ClusterTrustBundle` 独立 `RootCertStore` ピニング、クラスタ単位 `allowedClusterCIDRs` 防御、脅威モデル、K8s 最小 RBAC 配信、`table inet mado_nat`、高 CPS/規制監査 |
| [**crds.md**](crds.md) | Kubernetes API・CRD | `mado.terassyi.net/v1alpha1` 5 CRD（`EgressGateway`, `EgressNodeConfig`, `EgressBackend`, `EgressRoute`, `EgressRouterConfig`）、`ClusterProfile` / `ClusterTrustBundle` / `PodCertificateRequest` 連携、CRD CEL / Admission Policy 不変条件 |
| [**operations.md**](operations.md) | 運用・HA・無停止手順 | Pod 動的配線 5 不変条件、HRW シャーディング、3 層 Zero-Drop アップグレード、Make-Before-Break 証明書ローテーション、Post-Drain BGP `/32` Withdraw・BFD（FRR/BIRD 委譲）、PKI→SPIFFE 無停止ライブ移行、`madoctl trace` & 必須アラート |

---

## 開発ドキュメント & ADR

- [**開発ロードマップ & マイルストーン**](../development/roadmap.md) — クリーンルーム Cargo Workspace 構成、ビルド/CI 高速化、形式証明（TLA+/Kani）・TDD 戦略、M0〜M7
- [**Architecture Decision Records (ADR)**](../development/architecture-decisions/README.md) — 主要な設計判断ログ（ADR 0001〜0009）

---

## 設計の核心原則（5 箇条）

1. **真の CNI / IPAM / MCS 独立 & TUN 完全ゼロ**: メイン CNI（`eth0`）無改変・CNI プラグイン不要・`/dev/net/tun` 不使用・MCS 実装不要。Cilium Multi-Pool IPAM 等の動的／エフェメラル PodCIDR に無改造対応し、クラスタ間ディスカバリは SIG-Multicluster `ClusterProfile`（`multicluster.x-k8s.io/v1alpha1`）による直接 K8s API 取得（Pod IP / LoadBalancer VIP 両対応）を用いる。
2. **特権配線とパケット終端の物理分離 & K8s 最小 RBAC**: ホスト特権配線（`mado-node-agent`：ネットワーク非露出・秘密鍵なし）とパケット終端（`mado-router`：非特権・`CAP_SYS_ADMIN` なし）を 2 つの独立 DaemonSet に分離。`mado-router`（`EgressRouterConfig` RO のみ）および `mado-gateway`（`EgressGateway` + `ClusterTrustBundle` RO のみ・`CAP_BPF` 不要）はともに **`ConfigMap`・`Secret`・`ClusterProfile`・書込権限完全ゼロ** とする。
3. **認証レイヤー分離 & K8s 1.37 標準化 + SPIFFE Opt-In**: 認証はセッション確立時 1 回のみ。既定は K8s v1.37 GA **`PodCertificateRequest`（kubelet 鍵生成・自動ローテーション）**＋**`ClusterTrustBundle`**（クラスタ別独立 `RootCertStore` ピニング）、既存 SPIRE 基盤へは無改造で `SpiffeWorkloadAPI`（v0.2+）を Opt-In・混在収容可能。
4. **全経路暗号化（純粋 RFC 9484 QUIC）・PodCIDR 検証 & 防御的 5-tuple 戻り経路**: 独自ワイヤプロトコルを完全ゼロとし、全トラフィックを TLS 1.3 mTLS QUIC Datagrams（RFC 9484 `CONNECT-IP` / UDP 4433）で暗号化転送する。Pod 侵害は `mado-node-agent` の uRPF で 100% 遮断、Gateway はメモリ安全な Rust ユーザー空間 1 箇所で `allowedClusterCIDRs` 検証と 5-tuple 戻り表（`insert_if_absent`・FIN/RST 能動削除）を強制し、Router は `rt_flow_table` + `pod_epoch` + `policy_gen` で戻り経路を防御する。
5. **3 層すべて Zero-Drop 運用**: Agent（bpffs ピン留め）・Router（2-Slot + 動的ピンマップ）・Gateway（Post-Drain BGP `/32` Withdraw + BFD、FRR/BIRD 外部委譲）の全層で無停止更新・縮退可能にする。
